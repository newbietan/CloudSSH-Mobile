import Foundation
import NIOCore

public actor DirectSFTPClient {
    public static let maximumDownloadBytes: UInt64 = 500 * 1024 * 1024
    private static let pageLimit = 2_000
    private static let listingBudget = 2 * 1024 * 1024
    static let transferChunk = 32 * 1024
    static let transferTimeout: Duration = .seconds(3_600)
    let transfer: SFTPTransport
    private var busy = false

    init(transport: SFTPTransport) { transfer = transport }

    /// Abort this file subsystem (and any pending packet). The terminal stays connected.
    public nonisolated func close() { transfer.close() }
    deinit { transfer.close() }

    public func homeDirectory() async throws -> SFTPPath {
        try await operation { try await resolvePath(".") }
    }

    public func stat(_ path: SFTPPath) async throws -> SFTPFileInfo {
        try await operation { try await readInfo(for: path) }
    }

    /// Metadata for the directory entry itself, including an unresolved symbolic link.
    public func entryInfo(_ path: SFTPPath) async throws -> SFTPFileInfo {
        try await operation { try await readInfo(for: path, followLinks: false) }
    }

    public func list(_ path: SFTPPath) async throws -> SFTPDirectory {
        try await operation { try await readDirectory(path) }
    }

    func resolvePath(_ path: String) async throws -> SFTPPath {
        var argument = ByteBuffer()
        argument.writeSFTPText(path)
        var response = try await transfer.exchange(.realpath, fields: argument)
        guard let names = try response.readNames(maximum: 1), names.count == 1,
              let path = try? SFTPPath(names[0].0) else { throw DirectSFTPError.invalidResponse }
        return path
    }

    func readDirectory(_ path: SFTPPath, beforeRequest: () throws -> Void = {}) async throws -> SFTPDirectory {
        try beforeRequest()
        try beforeRequest() // Reserve the handle's CLOSE.
        var argument = ByteBuffer()
        argument.writeSFTPText(path.value)
        var reply = try await transfer.exchange(.opendir, fields: argument)
        let handle = try reply.readHandle()
        return try await withHandle(handle) { handleField in
            var entries: [SFTPDirectoryEntry] = []
            var seen = Set<SFTPPath>()
            var bytes = 0
            var emptyBatches = 0
            let deadline = ContinuousClock.now + .seconds(45)
            for _ in 0..<128 {
                guard ContinuousClock.now < deadline else { throw DirectSFTPError.timedOut }
                try beforeRequest()
                var result = try await transfer.exchange(.readdir, fields: handleField)
                guard let names = try result.readNames(allowEOF: true) else {
                    return SFTPDirectory(path: path, entries: entries, truncated: false)
                }
                emptyBatches = names.isEmpty ? emptyBatches + 1 : 0
                guard emptyBatches < 3 else { throw DirectSFTPError.invalidResponse }
                for (name, info) in names where name != "." && name != ".." {
                    guard let child = try? path.child(name), !seen.contains(child) else {
                        throw DirectSFTPError.invalidResponse
                    }
                    let weight = child.value.utf8.count + 128
                    if entries.count == Self.pageLimit || weight > Self.listingBudget - bytes {
                        return SFTPDirectory(path: path, entries: entries, truncated: true)
                    }
                    seen.insert(child)
                    bytes += weight
                    entries.append(SFTPDirectoryEntry(path: child, info: info))
                }
            }
            return SFTPDirectory(path: path, entries: entries, truncated: true)
        }
    }

    /// Stream a regular file into an app-private temporary file. The result is returned
    /// only after EOF, expected-size verification, local file close, and remote CLOSE.
    public func download(
        _ path: SFTPPath, maximumBytes: UInt64 = maximumDownloadBytes,
        progress: @escaping @Sendable (SFTPDownloadProgress) async -> Void = { _ in }
    ) async throws -> SFTPDownload {
        try await operation {
            let limit = min(maximumBytes, Self.maximumDownloadBytes)
            let initial = try await readInfo(for: path)
            guard initial.kind == .regular else { throw DirectSFTPError.unsupportedFile }
            if let size = initial.size, size > limit { throw DirectSFTPError.tooLarge }
            let handle = try await openFile(path, flags: .read)
            var location: SFTPDownloadLocation?
            do {
                let count: UInt64 = try await withHandle(handle) { handleField in
                    let snapshot = try await readOpenFileInfo(handleField)
                    guard snapshot.kind == .regular else { throw DirectSFTPError.unsupportedFile }
                    if let size = snapshot.size, size > limit { throw DirectSFTPError.tooLarge }
                    try Self.checkUnchanged(initial, snapshot)
                    let expected = snapshot.size ?? initial.size
                    let target = try SFTPDownloadLocation.create(for: path.name)
                    location = target
                    let written = try await receiveFile(to: target, using: handleField, expected: expected,
                                                        maximumBytes: limit, progress: progress)
                    let final = try await readOpenFileInfo(handleField)
                    try Self.checkUnchanged(snapshot, final)
                    guard final.size.map({ $0 == written }) ?? true else { throw DirectSFTPError.fileChanged }
                    return written
                }
                try Task.checkCancellation()
                guard let location else { throw DirectSFTPError.localIO }
                return SFTPDownload(directory: location.directory, fileURL: location.file, byteCount: count)
            } catch {
                location?.remove()
                throw error
            }
        }
    }

    private func receiveFile(
        to target: SFTPDownloadLocation, using handleField: ByteBuffer, expected: UInt64?, maximumBytes: UInt64,
        progress: @Sendable (SFTPDownloadProgress) async -> Void
    ) async throws -> UInt64 {
        let output: FileHandle
        do { output = try FileHandle(forWritingTo: target.file) } catch { throw DirectSFTPError.localIO }
        var outputOpen = true
        defer { if outputOpen { try? output.close() } }
        var count: UInt64 = 0
        var lastReported: UInt64 = 0
        await progress(.init(receivedBytes: 0, totalBytes: expected))
        let clock = ContinuousClock()
        let deadline = clock.now + Self.transferTimeout
        while clock.now < deadline {
            let cap = min(maximumBytes, expected ?? maximumBytes)
            // At the cap a one-byte request distinguishes exactly full (EOF) from extra data.
            let requested = Int(max(1, min(UInt64(Self.transferChunk), cap - count)))
            guard let bytes = try await readChunk(handleField, offset: count, length: requested) else {
                if let expected, count != expected { throw DirectSFTPError.fileChanged }
                do { try output.close() } catch { throw DirectSFTPError.localIO }
                outputOpen = false
                if count != lastReported { await progress(.init(receivedBytes: count, totalBytes: expected)) }
                return count
            }
            let length = UInt64(bytes.readableBytes)
            guard length <= maximumBytes - count else { throw DirectSFTPError.tooLarge }
            guard length <= cap - count else { throw DirectSFTPError.fileChanged }
            do { try output.write(contentsOf: Data(bytes.readableBytesView)) } catch { throw DirectSFTPError.localIO }
            count += length
            if count - lastReported >= 256 * 1024 {
                lastReported = count
                await progress(.init(receivedBytes: count, totalBytes: expected))
            }
        }
        throw DirectSFTPError.timedOut
    }

    func readOpenFileInfo(_ handleField: ByteBuffer) async throws -> SFTPFileInfo {
        var reply = try await transfer.exchange(.fstat, fields: handleField)
        return try reply.readInfo()
    }

    static func checkUnchanged(_ before: SFTPFileInfo, _ after: SFTPFileInfo) throws {
        guard before.kind == after.kind else { throw DirectSFTPError.fileChanged }
        if let before = before.size, let after = after.size, before != after { throw DirectSFTPError.fileChanged }
        if let before = before.modifiedAtSeconds, let after = after.modifiedAtSeconds, before != after {
            throw DirectSFTPError.fileChanged
        }
    }

    func readInfo(for path: SFTPPath, followLinks: Bool = true) async throws -> SFTPFileInfo {
        var argument = ByteBuffer()
        argument.writeSFTPText(path.value)
        var reply = try await transfer.exchange(followLinks ? .stat : .lstat, fields: argument)
        return try reply.readInfo()
    }

    func withHandle<T>(_ handle: ByteBuffer, work: (ByteBuffer) async throws -> T) async throws -> T {
        var field = ByteBuffer()
        field.writeSFTPField(handle)
        let value: T
        do { value = try await work(field) }
        catch {
            if error as? DirectSFTPError == .invalidResponse || Task.isCancelled {
                transfer.close()
            } else {
                do {
                    var reply = try await transfer.exchange(.close, fields: field)
                    try reply.requireOK()
                } catch { transfer.close() }
            }
            throw error
        }
        var reply = try await transfer.exchange(.close, fields: field)
        do { try reply.requireOK() } catch { transfer.close(); throw error }
        return value
    }

    func operation<T>(_ work: () async throws -> T) async throws -> T {
        guard !busy else { throw DirectSFTPError.busy }
        busy = true
        defer { busy = false }
        do {
            try Task.checkCancellation()
            let result = try await work()
            try Task.checkCancellation()
            return result
        } catch {
            if Task.isCancelled || error as? DirectSFTPError == .invalidResponse {
                transfer.close()
            }
            try Task.checkCancellation()
            throw error
        }
    }
}
