import CryptoKit
import Darwin
import Foundation
import zlib

public enum TerminalFileTransferError: Error, Equatable, Sendable {
    case invalidFile, tooLarge, localIO, protocolMismatch, invalidData, checksumMismatch, peerRejected, timedOut, closed
}

public enum TerminalFileTransferRequest: Sendable {
    case upload(URL)
    case download(remotePath: String)
}

public struct TerminalFileTransferProgress: Sendable {
    public let processed: UInt64
    public let total: UInt64
}

public struct TerminalFileTransferReport: Sendable {
    public enum Outcome: Sendable {
        case completed(SFTPDownload?)
        case cancelled
        case failed(TerminalFileTransferError)
    }

    public let outcome: Outcome
    public let terminalTail: Data
}

/// An opt-in stream created for one explicitly requested transfer. Terminal output bypasses
/// this stream when the user has no active transfer.
public final class TerminalFileTransferInput: @unchecked Sendable {
    fileprivate enum Event: Sendable { case bytes(Data), cancel }
    fileprivate let stream: AsyncThrowingStream<Event, any Error>
    private let continuation: AsyncThrowingStream<Event, any Error>.Continuation
    private let lock = NSLock()
    private var lastReceived = ContinuousClock.now
    private var shellRestored = false
    private var shellTail = Data()
    private var queuedBytes = 0

    public init() {
        (stream, continuation) = AsyncThrowingStream.makeStream(bufferingPolicy: .bufferingOldest(256))
    }

    public func feed(_ data: Data) {
        guard !data.isEmpty else { return }
        guard data.count <= 128 * 1024 else {
            finish(.invalidData)
            return
        }
        lock.withLock {
            lastReceived = ContinuousClock.now
            if shellRestored {
                // Events arriving during the switch back belong to the interactive shell.
                if data.count <= 256 * 1024 - shellTail.count { shellTail.append(data) }
            } else {
                guard data.count <= 512 * 1024 - queuedBytes else {
                    finish(.invalidData)
                    return
                }
                switch continuation.yield(.bytes(data)) {
                case .enqueued: queuedBytes += data.count
                case .dropped: finish(.invalidData)
                case .terminated: break
                @unknown default: finish(.invalidData)
                }
            }
        }
    }

    public func cancel() {
        if case .dropped = continuation.yield(.cancel) { finish(.invalidData) }
    }

    public func finish(_ error: TerminalFileTransferError = .closed) {
        continuation.finish(throwing: error)
    }

    public func takeShellTail() -> Data {
        lock.withLock {
            defer { shellTail = Data() }
            return shellTail
        }
    }

    fileprivate func restoreShell() {
        lock.withLock {
            shellRestored = true
            continuation.finish()
        }
    }

    fileprivate var idle: Duration { lock.withLock { lastReceived.duration(to: .now) } }

    fileprivate func didRead(_ count: Int) { lock.withLock { queuedBytes -= count } }
}

/// Bounded ordinary-file subset of trzsz protocol v1. The Swift reader advertises
/// line mode explicitly and negotiates unsupported variants away before any file records.
public enum TerminalFileTransfer {
    public static let maximumFileBytes: UInt64 = 500 * 1024 * 1024
    private static let chunkSize = 64 * 1024
    private static let shellMarkerPrefix = "_CSSH_"
    private typealias Write = @Sendable (Data) async throws -> Void
    private typealias Progress = @Sendable (TerminalFileTransferProgress) async -> Void

    public static func perform(
        _ request: TerminalFileTransferRequest,
        input: TerminalFileTransferInput,
        send: @escaping @Sendable (Data) async throws -> Void,
        progress: @escaping @Sendable (TerminalFileTransferProgress) async -> Void = { _ in }
    ) async throws -> TerminalFileTransferReport {
        try await withThrowingTaskGroup(of: TerminalFileTransferReport.self) { group in
            group.addTask { try await configure(request, input: input, send: send, progress: progress) }
            group.addTask {
                let deadline = ContinuousClock.now + .seconds(900)
                while ContinuousClock.now < deadline && input.idle < .seconds(25) {
                    try await Task.sleep(for: .seconds(1))
                }
                throw TerminalFileTransferError.timedOut
            }
            defer { group.cancelAll() }
            guard let report = try await group.next() else { throw TerminalFileTransferError.closed }
            return report
        }
    }

    private static func configure(
        _ request: TerminalFileTransferRequest, input: TerminalFileTransferInput, send: Write, progress: Progress
    ) async throws -> TerminalFileTransferReport {
        let command: String
        let source: FileHandle?
        let sourceInfo: (name: String, bytes: UInt64)?
        let markerCondition: UInt8
        switch request {
        case .upload(let url):
            let opened = try openLocalFile(url)
            source = opened.handle
            sourceInfo = (opened.name, opened.size)
            command = "trz -q -B 64K -t 15"
            markerCondition = 82 // R
        case .download(let path):
            command = "tsz -q -B 64K -t 15 -- " + (try literalPath(path))
            source = nil
            sourceInfo = nil
            markerCondition = 83 // S
        }
        defer { try? source?.close() }
        let token = UUID().uuidString.replacingOccurrences(of: "-", with: "").prefix(24)
        let completion = Data("\(shellMarkerPrefix)\(token)__".utf8)
        // Splitting the marker in the source command prevents a terminal's echo from
        // being mistaken for the command having exited.
        let suffix = "; printf '\\n\(shellMarkerPrefix)%s__\\n' '\(token)'\r"
        var reader = TransferReader(input: input, completion: completion)
        try await write(Data((command + suffix).utf8), send: send)

        var activated = false
        do {
            try await reader.awaitMarker(direction: markerCondition)
            activated = true
            let action = #"{"lang":"swift","version":"1.2.0","confirm":true,"newline":"\n","protocol":1,"binary":false,"support_dir":false}"#
            try await writePayload("ACT", Data(action.utf8), send: send)
            let configuration = try JSONDecoder().decode(Configuration.self, from: try await reader.payload("CFG", limit: 4096))
            guard configuration.isSupported else { throw TerminalFileTransferError.protocolMismatch }
            let completed: SFTPDownload?
            if let source, let sourceInfo {
                try await upload(source, name: sourceInfo.name, count: sourceInfo.bytes, reader: &reader, send: send, progress: progress)
                completed = nil
            } else {
                completed = try await download(reader: &reader, send: send, progress: progress)
            }
            try await writePayload("EXIT", Data("Transfer complete".utf8), send: send)
            let tail = try await reader.restoreShell()
            return TerminalFileTransferReport(outcome: .completed(completed), terminalTail: tail)
        } catch TransferSignal.commandEnded {
            return TerminalFileTransferReport(outcome: .failed(.peerRejected), terminalTail: try await reader.drainShellTail())
        } catch TransferSignal.cancelled {
            guard activated else { throw CancellationError() }
            try await writePayload("fail", Data("Stopped and deleted".utf8), send: send)
            return TerminalFileTransferReport(outcome: .cancelled, terminalTail: try await reader.restoreShell())
        } catch let error {
            guard activated, !Task.isCancelled else { throw error }
            let failure = error as? TerminalFileTransferError ?? .invalidData
            if failure != .peerRejected { try await writePayload("fail", Data("Stopped and deleted".utf8), send: send) }
            return TerminalFileTransferReport(outcome: .failed(failure), terminalTail: try await reader.restoreShell())
        }
    }

    private static func upload(
        _ source: FileHandle, name: String, count: UInt64, reader: inout TransferReader, send: Write, progress: Progress
    ) async throws {
        try await write(Data("#NUM:1\n".utf8), send: send)
        try await reader.expectInteger(1)
        try await writePayload("NAME", Data(name.utf8), send: send)
        _ = try safeFilename(try await reader.payload("SUCC", limit: 255))
        try await write(Data("#SIZE:\(count)\n".utf8), send: send)
        try await reader.expectInteger(count)
        var hasher = Insecure.MD5()
        var sent: UInt64 = 0
        var lastReport: UInt64 = 0
        await progress(.init(processed: sent, total: count))
        while sent < count {
            let expected = Int(min(UInt64(chunkSize), count - sent))
            let data: Data
            do { data = try source.read(upToCount: expected) ?? Data() }
            catch { throw TerminalFileTransferError.localIO }
            guard data.count == expected else { throw TerminalFileTransferError.localIO }
            try await writePayload("DATA", data, send: send)
            try await reader.expectInteger(UInt64(expected))
            hasher.update(data: data)
            sent += UInt64(expected)
            if sent == count || sent - lastReport >= 256 * 1024 {
                lastReport = sent
                await progress(.init(processed: sent, total: count))
            }
        }
        do {
            guard try source.read(upToCount: 1)?.isEmpty ?? true else { throw TerminalFileTransferError.localIO }
        } catch { throw TerminalFileTransferError.localIO }
        let digest = Data(hasher.finalize())
        try await writePayload("MD5", digest, send: send)
        guard try await reader.payload("SUCC", limit: 16) == digest else { throw TerminalFileTransferError.checksumMismatch }
    }

    private static func download(
        reader: inout TransferReader, send: Write, progress: Progress
    ) async throws -> SFTPDownload {
        guard try await reader.integer("NUM") == 1 else { throw TerminalFileTransferError.protocolMismatch }
        try await write(Data("#SUCC:1\n".utf8), send: send)
        let name = try safeFilename(try await reader.payload("NAME", limit: 255))
        let location = try SFTPDownloadLocation.create(for: name)
        var completed = false
        defer { if !completed { location.remove() } }
        let sink: FileHandle
        do { sink = try FileHandle(forWritingTo: location.file) }
        catch { throw TerminalFileTransferError.localIO }
        defer { try? sink.close() }
        try await writePayload("SUCC", Data(location.file.lastPathComponent.utf8), send: send)
        let count = try await reader.integer("SIZE")
        guard count <= maximumFileBytes else { throw TerminalFileTransferError.tooLarge }
        try await write(Data("#SUCC:\(count)\n".utf8), send: send)
        var hasher = Insecure.MD5()
        var received: UInt64 = 0
        var lastReport: UInt64 = 0
        await progress(.init(processed: received, total: count))
        while received < count {
            let limit = Int(min(UInt64(chunkSize), count - received))
            let data = try await reader.payload("DATA", limit: limit)
            guard !data.isEmpty else { throw TerminalFileTransferError.invalidData }
            do { try sink.write(contentsOf: data) }
            catch { throw TerminalFileTransferError.localIO }
            hasher.update(data: data)
            received += UInt64(data.count)
            try await write(Data("#SUCC:\(data.count)\n".utf8), send: send)
            if received == count || received - lastReport >= 256 * 1024 {
                lastReport = received
                await progress(.init(processed: received, total: count))
            }
        }
        let digest = Data(hasher.finalize())
        guard try await reader.payload("MD5", limit: 16) == digest else { throw TerminalFileTransferError.checksumMismatch }
        do { try sink.close() }
        catch { throw TerminalFileTransferError.localIO }
        try await writePayload("SUCC", digest, send: send)
        completed = true
        return SFTPDownload(directory: location.directory, fileURL: location.file, byteCount: received)
    }

    private static func openLocalFile(_ url: URL) throws -> (handle: FileHandle, name: String, size: UInt64) {
        guard url.isFileURL else { throw TerminalFileTransferError.invalidFile }
        let name = try safeFilename(Data(url.lastPathComponent.utf8))
        let descriptor = url.withUnsafeFileSystemRepresentation {
            $0.map { open($0, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC) } ?? -1
        }
        guard descriptor >= 0 else { throw TerminalFileTransferError.localIO }
        var info = stat()
        guard fstat(descriptor, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG, info.st_size >= 0 else {
            _ = Darwin.close(descriptor)
            throw TerminalFileTransferError.invalidFile
        }
        let size = UInt64(info.st_size)
        guard size <= maximumFileBytes else {
            _ = Darwin.close(descriptor)
            throw TerminalFileTransferError.tooLarge
        }
        return (FileHandle(fileDescriptor: descriptor, closeOnDealloc: true), name, size)
    }

    private static func literalPath(_ path: String) throws -> String {
        guard !path.isEmpty, path.utf8.count <= 1024, !path.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains),
              !path.unicodeScalars.contains(where: CharacterSet.newlines.contains) else {
            throw TerminalFileTransferError.invalidFile
        }
        return "'" + path.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    private static func safeFilename(_ data: Data) throws -> String {
        guard (1...255).contains(data.count), let name = String(data: data, encoding: .utf8),
              name != ".", name != "..", !name.contains("/"), !name.contains("\\"),
              !name.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains),
              !name.unicodeScalars.contains(where: CharacterSet.newlines.contains) else {
            throw TerminalFileTransferError.invalidFile
        }
        return name
    }

    private static func write(_ data: Data, send: Write) async throws {
        var offset = data.startIndex
        while offset < data.endIndex {
            let next = min(offset + 32 * 1024, data.endIndex)
            try await send(Data(data[offset..<next]))
            offset = next
        }
    }

    private static func writePayload(_ type: String, _ payload: Data, send: Write) async throws {
        let encoded = try TransferCodec.deflate(payload).base64EncodedString()
        try await write(Data("#\(type):\(encoded)\n".utf8), send: send)
    }

    private struct Configuration: Decodable {
        var protocolNumber: Int?
        var binary: Bool?
        var overwrite: Bool?
        var directory: Bool?
        var fork: Bool?
        var bufferBytes: Int?
        enum CodingKeys: String, CodingKey {
            case protocolNumber = "protocol", binary, overwrite, directory, fork, bufferBytes = "bufsize"
        }

        var isSupported: Bool {
            (protocolNumber ?? 0) <= 1 && (protocolNumber ?? 0) >= 0 && binary != true && overwrite != true
                && directory != true && fork != true && bufferBytes.map { (1...chunkSize).contains($0) } == true
        }
    }
}

private enum TransferSignal: Error {
    case commandEnded, cancelled
}

private struct TransferReader {
    var iterator: AsyncThrowingStream<TerminalFileTransferInput.Event, any Error>.Iterator
    let input: TerminalFileTransferInput
    let completion: Data
    private var buffer = Data()
    private let maximumLineBytes = 104 * 1024

    init(input: TerminalFileTransferInput, completion: Data) {
        self.input = input
        iterator = input.stream.makeAsyncIterator()
        self.completion = completion
    }

    mutating func awaitMarker(direction: UInt8) async throws {
        let prefix = Data("::TRZSZ:TRANSFER:".utf8)
        var scanned = 0
        while scanned < maximumLineBytes {
            let next = try await line()
            if next.range(of: completion) != nil { throw TransferSignal.commandEnded }
            scanned += next.count + 1
            guard let marker = next.range(of: prefix) else { continue }
            let body = next[marker.upperBound...]
            let version = body.dropFirst(2).prefix { (48...57).contains($0) || $0 == 46 }
            let parts = version.split(separator: 46, omittingEmptySubsequences: false)
            guard body.first == direction, body.dropFirst().first == 58, parts.count == 3,
                  parts.allSatisfy({ (1...6).contains($0.count) }) else { throw TerminalFileTransferError.protocolMismatch }
            return
        }
        throw TerminalFileTransferError.invalidData
    }

    mutating func payload(_ tag: String, limit: Int) async throws -> Data {
        let bytes = try await field(tag)
        guard let compressed = Data(base64Encoded: bytes) else { throw TerminalFileTransferError.invalidData }
        return try TransferCodec.inflate(compressed, limit: limit)
    }

    mutating func integer(_ tag: String) async throws -> UInt64 {
        let bytes = try await field(tag)
        guard (1...20).contains(bytes.count), bytes.allSatisfy({ (48...57).contains($0) }),
              let value = UInt64(String(decoding: bytes, as: UTF8.self)) else { throw TerminalFileTransferError.invalidData }
        return value
    }

    mutating func expectInteger(_ value: UInt64) async throws {
        guard try await integer("SUCC") == value else { throw TerminalFileTransferError.invalidData }
    }

    mutating func restoreShell() async throws -> Data {
        var skipped = 0
        while skipped <= maximumLineBytes {
            if let marker = buffer.range(of: completion) {
                buffer.removeSubrange(buffer.startIndex..<marker.upperBound)
                return try await drainShellTail()
            }
            if buffer.count > completion.count {
                let remove = buffer.count - completion.count
                skipped += remove
                buffer.removeFirst(remove)
            }
            try await appendNext(ignoreCancellationEvent: true)
        }
        throw TerminalFileTransferError.invalidData
    }

    mutating func drainShellTail() async throws -> Data {
        input.restoreShell()
        while let event = try await iterator.next() {
            if case .bytes(let data) = event {
                input.didRead(data.count)
                buffer.append(data)
            }
        }
        return buffer
    }

    private mutating func field(_ tag: String) async throws -> Data {
        let prefix = Data("#\(tag):".utf8)
        var skipped = 0
        while skipped <= maximumLineBytes {
            let next = try await line()
            skipped += next.count + 1
            if next.range(of: completion) != nil { throw TransferSignal.commandEnded }
            if let field = next.range(of: prefix, options: .backwards) {
                let suffix = next[field.upperBound...].prefix { $0 >= 32 && $0 < 127 }
                return Data(suffix)
            }
            if next.range(of: Data("#fail:".utf8)) != nil || next.range(of: Data("#FAIL:".utf8)) != nil {
                throw TerminalFileTransferError.peerRejected
            }
            if next.first == 35 { throw TerminalFileTransferError.protocolMismatch }
        }
        throw TerminalFileTransferError.invalidData
    }

    private mutating func line() async throws -> Data {
        while true {
            if let lf = buffer.firstIndex(of: 10) {
                guard buffer.distance(from: buffer.startIndex, to: lf) <= maximumLineBytes else {
                    throw TerminalFileTransferError.invalidData
                }
                let raw = buffer[..<lf]
                let result = Data(raw.last == 13 ? raw.dropLast() : raw)
                buffer.removeSubrange(buffer.startIndex...lf)
                return result
            }
            guard buffer.count <= maximumLineBytes else { throw TerminalFileTransferError.invalidData }
            try await appendNext()
        }
    }

    private mutating func appendNext(ignoreCancellationEvent: Bool = false) async throws {
        while let event = try await iterator.next() {
            try Task.checkCancellation()
            switch event {
            case .bytes(let bytes):
                input.didRead(bytes.count)
                buffer.append(bytes)
                return
            case .cancel:
                if !ignoreCancellationEvent { throw TransferSignal.cancelled }
            }
        }
        throw TerminalFileTransferError.closed
    }
}

private enum TransferCodec {
    static func inflate(_ input: Data, limit: Int) throws -> Data {
        var output = Data(count: limit + 1)
        var count = uLong(limit + 1)
        var sourceCount = uLong(input.count)
        let result = output.withUnsafeMutableBytes { dest in
            input.withUnsafeBytes { source in
                uncompress2(dest.bindMemory(to: UInt8.self).baseAddress, &count,
                            source.bindMemory(to: UInt8.self).baseAddress, &sourceCount)
            }
        }
        guard result == Z_OK, count <= limit, sourceCount == input.count else { throw TerminalFileTransferError.invalidData }
        return Data(output.prefix(Int(count)))
    }

    static func deflate(_ input: Data) throws -> Data {
        var count = compressBound(uLong(input.count))
        var output = Data(count: Int(count))
        let result = output.withUnsafeMutableBytes { dest in
            input.withUnsafeBytes { source in
                compress2(dest.bindMemory(to: UInt8.self).baseAddress, &count, source.bindMemory(to: UInt8.self).baseAddress,
                          uLong(input.count), Z_DEFAULT_COMPRESSION)
            }
        }
        guard result == Z_OK else { throw TerminalFileTransferError.invalidData }
        return Data(output.prefix(Int(count)))
    }
}
