import CloudSSHMobileCore
import CryptoKit
import Foundation

/// Operations shared by the direct SSH and authorized share file browsers.
public protocol SFTPBrowserClient: Sendable {
    var supportsVerifiedUploadResume: Bool { get async }
    func close()
    func homeDirectory() async throws -> SFTPPath
    func stat(_ path: SFTPPath) async throws -> SFTPFileInfo
    func entryInfo(_ path: SFTPPath) async throws -> SFTPFileInfo
    func list(_ path: SFTPPath) async throws -> SFTPDirectory
    func createDirectory(_ path: SFTPPath) async throws
    func createFile(_ path: SFTPPath) async throws
    func rename(_ path: SFTPPath, to name: String) async throws
    func remove(_ entries: [SFTPDirectoryEntry], recursively: Bool) async throws
    func download(_ path: SFTPPath, maximumBytes: UInt64,
                  progress: @escaping @Sendable (SFTPDownloadProgress) async -> Void) async throws -> SFTPDownload
    func upload(_ source: URL, to destination: SFTPPath, policy: SFTPUploadPolicy,
                progress: @escaping @Sendable (SFTPUploadProgress) async -> Void) async throws
    func openText(_ path: SFTPPath) async throws -> SFTPTextDocument
    func saveText(_ document: SFTPTextDocument, text: String, replacingChangedFile: Bool) async throws
    func saveTextCopy(_ document: SFTPTextDocument, text: String, named name: String) async throws
}

extension DirectSFTPClient: SFTPBrowserClient {
    public nonisolated var supportsVerifiedUploadResume: Bool { true }
}

/// Wraps the instance's device-authorized dedicated SFTP WebSocket. Binary streams are
/// strictly sequential and only accepted within a live, bounded file transfer.
public actor MobileShareSFTPClient: SFTPBrowserClient {
    private let socket: URLSessionWebSocketTask
    private var busy = false
    private var usable = true
    private var receivedHome: SFTPDirectory?
    public private(set) var supportsVerifiedUploadResume = false
    private static let downloadChunk = 128 * 1024
    private static let uploadChunk = 32 * 1024
    private static let uploadWindow: UInt64 = 256 * 1024
    private static let maximumControlFrame = 2 * 1024 * 1024

    private struct Attributes: Decodable {
        let type: String
        let size: UInt64?
        let modifiedTime, permissionsRaw: UInt32?
        var value: SFTPFileInfo {
            let kind: SFTPFileInfo.Kind = switch type {
            case "dir": .directory
            case "link": .symbolicLink
            case "file": permissionsRaw.map { $0 & 0o170000 == 0o100000 || $0 == 0 ? .regular : .other } ?? .regular
            default: .other
            }
            return .init(kind: kind, size: size, modifiedAtSeconds: modifiedTime, permissions: permissionsRaw)
        }
    }

    private struct Entry: Decodable {
        let name: String
        let attributes: Attributes
        init(from decoder: any Decoder) throws {
            name = try decoder.container(keyedBy: CodingKeys.self).decode(String.self, forKey: .name)
            attributes = try Attributes(from: decoder)
        }
        private enum CodingKeys: String, CodingKey { case name }
    }

    private struct Frame: Decodable {
        let type: String
        let id, path, code, phase: String?
        let mobileFlow: Int?
        let size, loaded, total, resumeOffset: UInt64?
        let success, isTruncated, hashMatch, resumed, verifiedUploadResume: Bool?
        let entries: [Entry]?
        let attrs: Attributes?

        func checkError() throws {
            if type == "sftp_upload_conflict" { throw DirectSFTPError.alreadyExists }
            guard type == "sftp_error" else { return }
            switch code {
            case "not_found": throw DirectSFTPError.notFound
            case "permission_denied": throw DirectSFTPError.permissionDenied
            case "file_changed": throw DirectSFTPError.fileChanged
            case "atomic_replace_unsupported": throw DirectSFTPError.unsupportedReplacement
            case "checksum_mismatch": throw DirectSFTPError.checksumMismatch
            case "unsupported_file": throw DirectSFTPError.unsupportedFile
            case "too_large": throw DirectSFTPError.tooLarge
            default: throw DirectSFTPError.remoteFailure
            }
        }
    }

    private init(socket: URLSessionWebSocketTask) { self.socket = socket }

    public static func open(in network: URLSession, request: URLRequest) async throws -> MobileShareSFTPClient {
        let socket = network.webSocketTask(with: request)
        socket.maximumMessageSize = maximumControlFrame
        let client = MobileShareSFTPClient(socket: socket)
        socket.resume()
        do {
            try await client.initialize()
            return client
        } catch {
            client.close()
            throw error
        }
    }

    public nonisolated func close() { socket.cancel(with: .normalClosure, reason: nil) }

    private func initialize() async throws {
        let frame = try await nextControl("sftp_socket_ready")
        guard frame.mobileFlow == 1 else { throw DirectSFTPError.unsupportedVersion }
        try await send(["type": "sftp_init"])
        let ready = try await nextControl("sftp_ready")
        supportsVerifiedUploadResume = ready.verifiedUploadResume == true
    }

    public func homeDirectory() async throws -> SFTPPath {
        try await operation {
            let directory = try await fetchDirectory(".")
            receivedHome = directory
            return directory.path
        }
    }

    public func list(_ path: SFTPPath) async throws -> SFTPDirectory {
        try await operation {
            if let cached = receivedHome {
                receivedHome = nil
                if cached.path == path { return cached }
            }
            return try await fetchDirectory(path.value)
        }
    }

    private func fetchDirectory(_ path: String) async throws -> SFTPDirectory {
        try await send(["type": "sftp_list", "path": path])
        let frame = try await nextControl("sftp_list_result")
        guard let value = frame.path, let entries = frame.entries, entries.count <= 2_000 else {
            throw DirectSFTPError.invalidResponse
        }
        let directory = try SFTPPath(value)
        var seen = Set<SFTPPath>()
        let files = try entries.map { entry in
            let child = try directory.child(entry.name)
            guard seen.insert(child).inserted else { throw DirectSFTPError.invalidResponse }
            return SFTPDirectoryEntry(path: child, info: entry.attributes.value)
        }
        return .init(path: directory, entries: files, truncated: frame.isTruncated == true)
    }

    public func stat(_ path: SFTPPath) async throws -> SFTPFileInfo {
        try await operation { try await fetchAttributes(path, follow: true) }
    }

    public func entryInfo(_ path: SFTPPath) async throws -> SFTPFileInfo {
        try await operation { try await fetchAttributes(path, follow: false) }
    }

    private func fetchAttributes(_ path: SFTPPath, follow: Bool) async throws -> SFTPFileInfo {
        try await send(["type": "sftp_stat", "path": path.value, "follow": follow])
        let received = try await nextControl("sftp_stat_result")
        guard received.path?.utf8.elementsEqual(path.value.utf8) == true, let attrs = received.attrs else {
            throw DirectSFTPError.invalidResponse
        }
        return attrs.value
    }

    public func createDirectory(_ path: SFTPPath) async throws {
        try await operation { try await mutate("sftp_mkdir", ["path": path.value]) }
    }

    public func createFile(_ path: SFTPPath) async throws {
        try await operation {
            try await startUpload(to: path, size: 0, policy: .create, progress: { _ in })
            try await finishUpload(to: path, size: 0, hash: SHA256.hash(data: Data()), progress: { _ in })
        }
    }

    public func rename(_ path: SFTPPath, to name: String) async throws {
        try await operation {
            guard let parent = path.parent else { throw DirectSFTPError.invalidPath }
            let target = try parent.child(name)
            if path != target { try await mutate("sftp_rename", ["oldPath": path.value, "newPath": target.value]) }
        }
    }

    public func remove(_ entries: [SFTPDirectoryEntry], recursively: Bool) async throws {
        try await operation {
            guard entries.count <= DirectSFTPClient.maximumDeletionRoots else { throw DirectSFTPError.deletionLimit }
            for entry in entries {
                guard entry.path.parent != nil else { throw DirectSFTPError.invalidPath }
                let directory = entry.info.kind == .directory
                guard !directory || recursively else { throw DirectSFTPError.unsupportedFile }
                try await mutate(directory ? "sftp_rmdir" : "sftp_delete", ["path": entry.path.value])
            }
        }
    }

    private func mutate(_ type: String, _ fields: [String: Any]) async throws {
        var command = fields
        command["type"] = type
        try await send(command)
        let frame = try await nextControl(type + "_result")
        guard frame.success == true else { throw DirectSFTPError.invalidResponse }
    }

    public func download(_ path: SFTPPath, maximumBytes: UInt64,
                         progress: @escaping @Sendable (SFTPDownloadProgress) async -> Void) async throws -> SFTPDownload {
        try await operation { try await downloadFile(path, maximumBytes: maximumBytes, progress: progress) }
    }

    private func downloadFile(_ path: SFTPPath, maximumBytes: UInt64,
                              progress: @escaping @Sendable (SFTPDownloadProgress) async -> Void) async throws -> SFTPDownload {
        let limit = min(maximumBytes, DirectSFTPClient.maximumDownloadBytes)
        let id = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
        try await send(["type": "sftp_download", "path": path.value, "id": id, "maxBytes": limit])
        let start = try await nextControl("sftp_download_start")
        guard start.id == id, let expected = start.size else { throw DirectSFTPError.invalidResponse }
        guard expected <= limit else { abandon(); throw DirectSFTPError.tooLarge }
        let location = try SFTPDownloadLocation.create(for: path.name)
        do {
            let output = try FileHandle(forWritingTo: location.file)
            defer { try? output.close() }
            let count = try await receiveDownload(to: output, id: id, expected: expected, limit: limit, progress: progress)
            try output.synchronize()
            return SFTPDownload(directory: location.directory, fileURL: location.file, byteCount: count)
        } catch {
            location.remove()
            abandon()
            throw error
        }
    }

    private func receiveDownload(to output: FileHandle, id: String, expected: UInt64, limit: UInt64,
                                 progress: @escaping @Sendable (SFTPDownloadProgress) async -> Void) async throws -> UInt64 {
        var received: UInt64 = 0
        while true {
            switch try await receive() {
            case .data(let bytes):
                guard !bytes.isEmpty, bytes.count <= Self.downloadChunk,
                      UInt64(bytes.count) <= limit - received else { throw DirectSFTPError.invalidResponse }
                if expected > 0, UInt64(bytes.count) > expected - received { throw DirectSFTPError.fileChanged }
                do { try output.write(contentsOf: bytes) } catch { throw DirectSFTPError.localIO }
                received += UInt64(bytes.count)
                try await send(["type": "sftp_download_ack", "id": id, "bytes": received])
                await progress(.init(receivedBytes: received, totalBytes: expected > 0 ? expected : nil))
            case .string(let text):
                let frame = try decode(text)
                if frame.type == "sftp_download_progress" { continue }
                guard frame.type == "sftp_download_done", frame.size == received,
                      expected == 0 || expected == received else { throw DirectSFTPError.invalidResponse }
                return received
            @unknown default: throw DirectSFTPError.invalidResponse
            }
        }
    }

    public func upload(_ source: URL, to destination: SFTPPath, policy: SFTPUploadPolicy,
                       progress: @escaping @Sendable (SFTPUploadProgress) async -> Void) async throws {
        try await operation { try await uploadFile(source, to: destination, policy: policy, progress: progress) }
    }

    private func uploadFile(_ source: URL, to destination: SFTPPath, policy: SFTPUploadPolicy,
                            baseline: SHA256.Digest? = nil,
                            progress: @escaping @Sendable (SFTPUploadProgress) async -> Void = { _ in }) async throws {
        guard source.isFileURL, (try? source.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile) == true else {
            throw DirectSFTPError.unsupportedFile
        }
        let input: FileHandle
        do { input = try FileHandle(forReadingFrom: source) }
        catch { throw DirectSFTPError.localIO }
        defer { try? input.close() }

        let size: UInt64
        do {
            size = try input.seekToEnd()
            try input.seek(toOffset: 0)
        } catch { throw DirectSFTPError.localIO }
        guard size <= DirectSFTPClient.maximumUploadBytes else { throw DirectSFTPError.tooLarge }

        var hash = SHA256()
        var offset: UInt64 = 0
        if case .resume(let existing) = policy {
            guard supportsVerifiedUploadResume else { throw DirectSFTPError.unsupportedReplacement }
            guard existing.kind == .regular, let prefix = existing.size, prefix > 0, prefix < size else {
                throw DirectSFTPError.fileChanged
            }
            offset = prefix
            hash = try await hashLocalPrefix(input, size: prefix, progress: progress)
        }
        try await startUpload(to: destination, size: size, policy: policy, baseline: baseline,
                              resumeOffset: offset, prefixHash: offset > 0 ? hash.finalize() : nil,
                              progress: progress)
        do {
            var sent = offset
            var acknowledged = offset
            await progress(.init(stage: .writing, processedBytes: sent, totalBytes: size))
            while sent < size {
                let room = Self.uploadWindow - (sent - acknowledged)
                if room == 0 {
                    let frame = try await nextControl("sftp_upload_progress")
                    guard let loaded = frame.loaded, loaded >= acknowledged, loaded <= sent else {
                        throw DirectSFTPError.invalidResponse
                    }
                    acknowledged = loaded
                    await progress(.init(stage: .writing, processedBytes: loaded, totalBytes: size))
                    continue
                }
                let length = Int(min(room, size - sent, UInt64(Self.uploadChunk)))
                let bytes = try readLocalBlock(input, length: length)
                hash.update(data: bytes)
                try Task.checkCancellation()
                try await socket.send(.data(bytes))
                sent += UInt64(bytes.count)
            }
            if let extra = try input.read(upToCount: 1), !extra.isEmpty { throw DirectSFTPError.fileChanged }
            await progress(.init(stage: .verifying, processedBytes: size, totalBytes: size))
            try await finishUpload(to: destination, size: size, hash: hash.finalize(),
                                   resumeOffset: offset, progress: progress)
        } catch {
            abandon()
            throw error
        }
    }

    private func hashLocalPrefix(
        _ input: FileHandle, size: UInt64, progress: @Sendable (SFTPUploadProgress) async -> Void
    ) async throws -> SHA256 {
        var hash = SHA256()
        var offset: UInt64 = 0
        await progress(.init(stage: .checkingPrefix, processedBytes: 0, totalBytes: size))
        while offset < size {
            try Task.checkCancellation()
            let length = Int(min(UInt64(Self.downloadChunk), size - offset))
            hash.update(data: try readLocalBlock(input, length: length))
            offset += UInt64(length)
            if offset % Self.uploadWindow == 0 || offset == size {
                await progress(.init(stage: .checkingPrefix, processedBytes: offset, totalBytes: size))
            }
        }
        return hash
    }

    private func readLocalBlock(_ input: FileHandle, length: Int) throws -> Data {
        do {
            guard let block = try input.read(upToCount: length), block.count == length else {
                throw DirectSFTPError.fileChanged
            }
            return block
        } catch let error as DirectSFTPError { throw error }
        catch { throw DirectSFTPError.localIO }
    }

    private func startUpload(
        to path: SFTPPath, size: UInt64, policy: SFTPUploadPolicy, baseline: SHA256.Digest? = nil,
        resumeOffset: UInt64 = 0, prefixHash: SHA256.Digest? = nil,
        progress: @Sendable (SFTPUploadProgress) async -> Void
    ) async throws {
        var command: [String: Any] = ["type": "sftp_upload_start", "path": path.value, "size": size]
        switch policy {
        case .create:
            break
        case .replace(let existing):
            try addExpectedTarget(existing, to: &command)
            command["overwrite"] = true
            if let baseline { command["expectedTargetHash"] = Self.hex(baseline) }
        case .resume(let existing):
            guard resumeOffset > 0, let prefixHash else { throw DirectSFTPError.fileChanged }
            try addExpectedTarget(existing, to: &command)
            command["resumeOffset"] = resumeOffset
            command["prefixSHA256"] = Self.hex(prefixHash)
        }
        try await send(command)
        while true {
            guard case .string(let text) = try await receive() else { throw DirectSFTPError.invalidResponse }
            let frame = try decode(text)
            if frame.type == "sftp_upload_verify_progress", resumeOffset > 0 {
                let update = try verificationProgress(frame, phase: "prefix", expected: resumeOffset * 2)
                await progress(update)
                continue
            }
            guard frame.type == "sftp_upload_ready",
                  frame.path?.utf8.elementsEqual(path.value.utf8) == true,
                  (frame.resumed == true) == (resumeOffset > 0),
                  (frame.resumeOffset ?? 0) == resumeOffset else {
                throw DirectSFTPError.invalidResponse
            }
            return
        }
    }

    private func addExpectedTarget(_ existing: SFTPFileInfo, to command: inout [String: Any]) throws {
        guard existing.kind == .regular, let size = existing.size,
              let modified = existing.modifiedAtSeconds, let permissions = existing.permissions else {
            throw DirectSFTPError.unsupportedReplacement
        }
        command["expectedSize"] = size
        command["expectedModifiedTime"] = modified
        command["expectedPermissions"] = permissions
    }

    private func finishUpload(
        to path: SFTPPath, size: UInt64, hash: SHA256.Digest, resumeOffset: UInt64 = 0,
        progress: @Sendable (SFTPUploadProgress) async -> Void
    ) async throws {
        try await send(["type": "sftp_upload_end", "expectedHash": Self.hex(hash)])
        while true {
            guard case .string(let text) = try await receive() else { throw DirectSFTPError.invalidResponse }
            let frame = try decode(text)
            if frame.type == "sftp_upload_progress" { continue }
            if frame.type == "sftp_upload_verify_progress", resumeOffset > 0 {
                await progress(try verificationProgress(frame, phase: "file", expected: size + resumeOffset))
                continue
            }
            guard frame.type == "sftp_upload_complete", frame.size == size,
                  frame.path?.utf8.elementsEqual(path.value.utf8) == true else { throw DirectSFTPError.invalidResponse }
            if frame.hashMatch == false || (resumeOffset > 0 && frame.hashMatch != true) {
                throw DirectSFTPError.checksumMismatch
            }
            return
        }
    }

    private func verificationProgress(_ frame: Frame, phase: String, expected: UInt64) throws -> SFTPUploadProgress {
        guard frame.phase == phase, frame.total == expected, let loaded = frame.loaded, loaded <= expected else {
            throw DirectSFTPError.invalidResponse
        }
        return .init(stage: phase == "prefix" ? .checkingPrefix : .verifying, processedBytes: loaded, totalBytes: expected)
    }

    public func openText(_ path: SFTPPath) async throws -> SFTPTextDocument {
        try await operation { try await readText(path) }
    }

    private func readText(_ path: SFTPPath) async throws -> SFTPTextDocument {
        let info = try await fetchAttributes(path, follow: false)
        guard info.kind == .regular else { throw DirectSFTPError.unsupportedFile }
        let file = try await downloadFile(path, maximumBytes: UInt64(SFTPTextDocument.maximumBytes), progress: { _ in })
        guard try await fetchAttributes(path, follow: false) == info else { throw DirectSFTPError.fileChanged }
        let bytes: Data
        do { bytes = try Data(contentsOf: file.fileURL, options: .mappedIfSafe) }
        catch { throw DirectSFTPError.localIO }
        return try SFTPTextDocument(path: path, target: path, metadata: info, bytes: bytes)
    }

    public func saveText(_ document: SFTPTextDocument, text: String, replacingChangedFile: Bool) async throws {
        try await operation {
            let baseline = replacingChangedFile ? try await readText(document.path) : document
            try await uploadText(document.encoded(text), to: document.path,
                                 policy: .replace(existing: baseline.metadata), baseline: baseline.digest)
        }
    }

    public func saveTextCopy(_ document: SFTPTextDocument, text: String, named name: String) async throws {
        try await operation {
            guard let parent = document.path.parent else { throw DirectSFTPError.invalidPath }
            try await uploadText(document.encoded(text), to: parent.child(name), policy: .create)
        }
    }

    private func uploadText(_ data: Data, to path: SFTPPath, policy: SFTPUploadPolicy,
                            baseline: SHA256.Digest? = nil) async throws {
        let staging = try SFTPDownloadLocation.create(for: path.name)
        defer { staging.remove() }
        do { try data.write(to: staging.file) }
        catch { throw DirectSFTPError.localIO }
        try await uploadFile(staging.file, to: path, policy: policy, baseline: baseline)
    }

    private static func hex(_ digest: SHA256.Digest) -> String {
        digest.map { String(format: "%02x", $0) }.joined()
    }

    private func operation<T>(_ work: () async throws -> T) async throws -> T {
        guard usable else { throw DirectSFTPError.closed }
        guard !busy else { throw DirectSFTPError.busy }
        busy = true
        defer { busy = false }
        do { return try await work() }
        catch {
            if Task.isCancelled || error as? DirectSFTPError == .invalidResponse { abandon() }
            if error is URLError { abandon(); throw DirectSFTPError.closed }
            throw error
        }
    }

    private func abandon() {
        usable = false
        close()
    }

    private func send(_ control: [String: Any]) async throws {
        try Task.checkCancellation()
        let bytes = try JSONSerialization.data(withJSONObject: control)
        guard bytes.count <= 16_384, let text = String(data: bytes, encoding: .utf8) else { throw DirectSFTPError.invalidPath }
        try await socket.send(.string(text))
    }

    private func receive() async throws -> URLSessionWebSocketTask.Message {
        let deadline = Task { [socket] in
            do { try await Task.sleep(for: .seconds(35)) } catch { return }
            socket.cancel(with: .goingAway, reason: nil)
        }
        defer { deadline.cancel() }
        return try await socket.receive()
    }

    private func nextControl(_ type: String) async throws -> Frame {
        guard case .string(let text) = try await receive() else { throw DirectSFTPError.invalidResponse }
        let frame = try decode(text)
        guard frame.type == type else { throw DirectSFTPError.invalidResponse }
        return frame
    }

    private func decode(_ text: String) throws -> Frame {
        guard text.utf8.count <= Self.maximumControlFrame,
              let frame = try? JSONDecoder().decode(Frame.self, from: Data(text.utf8)) else {
            throw DirectSFTPError.invalidResponse
        }
        try frame.checkError()
        return frame
    }
}
