import CryptoKit
import Foundation
import NIOCore

struct SFTPOpenFlags: OptionSet {
    let rawValue: UInt32
    static let read = Self(rawValue: 1)
    static let write = Self(rawValue: 2)
    static let create = Self(rawValue: 8)
    static let exclusive = Self(rawValue: 32)
}

extension DirectSFTPClient {
    public static let maximumUploadBytes: UInt64 = 500 * 1024 * 1024

    /// Create a new remote file, safely replace it, or verify its complete prefix before resuming.
    /// An interrupted creation or resume can leave a partial file for a subsequent explicit resume.
    public func upload(
        _ source: URL, to destination: SFTPPath, policy: SFTPUploadPolicy = .create,
        progress: @escaping @Sendable (SFTPUploadProgress) async -> Void = { _ in }
    ) async throws {
        try await operation {
            let input = try openLocalFile(source)
            defer { try? input.close() }
            let size: UInt64
            do {
                size = try input.seekToEnd()
                try input.seek(toOffset: 0)
            } catch { throw DirectSFTPError.localIO }
            guard size <= Self.maximumUploadBytes else { throw DirectSFTPError.tooLarge }
            let target = try await resolveEntry(destination)
            let deadline = ContinuousClock.now + Self.transferTimeout
            switch policy {
            case .create:
                try await requireAbsent(target)
                let handle = try await openFile(target, flags: [.read, .write, .create, .exclusive])
                try await withHandle(handle) { fields in
                    try await sendFile(fields, input: input, size: size, prefix: 0, deadline: deadline, progress: progress)
                }
            case .resume(let existing):
                try await requireExistingFile(target, matching: existing)
                guard let prefix = existing.size, prefix > 0, prefix < size else {
                    throw DirectSFTPError.fileChanged
                }
                let handle = try await openFile(target, flags: [.read, .write])
                try await withHandle(handle) { fields in
                    guard try await readOpenFileInfo(fields) == existing else { throw DirectSFTPError.fileChanged }
                    try await requireExistingFile(target, matching: existing)
                    try await sendFile(fields, input: input, size: size, prefix: prefix,
                                       deadline: deadline, progress: progress, beforeWriting: {
                        try await self.requireExistingFile(target, matching: existing)
                    })
                }
            case .replace(let existing):
                try await replaceFile(target, existing: existing) { fields in
                    try await self.sendFile(fields, input: input, size: size, prefix: 0,
                                            deadline: deadline, progress: progress)
                }
            }
        }
    }

    func resolveEntry(_ path: SFTPPath) async throws -> SFTPPath {
        guard let parent = path.parent else { throw DirectSFTPError.invalidPath }
        return try await resolvePath(parent.value).child(path.name)
    }

    func requireAbsent(_ path: SFTPPath) async throws {
        do {
            _ = try await readInfo(for: path, followLinks: false)
            throw DirectSFTPError.alreadyExists
        } catch DirectSFTPError.notFound {}
    }

    func requireExistingFile(_ path: SFTPPath, matching expected: SFTPFileInfo) async throws {
        guard expected.kind == .regular else { throw DirectSFTPError.unsupportedFile }
        do {
            guard try await resolveEntry(path) == path,
                  try await readInfo(for: path, followLinks: false) == expected else {
                throw DirectSFTPError.fileChanged
            }
        } catch DirectSFTPError.notFound { throw DirectSFTPError.fileChanged }
    }

    func openFile(_ path: SFTPPath, flags: SFTPOpenFlags, permissions: UInt32? = nil) async throws -> ByteBuffer {
        var fields = ByteBuffer()
        fields.writeSFTPText(path.value)
        fields.writeInteger(flags.rawValue)
        fields.writeInteger(UInt32(permissions == nil ? 0 : 4))
        if let permissions { fields.writeInteger(permissions) }
        var reply = try await transfer.exchange(.open, fields: fields)
        return try reply.readHandle()
    }

    func readChunk(_ fields: ByteBuffer, offset: UInt64, length: Int) async throws -> ByteBuffer? {
        var fields = fields
        fields.writeInteger(offset)
        fields.writeInteger(UInt32(length))
        var reply = try await transfer.exchange(.read, fields: fields)
        return try reply.readData(requested: length)
    }

    func writeChunk(_ fields: ByteBuffer, offset: UInt64, bytes: Data) async throws {
        var fields = fields
        fields.writeInteger(offset)
        fields.writeInteger(UInt32(bytes.count))
        fields.writeBytes(bytes)
        var reply = try await transfer.exchange(.write, fields: fields)
        try reply.requireOK()
    }

    func replaceFile(
        _ target: SFTPPath, existing: SFTPFileInfo,
        beforeCommit: () async throws -> Void = {},
        write: (ByteBuffer) async throws -> Void
    ) async throws {
        guard try await transfer.canReplaceFile() else { throw DirectSFTPError.unsupportedReplacement }
        guard let parent = target.parent else { throw DirectSFTPError.invalidPath }
        try await requireExistingFile(target, matching: existing)
        let temporary = try parent.child(".cloudssh-upload-" + UUID().uuidString.lowercased())
        let handle = try await openFile(temporary, flags: [.read, .write, .create, .exclusive], permissions: 0o600)
        do {
            try await withHandle(handle) { fields in
                try await write(fields)
                if let permissions = existing.permissions {
                    var update = fields
                    update.writeInteger(UInt32(4))
                    update.writeInteger(permissions & 0o777)
                    var reply = try await transfer.exchange(.fsetstat, fields: update)
                    try reply.requireOK()
                }
            }
            try await requireExistingFile(target, matching: existing)
            try await beforeCommit()
            var fields = ByteBuffer()
            fields.writeSFTPText("posix-rename@openssh.com")
            fields.writeSFTPText(temporary.value)
            fields.writeSFTPText(target.value)
            var reply = try await transfer.exchange(.extended, fields: fields)
            try reply.requireOK()
        } catch {
            if !Task.isCancelled { try? await pathCommand(.remove, temporary) }
            throw error
        }
    }

    func verifyFile(
        _ fields: ByteBuffer, size: UInt64, digest: SHA256.Digest,
        deadline: ContinuousClock.Instant,
        progress: @Sendable (SFTPUploadProgress) async -> Void
    ) async throws {
        let initial = try await readOpenFileInfo(fields)
        guard initial.kind == .regular, initial.size.map({ $0 == size }) ?? true else {
            throw DirectSFTPError.fileChanged
        }
        await progress(.init(stage: .verifying, processedBytes: 0, totalBytes: size))
        var hash = SHA256()
        var offset: UInt64 = 0
        var lastReported: UInt64 = 0
        while offset < size {
            guard ContinuousClock.now < deadline else { throw DirectSFTPError.timedOut }
            let length = Int(min(UInt64(Self.transferChunk), size - offset))
            guard let data = try await readChunk(fields, offset: offset, length: length) else {
                throw DirectSFTPError.fileChanged
            }
            hash.update(data: Data(data.readableBytesView))
            offset += UInt64(data.readableBytes)
            if offset - lastReported >= 256 * 1024 || offset == size {
                lastReported = offset
                await progress(.init(stage: .verifying, processedBytes: offset, totalBytes: size))
            }
        }
        guard try await readChunk(fields, offset: size, length: 1) == nil else { throw DirectSFTPError.fileChanged }
        try Self.checkUnchanged(initial, try await readOpenFileInfo(fields))
        guard hash.finalize() == digest else { throw DirectSFTPError.checksumMismatch }
    }

    private func sendFile(
        _ fields: ByteBuffer, input: FileHandle, size: UInt64, prefix: UInt64,
        deadline: ContinuousClock.Instant, progress: @Sendable (SFTPUploadProgress) async -> Void,
        beforeWriting: () async throws -> Void = {}
    ) async throws {
        var hash = SHA256()
        if prefix > 0 {
            await progress(.init(stage: .checkingPrefix, processedBytes: 0, totalBytes: prefix))
            var offset: UInt64 = 0
            var lastReported: UInt64 = 0
            while offset < prefix {
                guard ContinuousClock.now < deadline else { throw DirectSFTPError.timedOut }
                let length = Int(min(UInt64(Self.transferChunk), prefix - offset))
                guard let remote = try await readChunk(fields, offset: offset, length: length) else {
                    throw DirectSFTPError.fileChanged
                }
                let local = try readLocalChunk(input, size: remote.readableBytes)
                guard local.elementsEqual(remote.readableBytesView) else { throw DirectSFTPError.checksumMismatch }
                hash.update(data: local)
                offset += UInt64(local.count)
                if offset - lastReported >= 256 * 1024 || offset == prefix {
                    lastReported = offset
                    await progress(.init(stage: .checkingPrefix, processedBytes: offset, totalBytes: prefix))
                }
            }
            guard try await readOpenFileInfo(fields).size == prefix else { throw DirectSFTPError.fileChanged }
        }
        try await beforeWriting()
        var offset = prefix
        var lastReported = offset
        await progress(.init(stage: .writing, processedBytes: offset, totalBytes: size))
        while offset < size {
            guard ContinuousClock.now < deadline else { throw DirectSFTPError.timedOut }
            let length = Int(min(UInt64(Self.transferChunk), size - offset))
            let bytes = try readLocalChunk(input, size: length)
            try await writeChunk(fields, offset: offset, bytes: bytes)
            hash.update(data: bytes)
            offset += UInt64(bytes.count)
            if offset - lastReported >= 256 * 1024 || offset == size {
                lastReported = offset
                await progress(.init(stage: .writing, processedBytes: offset, totalBytes: size))
            }
        }
        guard try readLocalChunk(input, size: 1, allowEOF: true).isEmpty else {
            throw DirectSFTPError.fileChanged
        }
        try await verifyFile(fields, size: size, digest: hash.finalize(), deadline: deadline, progress: progress)
    }

    private func openLocalFile(_ source: URL) throws -> FileHandle {
        do {
            guard source.isFileURL, try source.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile == true else {
                throw DirectSFTPError.unsupportedFile
            }
            return try FileHandle(forReadingFrom: source)
        } catch let error as DirectSFTPError { throw error }
        catch { throw DirectSFTPError.localIO }
    }

    private func readLocalChunk(_ input: FileHandle, size: Int, allowEOF: Bool = false) throws -> Data {
        let bytes: Data
        do { bytes = try input.read(upToCount: size) ?? Data() }
        catch { throw DirectSFTPError.localIO }
        guard bytes.count == size || (allowEOF && bytes.isEmpty) else { throw DirectSFTPError.fileChanged }
        return bytes
    }
}
