import CoreFoundation
import CryptoKit
import Foundation
import NIOCore

public struct SFTPTextDocument: Sendable {
    public static let maximumBytes = 2 * 1024 * 1024
    public enum Encoding: Sendable { case utf8, gb18030 }

    public let path: SFTPPath
    public let text: String
    public let encoding: Encoding

    fileprivate let target: SFTPPath
    let metadata: SFTPFileInfo
    let digest: SHA256.Digest
    fileprivate let hasBOM: Bool
    fileprivate let usesCRLF: Bool

    init(path: SFTPPath, target: SFTPPath, metadata: SFTPFileInfo, bytes: Data) throws {
        guard !bytes.prefix(8192).contains(0) else { throw DirectSFTPError.binaryFile }
        self.path = path
        self.target = target
        self.metadata = metadata
        digest = SHA256.hash(data: bytes)
        let bom: [UInt8] = [0xef, 0xbb, 0xbf]
        hasBOM = bytes.starts(with: bom)
        let payload = hasBOM ? bytes.dropFirst(bom.count) : bytes
        let decoded: String
        if let utf8 = String(data: payload, encoding: .utf8) {
            decoded = utf8
            encoding = .utf8
        } else {
            let gb18030 = CFStringEncoding(CFStringEncodings.GB_18030_2000.rawValue)
            let encoding = String.Encoding(rawValue: CFStringConvertEncodingToNSStringEncoding(gb18030))
            guard let chinese = String(data: payload, encoding: encoding) else {
                throw DirectSFTPError.unsupportedEncoding
            }
            decoded = chinese
            self.encoding = .gb18030
        }
        var crlf = 0
        var other = 0
        var previousCR = false
        for byte in decoded.utf8 {
            if byte == 10 && previousCR { crlf += 1; other -= 1 }
            else if byte == 10 || byte == 13 { other += 1 }
            previousCR = byte == 13
        }
        usesCRLF = crlf > other
        text = Self.normalized(decoded)
    }

    func encoded(_ text: String) throws -> Data {
        guard encoding == .utf8 else { throw DirectSFTPError.unsupportedEncoding }
        let normalized = Self.normalized(text)
        let converted = usesCRLF ? normalized.replacingOccurrences(of: "\n", with: "\r\n") : normalized
        let prefix: [UInt8] = hasBOM ? [0xef, 0xbb, 0xbf] : []
        guard converted.utf8.count <= Self.maximumBytes - prefix.count else { throw DirectSFTPError.tooLarge }
        var data = Data(prefix)
        data.append(contentsOf: converted.utf8)
        return data
    }

    private static func normalized(_ text: String) -> String {
        text.replacingOccurrences(of: "\r\n", with: "\n").replacingOccurrences(of: "\r", with: "\n")
    }
}

extension DirectSFTPClient {
    public func openText(_ path: SFTPPath) async throws -> SFTPTextDocument {
        try await operation {
            let target = try await resolvePath(path.value)
            let (data, info) = try await readTextBytes(target)
            return try SFTPTextDocument(path: path, target: target, metadata: info, bytes: data)
        }
    }

    /// Keep the editor's original encoding and line ending style, and recheck the remote
    /// bytes before publishing the replacement.
    public func saveText(_ document: SFTPTextDocument, text: String, replacingChangedFile: Bool = false) async throws {
        let nextBytes = try document.encoded(text)
        try await operation {
            guard try await resolvePath(document.path.value) == document.target else {
                throw DirectSFTPError.fileChanged
            }
            let (baselineBytes, baselineInfo) = try await readTextBytes(document.target)
            let baselineDigest = SHA256.hash(data: baselineBytes)
            if !replacingChangedFile {
                guard baselineInfo == document.metadata, baselineDigest == document.digest else {
                    throw DirectSFTPError.fileChanged
                }
            }
            let target = document.target
            try await replaceFile(target, existing: baselineInfo, beforeCommit: {
                guard try await self.resolvePath(document.path.value) == target else {
                    throw DirectSFTPError.fileChanged
                }
                let (current, metadata) = try await self.readTextBytes(target)
                guard metadata == baselineInfo, SHA256.hash(data: current) == baselineDigest else {
                    throw DirectSFTPError.fileChanged
                }
            }) { fields in
                try await self.writeTextBytes(nextBytes, to: fields)
            }
        }
    }

    public func saveTextCopy(_ document: SFTPTextDocument, text: String, named name: String) async throws {
        let data = try document.encoded(text)
        try await operation {
            guard let parent = document.path.parent else { throw DirectSFTPError.invalidPath }
            let target = try await resolveEntry(parent.child(name))
            try await requireAbsent(target)
            let handle = try await openFile(target, flags: [.read, .write, .create, .exclusive], permissions: 0o600)
            try await withHandle(handle) { fields in
                try await writeTextBytes(data, to: fields)
            }
        }
    }

    private func writeTextBytes(_ bytes: Data, to fields: ByteBuffer) async throws {
        let deadline = ContinuousClock.now + .seconds(90)
        var offset = 0
        while offset < bytes.count {
            guard ContinuousClock.now < deadline else { throw DirectSFTPError.timedOut }
            let end = min(offset + Self.transferChunk, bytes.count)
            try await writeChunk(fields, offset: UInt64(offset), bytes: bytes.subdata(in: offset..<end))
            offset = end
        }
        try await verifyFile(fields, size: UInt64(bytes.count), digest: SHA256.hash(data: bytes),
                             deadline: deadline, progress: { _ in })
    }

    private func readTextBytes(_ path: SFTPPath) async throws -> (Data, SFTPFileInfo) {
        let limit = UInt64(SFTPTextDocument.maximumBytes)
        let initial = try await readInfo(for: path, followLinks: false)
        guard initial.kind == .regular else { throw DirectSFTPError.unsupportedFile }
        guard initial.size.map({ $0 <= limit }) ?? true else { throw DirectSFTPError.tooLarge }
        let handle = try await openFile(path, flags: .read)
        return try await withHandle(handle) { fields in
            let snapshot = try await readOpenFileInfo(fields)
            try Self.checkUnchanged(initial, snapshot)
            let size = snapshot.size ?? initial.size
            guard size.map({ $0 <= limit }) ?? true else { throw DirectSFTPError.tooLarge }
            let cap = size ?? limit
            let deadline = ContinuousClock.now + .seconds(90)
            var bytes = Data()
            while ContinuousClock.now < deadline {
                let length = max(1, min(Self.transferChunk, Int(cap) - bytes.count))
                guard let chunk = try await readChunk(fields, offset: UInt64(bytes.count), length: length) else {
                    let final = try await readOpenFileInfo(fields)
                    try Self.checkUnchanged(snapshot, final)
                    guard (size ?? final.size).map({ $0 == bytes.count }) ?? true else {
                        throw DirectSFTPError.fileChanged
                    }
                    return (bytes, final)
                }
                guard chunk.readableBytes <= Int(cap) - bytes.count else {
                    throw size == nil ? DirectSFTPError.tooLarge : DirectSFTPError.fileChanged
                }
                bytes.append(contentsOf: chunk.readableBytesView)
            }
            throw DirectSFTPError.timedOut
        }
    }
}
