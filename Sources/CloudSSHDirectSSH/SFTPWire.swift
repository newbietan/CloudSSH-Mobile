import Foundation
import NIOCore

// SFTP v3 runs inside the existing authenticated SSH connection. These are standard
// subsystem messages (not the Web client's JSON protocol).
enum SFTPMessage: UInt8 {
    case initialize = 1, version = 2
    case open = 3, close = 4, read = 5, write = 6, lstat = 7, fstat = 8, fsetstat = 10
    case opendir = 11, readdir = 12, remove = 13, mkdir = 14, rmdir = 15, realpath = 16, stat = 17, rename = 18
    case status = 101, handle = 102, data = 103, name = 104, attrs = 105
    case extended = 200
}

struct SFTPReply: Sendable {
    let type: SFTPMessage
    var payload: ByteBuffer

    mutating func status() throws -> UInt32 {
        guard type == .status else { throw DirectSFTPError.invalidResponse }
        let code: UInt32 = try payload.readSFTPInteger()
        _ = try payload.readSFTPField(limit: 16 * 1024) // Remote error text is not presented or logged.
        _ = try payload.readSFTPField(limit: 256)
        try payload.requireSFTPEnd()
        return code
    }

    mutating func requireOK() throws {
        let code = try status()
        if code != 0 { throw statusError(code) }
    }

    private mutating func require(_ expected: SFTPMessage) throws {
        if type == .status { throw statusError(try status()) }
        guard type == expected else { throw DirectSFTPError.invalidResponse }
    }

    mutating func readHandle() throws -> ByteBuffer {
        try require(.handle)
        let handle = try payload.readSFTPField(limit: 256)
        try payload.requireSFTPEnd()
        guard handle.readableBytes > 0 else { throw DirectSFTPError.invalidResponse }
        return handle
    }

    mutating func readInfo() throws -> SFTPFileInfo {
        try require(.attrs)
        let info = try payload.readSFTPAttributes()
        try payload.requireSFTPEnd()
        return info
    }

    mutating func readNames(allowEOF: Bool = false, maximum: UInt32 = 4096) throws -> [(String, SFTPFileInfo)]? {
        if type == .status, allowEOF {
            let code = try status()
            if code == 1 { return nil }
            throw statusError(code)
        }
        try require(.name)
        let count: UInt32 = try payload.readSFTPInteger()
        // At least the filename, longname and attribute flags (twelve bytes) per entry.
        guard count <= maximum, count <= payload.readableBytes / 12 else {
            throw DirectSFTPError.invalidResponse
        }
        var names: [(String, SFTPFileInfo)] = []
        names.reserveCapacity(Int(count))
        for _ in 0..<count {
            let name = try payload.readSFTPText(limit: SFTPPath.maximumBytes)
            _ = try payload.readSFTPField(limit: 16 * 1024) // `longname` is display text, not an identifier.
            names.append((name, try payload.readSFTPAttributes()))
        }
        try payload.requireSFTPEnd()
        return names
    }

    mutating func readData(requested: Int) throws -> ByteBuffer? {
        if type == .status {
            let code = try status()
            if code == 1 { return nil }
            throw statusError(code)
        }
        try require(.data)
        let bytes = try payload.readSFTPField(limit: requested)
        try payload.requireSFTPEnd()
        guard bytes.readableBytes > 0 else { throw DirectSFTPError.invalidResponse }
        return bytes
    }

    private func statusError(_ code: UInt32) -> DirectSFTPError {
        switch code {
        case 0, 1: .invalidResponse
        case 2: .notFound
        case 3: .permissionDenied
        case 11: .alreadyExists
        default: .remoteFailure
        }
    }
}

extension ByteBuffer {
    mutating func readSFTPInteger<T: FixedWidthInteger>() throws -> T {
        guard let value: T = readInteger() else { throw DirectSFTPError.invalidResponse }
        return value
    }

    mutating func readSFTPField(limit: Int) throws -> ByteBuffer {
        let length: UInt32 = try readSFTPInteger()
        guard length <= limit, let slice = readSlice(length: Int(length)) else {
            throw DirectSFTPError.invalidResponse
        }
        return slice
    }

    mutating func readSFTPText(limit: Int) throws -> String {
        let field = try readSFTPField(limit: limit)
        guard let text = String(bytes: field.readableBytesView, encoding: .utf8) else {
            throw DirectSFTPError.invalidResponse
        }
        return text
    }

    mutating func requireSFTPEnd() throws {
        guard readableBytes == 0 else { throw DirectSFTPError.invalidResponse }
    }

    mutating func readSFTPAttributes() throws -> SFTPFileInfo {
        let flags: UInt32 = try readSFTPInteger()
        guard flags & ~0x8000_000f == 0 else { throw DirectSFTPError.invalidResponse }
        let size: UInt64? = flags & 1 != 0 ? try readSFTPInteger() : nil
        if flags & 2 != 0 {
            let _: UInt32 = try readSFTPInteger()
            let _: UInt32 = try readSFTPInteger()
        }
        let mode: UInt32 = flags & 4 != 0 ? try readSFTPInteger() : 0
        let modifiedAt: UInt32?
        if flags & 8 != 0 {
            let _: UInt32 = try readSFTPInteger() // access time may change because of our read
            modifiedAt = try readSFTPInteger()
        } else { modifiedAt = nil }
        if flags & 0x8000_0000 != 0 {
            let extensions: UInt32 = try readSFTPInteger()
            guard extensions <= 32 else { throw DirectSFTPError.invalidResponse }
            for _ in 0..<extensions {
                _ = try readSFTPField(limit: 256)
                _ = try readSFTPField(limit: 4096)
            }
        }
        let kind: SFTPFileInfo.Kind
        switch mode & 0xf000 {
        case 0x4000: kind = .directory
        case 0x8000: kind = .regular
        case 0xa000: kind = .symbolicLink
        default: kind = .other
        }
        return SFTPFileInfo(kind: kind, size: size, modifiedAtSeconds: modifiedAt,
                            permissions: flags & 4 != 0 ? mode & 0o7777 : nil)
    }

    mutating func writeSFTPText(_ value: String) {
        writeInteger(UInt32(value.utf8.count))
        writeString(value)
    }

    mutating func writeSFTPField(_ value: ByteBuffer) {
        writeInteger(UInt32(value.readableBytes))
        writeImmutableBuffer(value)
    }
}
