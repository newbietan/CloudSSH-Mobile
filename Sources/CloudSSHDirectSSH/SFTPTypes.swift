import Foundation

public enum DirectSFTPError: Error, Equatable, Sendable {
    case sshNotReady, alreadyOpen, busy, closed, subsystemRejected, timedOut
    case invalidResponse, unsupportedVersion, invalidPath, notFound, permissionDenied, remoteFailure
    case unsupportedFile, tooLarge, fileChanged, localIO
    case alreadyExists, checksumMismatch, unsupportedReplacement, deletionLimit, binaryFile, unsupportedEncoding
}

/// An absolute SFTP v3 path. Keep exact UTF-8 spelling; Swift's default String equality
/// equates composed and decomposed Unicode, but a remote filesystem need not do so.
public struct SFTPPath: Hashable, Sendable {
    public let value: String
    static let maximumBytes = 4096

    public init(_ value: String) throws {
        guard value.utf8.count <= Self.maximumBytes, value.utf8.first == 47 else {
            throw DirectSFTPError.invalidPath
        }
        if value != "/" {
            let components = value.utf8.dropFirst().split(separator: 47, omittingEmptySubsequences: false)
            guard components.allSatisfy({ Self.safeComponent(String(decoding: $0, as: UTF8.self)) }) else {
                throw DirectSFTPError.invalidPath
            }
        }
        self.value = value
    }

    public var name: String {
        value.utf8.split(separator: 47).last.map { String(decoding: $0, as: UTF8.self) } ?? "/"
    }

    public var parent: SFTPPath? {
        let bytes = value.utf8
        guard value != "/", let slash = bytes.lastIndex(of: 47) else { return nil }
        return try? SFTPPath(slash == bytes.startIndex ? "/" : String(decoding: bytes[..<slash], as: UTF8.self))
    }

    public func child(_ component: String) throws -> Self {
        guard Self.safeComponent(component) else { throw DirectSFTPError.invalidPath }
        return try Self(value == "/" ? "/" + component : value + "/" + component)
    }

    private static func safeComponent(_ text: String) -> Bool {
        !text.isEmpty && text != "." && text != ".." && text.utf8.count <= 1024
            && text.unicodeScalars.allSatisfy {
                $0.value != 47 && !CharacterSet.controlCharacters.contains($0) && !CharacterSet.newlines.contains($0)
            }
    }

    public static func == (lhs: Self, rhs: Self) -> Bool { lhs.value.utf8.elementsEqual(rhs.value.utf8) }

    public func hash(into hasher: inout Hasher) { for byte in value.utf8 { hasher.combine(byte) } }
}

public struct SFTPFileInfo: Equatable, Sendable {
    public enum Kind: Equatable, Sendable { case directory, regular, symbolicLink, other }
    public let kind: Kind
    public let size: UInt64?
    /// SFTP v3 modification time in Unix seconds, when provided by the server.
    public let modifiedAtSeconds: UInt32?
    let permissions: UInt32?
}

public struct SFTPDirectoryEntry: Identifiable, Equatable, Sendable {
    public var id: SFTPPath { path }
    public let path: SFTPPath
    public let info: SFTPFileInfo
}

public struct SFTPDirectory: Equatable, Sendable {
    public let path: SFTPPath
    public let entries: [SFTPDirectoryEntry]
    public let truncated: Bool
}

public struct SFTPDownloadProgress: Equatable, Sendable {
    public let receivedBytes: UInt64
    public let totalBytes: UInt64?
}

public enum SFTPUploadPolicy: Sendable {
    case create
    case replace(existing: SFTPFileInfo)
    case resume(existing: SFTPFileInfo)
}

public struct SFTPUploadProgress: Equatable, Sendable {
    public enum Stage: Equatable, Sendable { case checkingPrefix, writing, verifying }
    public let stage: Stage
    public let processedBytes: UInt64
    public let totalBytes: UInt64
}
