import Foundation

/// Holds a completed download alive while the system file picker copies it. Releasing the
/// last reference removes the private source. It never owns the user's exported copy.
public final class SFTPDownload: Sendable {
    public let fileURL: URL
    public let byteCount: UInt64
    private let directory: URL

    init(directory: URL, fileURL: URL, byteCount: UInt64) {
        self.directory = directory
        self.fileURL = fileURL
        self.byteCount = byteCount
    }

    deinit { try? FileManager.default.removeItem(at: directory) }
}

struct SFTPDownloadLocation {
    let directory: URL
    let file: URL

    #if os(iOS)
    private static let root: Result<URL, DirectSFTPError> = Result {
        let files = FileManager.default
        // One app process per sandbox. Remove leftovers at first use after an interrupted launch.
        var root = files.temporaryDirectory.appendingPathComponent("CloudSSH-SFTP-v1", isDirectory: true)
        if files.fileExists(atPath: root.path) { try files.removeItem(at: root) }
        try files.createDirectory(at: root, withIntermediateDirectories: false, attributes: directoryAttributes)
        var protection = URLResourceValues()
        protection.isExcludedFromBackup = true
        try root.setResourceValues(protection)
        return root
    }.mapError { _ in .localIO }
    #endif

    static func create(for name: String) throws -> SFTPDownloadLocation {
        let files = FileManager.default
        #if os(iOS)
        let directory = try root.get().appendingPathComponent(UUID().uuidString, isDirectory: true)
        #else
        // Test artifacts own their isolated directory; concurrent checks never remove each other's files.
        let directory = files.temporaryDirectory.appendingPathComponent("CloudSSH-SFTP-\(UUID().uuidString)", isDirectory: true)
        #endif
        let file = directory.appendingPathComponent(safeFilename(name), isDirectory: false)
        do {
            try files.createDirectory(at: directory, withIntermediateDirectories: false, attributes: directoryAttributes)
            var attributes = directoryAttributes
            attributes[.posixPermissions] = 0o600
            guard files.createFile(atPath: file.path, contents: nil, attributes: attributes) else {
                throw DirectSFTPError.localIO
            }
            return .init(directory: directory, file: file)
        } catch {
            try? files.removeItem(at: directory)
            throw DirectSFTPError.localIO
        }
    }

    func remove() { try? FileManager.default.removeItem(at: directory) }

    private static var directoryAttributes: [FileAttributeKey: Any] {
        var attributes: [FileAttributeKey: Any] = [.posixPermissions: 0o700]
        #if os(iOS)
        attributes[.protectionKey] = FileProtectionType.complete
        #endif
        return attributes
    }

    private static func safeFilename(_ name: String) -> String {
        var result = ""
        var bytes = 0
        for scalar in name.unicodeScalars {
            let forbidden = CharacterSet.controlCharacters.contains(scalar) || CharacterSet.newlines.contains(scalar)
                || "\\/:".unicodeScalars.contains(scalar) || (0x202a...0x202e).contains(scalar.value)
                || (0x2066...0x2069).contains(scalar.value)
            let fragment = forbidden ? "_" : String(scalar)
            bytes += fragment.utf8.count
            if bytes > 160 { break }
            result.append(fragment)
        }
        let visible = result.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !visible.isEmpty, visible != ".", visible != ".." else { return "download" }
        return visible.hasPrefix(".") ? "file-" + visible : visible
    }
}
