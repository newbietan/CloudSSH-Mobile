import CloudSSHDirectSSH
import CloudSSHMobileCore
import Foundation
import NIOCore

func checkSFTP(over profile: LocalServerProfile, fingerprint: SSHFingerprint) async throws {
    let composed = try SFTPPath("/data/caf\u{00e9}")
    let decomposed = try SFTPPath("/data/cafe\u{0301}")
    try require(Set([composed, decomposed]).count == 2, "SFTP path identity must keep exact UTF-8 bytes")
    try requireError(DirectSFTPError.invalidPath) { try SFTPPath("/data/../outside") }
    try requireError(DirectSFTPError.invalidPath) { try SFTPPath("/data/bad\u{0000}name") }

    let (events, continuation) = AsyncStream<SSHSessionEvent>.makeStream(bufferingPolicy: .bufferingNewest(32))
    let session = DirectSSHSession { event in
        continuation.yield(event)
        if case .closed = event { continuation.finish() }
    }
    let deadline = Task {
        try? await Task.sleep(for: .seconds(10))
        if !Task.isCancelled { session.disconnect(); continuation.finish() }
    }
    defer { deadline.cancel(); session.disconnect() }
    try await requireAsyncError(.sshNotReady) { try await session.openSFTP() }
    var iterator = events.makeAsyncIterator()
    session.start(profile: profile, password: nil, trustedFingerprint: fingerprint)
    while let event = await iterator.next() { if event == .shellReady { break } }

    let client = try await session.openSFTP()
    try await requireAsyncError(.alreadyOpen) { try await session.openSFTP() }
    let home = try await client.homeDirectory()
    try require(home.value == "/data", "SFTP home did not use REALPATH")
    let listing = try await client.list(home)
    try require(!listing.truncated && listing.entries.count == 5, "directory listing lost entries")
    try require(listing.entries.contains(where: { $0.path.name == "link" && $0.info.kind == .symbolicLink }), "symlink was retagged")
    let link = try SFTPPath("/data/link")
    let target = try await client.stat(link)
    try require(target.kind == .directory, "stat should follow explicitly opened symlinks")
    let linked = try await client.list(link)
    try require(linked.path == link && linked.path.parent == home, "opening a directory alias changed its logical path")
    let many = try await client.list(SFTPPath("/data/many"))
    try require(many.truncated && many.entries.count == 2_000, "directory truncation budget")

    let directory: URL
    do {
        let downloaded = try await client.download(SFTPPath("/data/report.txt"))
        directory = downloaded.fileURL.deletingLastPathComponent()
        try require(downloaded.fileURL.lastPathComponent == "report.txt", "export filename")
        try require(downloaded.byteCount == 96_015, "download crossed bounded READ chunks")
        try require(try Data(contentsOf: downloaded.fileURL) == LoopbackSFTPFixture.report, "download changed file bytes")
        let attributes = try FileManager.default.attributesOfItem(atPath: downloaded.fileURL.path)
        try require((attributes[.posixPermissions] as? NSNumber)?.intValue == 0o600, "temporary file is not private")
        withExtendedLifetime(downloaded) {}
    }
    try require(!FileManager.default.fileExists(atPath: directory.path), "release should delete the private source")
    let empty = try await client.download(SFTPPath("/data/empty"), maximumBytes: 0)
    try require(empty.byteCount == 0, "zero-byte file must complete")
    let singleChunk = try await client.download(SFTPPath("/data/unknown"), maximumBytes: 6)
    try require(singleChunk.byteCount == 6, "unknown size exactly at the byte cap must complete after EOF")
    try await requireAsyncError(.tooLarge) { try await client.download(SFTPPath("/data/unknown"), maximumBytes: 5) }
    try await requireAsyncError(.fileChanged) { try await client.download(SFTPPath("/data/growing")) }
    try await requireAsyncError(.fileChanged) { try await client.download(SFTPPath("/data/editing")) }

    try await checkSFTPWrites(client, home: home)

    let (started, startProgress) = AsyncStream<Void>.makeStream(bufferingPolicy: .bufferingNewest(1))
    let stalled = Task {
        try await client.download(SFTPPath("/data/stall")) { _ in startProgress.yield(()) }
    }
    defer { stalled.cancel(); startProgress.finish() }
    var waitForDownload = started.makeAsyncIterator()
    // In addition to the total deadline above, ensure an early protocol failure cannot leave this wait unbounded.
    let stopProgress = Task {
        _ = await stalled.result
        startProgress.finish()
    }
    defer { stopProgress.cancel() }
    guard await waitForDownload.next() != nil else { throw CheckFailure(description: "download never started") }
    try await requireAsyncError(.busy) { try await client.homeDirectory() }
    stalled.cancel()
    do {
        _ = try await stalled.value
        throw CheckFailure(description: "cancelled file reached export")
    } catch is CancellationError {}

    let reopened = try await session.openSFTP()
    try await requireAsyncError(.invalidResponse) { try await reopened.stat(SFTPPath("/data/badid")) }
    let newChannel = try await session.openSFTP()
    try await requireAsyncError(.invalidResponse) { try await newChannel.list(SFTPPath("/data/invalid-name")) }
    let sent = Data("shell remains usable".utf8)
    session.send(sent)
    while let event = await iterator.next() {
        if case .output(let bytes) = event {
            try require(bytes == sent, "SFTP cancellation or protocol failure affected Shell")
            return
        }
    }
    throw CheckFailure(description: "SFTP unexpectedly closed the parent SSH session")
}

private func checkSFTPWrites(_ client: DirectSFTPClient, home: SFTPPath) async throws {
    let temporary = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
    try FileManager.default.createDirectory(at: temporary, withIntermediateDirectories: false)
    defer { try? FileManager.default.removeItem(at: temporary) }
    let source = temporary.appending(path: "source")
    let bytes = LoopbackSFTPFixture.report
    try bytes.write(to: source)

    let uploaded = try home.child("uploaded")
    try await client.upload(source, to: uploaded)
    let result = try await client.download(uploaded)
    try require(try Data(contentsOf: result.fileURL) == bytes, "SFTP upload must preserve all chunks")
    try await requireAsyncError(.alreadyExists) { try await client.upload(source, to: uploaded) }

    let resume = try home.child("resume")
    let resumeInfo = try await client.entryInfo(resume)
    try await client.upload(source, to: resume, policy: .resume(existing: resumeInfo))
    let resumed = try await client.download(resume)
    try require(try Data(contentsOf: resumed.fileURL) == bytes, "verified prefix resume did not match source")
    let wrong = try home.child("wrong-prefix")
    let wrongInfo = try await client.entryInfo(wrong)
    try await requireAsyncError(.checksumMismatch) {
        try await client.upload(source, to: wrong, policy: .resume(existing: wrongInfo))
    }
    let unchangedPrefix = try await client.download(wrong)
    try require(try Data(contentsOf: unchangedPrefix.fileURL) == Data([0x81, 0x9f]),
                "resume wrote bytes after a mismatched prefix")

    try Data("replacement".utf8).write(to: source)
    let previous = try await client.entryInfo(uploaded)
    try await client.upload(source, to: uploaded, policy: .replace(existing: previous))
    let replacement = try await client.download(uploaded)
    try require(try Data(contentsOf: replacement.fileURL) == Data("replacement".utf8),
                "atomic replacement did not publish the verified bytes")
    let fileLink = try home.child("file-link")
    let linkInfo = try await client.entryInfo(fileLink)
    try await requireAsyncError(.unsupportedFile) {
        try await client.upload(source, to: fileLink, policy: .replace(existing: linkInfo))
    }

    let tree = try home.child("tree")
    let nested = try tree.child("nested")
    let leaf = try nested.child("blank")
    try await client.createDirectory(tree)
    try await client.createDirectory(nested)
    try await client.createFile(leaf)
    try await client.rename(leaf, to: "renamed")
    try await requireAsyncError(.notFound) { try await client.entryInfo(leaf) }
    let renamed = try nested.child("renamed")
    let renamedInfo = try await client.entryInfo(renamed)
    try require(renamedInfo.size == 0, "new or renamed empty file not readable")
    try await requireAsyncError(.alreadyExists) { try await client.rename(uploaded, to: "report.txt") }

    let many = try home.child("many")
    try await requireAsyncError(.deletionLimit) { try await client.remove([uploaded, many], recursively: true) }
    _ = try await client.entryInfo(uploaded)
    try await client.remove([fileLink, tree], recursively: true)
    try await requireAsyncError(.notFound) { try await client.entryInfo(tree) }
    try await requireAsyncError(.notFound) { try await client.entryInfo(renamed) }
    let original = try await client.download(home.child("report.txt"))
    try require(original.byteCount == UInt64(bytes.count), "recursive deletion followed a symbolic link")

    let editor = try home.child("editor")
    let doc = try await client.openText(editor)
    try require(doc.text == "alpha\nbeta\n" && doc.encoding == .utf8, "UTF-8 BOM or CRLF decoding")
    try Data([0xef, 0xbb, 0xbf] + Array("bravo\r\nbeta\r\n".utf8)).write(to: source)
    let editorInfo = try await client.entryInfo(editor)
    try await client.upload(source, to: editor, policy: .replace(existing: editorInfo))
    try await requireAsyncError(.fileChanged) { try await client.saveText(doc, text: "updated\n") }
    try await client.saveText(doc, text: "updated\n", replacingChangedFile: true)
    let updated = try await client.download(editor)
    try require(try Data(contentsOf: updated.fileURL) == Data([0xef, 0xbb, 0xbf] + Array("updated\r\n".utf8)),
                "text edit lost UTF-8 BOM or CRLF")
    let gb = try await client.openText(home.child("gb"))
    try require(gb.encoding == .gb18030 && gb.text == "中文", "GB18030 read-only decode")
    try await requireAsyncError(.unsupportedEncoding) { try await client.saveText(gb, text: "changed") }
    try await requireAsyncError(.binaryFile) { try await client.openText(home.child("report.txt")) }
}

private func requireAsyncError<T>(_ expected: DirectSFTPError, _ body: () async throws -> T) async throws {
    do { _ = try await body() }
    catch let actual as DirectSFTPError {
        try require(actual == expected, "unexpected SFTP failure: \(actual)")
        return
    }
    throw CheckFailure(description: "expected SFTP failure: \(expected)")
}

// Tiny loopback-only SFTP implementation. It does not perform disk IO or execute commands.
final class LoopbackSFTPFixture {
    static let report = Data((0..<96_015).map { UInt8($0 & 0xff) })
    private var openedFile: String?
    private var fileWasRead = false
    private var directory: String?
    private var sentListing = false
    private var incoming = ByteBuffer()
    private var directories: Set<String> = ["/", "/data", "/data/many", "/data/invalid-name"]
    private var files: [String: Data] = [
        "/data/report.txt": report, "/data/empty": Data(), "/data/resume": Data(report.prefix(40_000)),
        "/data/wrong-prefix": Data([0x81, 0x9f]), "/data/editor": Data([0xef, 0xbb, 0xbf] + Array("alpha\r\nbeta\r\n".utf8)),
        "/data/gb": Data([0xd6, 0xd0, 0xce, 0xc4]),
    ]
    private var links: [String: String] = [
        "/data/link": "/data", "/data/file-link": "/data/report.txt", "/data/tree/alias": "/data/report.txt",
    ]

    func respond(_ request: ByteBuffer) -> ByteBuffer? {
        incoming.writeImmutableBuffer(request)
        guard let length: UInt32 = incoming.getInteger(at: incoming.readerIndex), length == incoming.readableBytes - 4,
              var input = incoming.getSlice(at: 4, length: Int(length)), let type: UInt8 = input.readInteger() else { return nil }
        incoming.clear()
        if type == 1 {
            guard let version: UInt32 = input.readInteger(), version == 3 else { return nil }
            return packet(2, id: nil) {
                $0.writeInteger(UInt32(3)); text("posix-rename@openssh.com", into: &$0); text("1", into: &$0)
            }
        }
        guard let id: UInt32 = input.readInteger() else { return nil }
        switch type {
        case 16: // REALPATH
            guard let path = readText(from: &input) else { return status(4, id: id) }
            let target = path == "." ? "/data" : (links[path] ?? path)
            return packet(104, id: id) { names([(target, 0x4000, nil)], into: &$0) }
        case 11:
            directory = readText(from: &input)
            sentListing = false
            return packet(102, id: id) { text("directory", into: &$0) }
        case 12:
            guard !sentListing else { return status(1, id: id) }
            sentListing = true
            return packet(104, id: id) { names(listing(), into: &$0) }
        case 17, 7, 8:
            let path = type == 8 ? openedFile : readText(from: &input)
            if path == "/data/badid" { return status(2, id: id + 1) }
            guard let path, let (mode, size) = metadata(type == 7 ? path : (links[path] ?? path)) else {
                return status(2, id: id)
            }
            let modified: UInt32? = path == "/data/editing" ? (type == 8 && fileWasRead ? 2 : 1) : nil
            return packet(105, id: id) { attrs(mode, size, modified: modified, into: &$0) }
        case 3:
            guard let path = readText(from: &input), let flags: UInt32 = input.readInteger() else { return status(4, id: id) }
            if flags & 32 != 0 {
                guard metadata(path) == nil else { return status(11, id: id) }
                files[path] = Data()
            }
            openedFile = links[path] ?? path
            fileWasRead = false
            return packet(102, id: id) { text("file", into: &$0) }
        case 5:
            guard readText(from: &input) == "file", let offset: UInt64 = input.readInteger(),
                  let size: UInt32 = input.readInteger(), size <= 32 * 1024 else { return status(4, id: id) }
            if openedFile == "/data/stall" { return nil }
            fileWasRead = true
            let bytes = openedFile.flatMap { files[$0] } ?? Data("abcdef".utf8)
            if offset >= bytes.count { return status(1, id: id) }
            let chunk = bytes[Int(offset)..<min(bytes.count, Int(offset) + Int(size))]
            return packet(103, id: id) { $0.writeInteger(UInt32(chunk.count)); $0.writeBytes(chunk) }
        case 6:
            guard let openedFile, readText(from: &input) == "file", let offset: UInt64 = input.readInteger(),
                  let length: UInt32 = input.readInteger(), let chunk = input.readBytes(length: Int(length)),
                  var data = files[openedFile], data.count == offset else { return status(4, id: id) }
            data.append(contentsOf: chunk)
            files[openedFile] = data
            return status(0, id: id)
        case 10, 4: return status(0, id: id)
        case 13:
            guard let path = readText(from: &input) else { return status(4, id: id) }
            return status(links.removeValue(forKey: path) != nil || files.removeValue(forKey: path) != nil ? 0 : 2, id: id)
        case 14, 15:
            guard let path = readText(from: &input) else { return status(4, id: id) }
            if type == 14 { return status(directories.insert(path).inserted ? 0 : 11, id: id) }
            let children = files.keys.contains { $0.hasPrefix(path + "/") } || directories.contains { $0.hasPrefix(path + "/") }
            guard !children else { return status(4, id: id) }
            return status(directories.remove(path) == nil ? 2 : 0, id: id)
        case 18, 200:
            if type == 200, readText(from: &input) != "posix-rename@openssh.com" { return status(4, id: id) }
            guard let path = readText(from: &input), let target = readText(from: &input),
                  type == 200 || metadata(target) == nil, let data = files.removeValue(forKey: path) else {
                return status(4, id: id)
            }
            files[target] = data
            return status(0, id: id)
        default: return status(4, id: id)
        }
    }

    private func listing() -> [(String, UInt32, UInt64?)] {
        switch directory {
        case "/data/many": return (0..<2_001).map { ("entry-\($0)", 0x8000, 0) }
        case "/data/invalid-name": return [("outside/relative", 0x8000, 0)]
        case "/data", "/data/link":
            return [(".", 0x4000, nil), ("..", 0x4000, nil), ("report.txt", 0x8000, UInt64(Self.report.count)),
                    ("empty", 0x8000, 0), ("unknown", 0x8000, nil), ("link", 0xa000, nil), ("many", 0x4000, nil)]
        case let directory?:
            let prefix = directory + "/"
            return (Array(files.keys) + Array(directories) + Array(links.keys)).compactMap { path in
                guard path.hasPrefix(prefix), !path.dropFirst(prefix.count).contains("/"),
                      let (mode, size) = metadata(path) else { return nil }
                return (String(path.dropFirst(prefix.count)), mode, size)
            }
        case nil: return []
        }
    }

    private func metadata(_ path: String) -> (UInt32, UInt64?)? {
        if let bytes = files[path] { return (0x81a4, UInt64(bytes.count)) }
        if links[path] != nil { return (0xa000, nil) }
        if directories.contains(path) { return (0x4000, nil) }
        switch path {
        case "/data/growing": return (0x8000, 3)
        case "/data/editing": return (0x8000, 6)
        case "/data/unknown", "/data/stall": return (0x8000, nil)
        default: return nil
        }
    }

    private func packet(_ type: UInt8, id: UInt32?, _ body: (inout ByteBuffer) -> Void) -> ByteBuffer {
        var buffer = ByteBuffer()
        buffer.writeInteger(UInt32(0))
        buffer.writeInteger(type)
        if let id { buffer.writeInteger(id) }
        body(&buffer)
        buffer.setInteger(UInt32(buffer.readableBytes - 4), at: 0)
        return buffer
    }

    private func status(_ code: UInt32, id: UInt32) -> ByteBuffer {
        packet(101, id: id) { $0.writeInteger(code); text("", into: &$0); text("", into: &$0) }
    }

    private func text(_ value: String, into buffer: inout ByteBuffer) {
        buffer.writeInteger(UInt32(value.utf8.count))
        buffer.writeString(value)
    }

    private func readText(from buffer: inout ByteBuffer) -> String? {
        guard let length: UInt32 = buffer.readInteger() else { return nil }
        return buffer.readString(length: Int(length))
    }

    private func attrs(_ mode: UInt32, _ size: UInt64?, modified: UInt32? = nil, into buffer: inout ByteBuffer) {
        buffer.writeInteger(UInt32(4 | (size == nil ? 0 : 1) | (modified == nil ? 0 : 8)))
        if let size { buffer.writeInteger(size) }
        buffer.writeInteger(mode)
        if let modified { buffer.writeInteger(UInt32(0)); buffer.writeInteger(modified) }
    }

    private func names(_ entries: [(String, UInt32, UInt64?)], into buffer: inout ByteBuffer) {
        buffer.writeInteger(UInt32(entries.count))
        for (name, mode, size) in entries { text(name, into: &buffer); text("", into: &buffer); attrs(mode, size, into: &buffer) }
    }
}
