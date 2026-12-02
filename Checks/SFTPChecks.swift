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

    func respond(_ request: ByteBuffer) -> ByteBuffer? {
        var input = request
        guard let length: UInt32 = input.readInteger(), length == input.readableBytes,
              let type: UInt8 = input.readInteger() else { return nil }
        if type == 1 {
            guard let version: UInt32 = input.readInteger(), version == 3 else { return nil }
            return packet(2, id: nil) { $0.writeInteger(UInt32(3)); text("fixture@localhost", into: &$0); text("1", into: &$0) }
        }
        guard let id: UInt32 = input.readInteger() else { return nil }
        switch type {
        case 16: // REALPATH
            return packet(104, id: id) { names([("/data", 0x4000, nil)], into: &$0) }
        case 11:
            directory = readText(from: &input)
            sentListing = false
            return packet(102, id: id) { text("directory", into: &$0) }
        case 12:
            guard !sentListing else { return status(1, id: id) }
            sentListing = true
            let entries: [(String, UInt32, UInt64?)]
            if directory == "/data/many" { entries = (0..<2_001).map { ("entry-\($0)", 0x8000, 0) } }
            else if directory == "/data/invalid-name" { entries = [("outside/relative", 0x8000, 0)] }
            else {
                entries = [(".", 0x4000, nil), ("..", 0x4000, nil), ("report.txt", 0x8000, UInt64(Self.report.count)),
                           ("empty", 0x8000, 0), ("unknown", 0x8000, nil), ("link", 0xa000, nil), ("many", 0x4000, nil)]
            }
            return packet(104, id: id) { names(entries, into: &$0) }
        case 17, 8:
            let path = type == 17 ? readText(from: &input) : openedFile
            if path == "/data/badid" { return status(2, id: id + 1) }
            guard let path else { return status(2, id: id) }
            let mode: UInt32 = path == "/data/link" ? 0x4000 : 0x8000
            let sizes: [String: UInt64] = ["/data/report.txt": UInt64(Self.report.count), "/data/empty": 0,
                                           "/data/growing": 3, "/data/editing": 6]
            let modified: UInt32? = path == "/data/editing" ? (type == 8 && fileWasRead ? 2 : 1) : nil
            return packet(105, id: id) { attrs(mode, sizes[path], modified: modified, into: &$0) }
        case 3:
            openedFile = readText(from: &input)
            fileWasRead = false
            guard let flags: UInt32 = input.readInteger(), flags == 1 else { return status(3, id: id) }
            return packet(102, id: id) { text("file", into: &$0) }
        case 5:
            guard readText(from: &input) == "file", let offset: UInt64 = input.readInteger(),
                  let size: UInt32 = input.readInteger(), size <= 32 * 1024 else { return status(4, id: id) }
            if openedFile == "/data/stall" { return nil }
            fileWasRead = true
            let bytes: Data = switch openedFile {
            case "/data/report.txt": Self.report
            case "/data/empty": Data()
            default: Data("abcdef".utf8)
            }
            if offset >= bytes.count { return status(1, id: id) }
            let chunk = bytes[Int(offset)..<min(bytes.count, Int(offset) + Int(size))]
            return packet(103, id: id) { $0.writeInteger(UInt32(chunk.count)); $0.writeBytes(chunk) }
        case 4: return status(0, id: id)
        default: return status(4, id: id)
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
