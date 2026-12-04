import Darwin
import Foundation
import SwiftUI

@main struct NativeProbeApp: App {
    var body: some Scene { WindowGroup { NativeProbeStatus() } }
}

private struct NativeProbeStatus: View {
    @State private var status = "Starting"

    var body: some View {
        Text(status).task { status = await Task.detached { await run() }.value }
    }

    private nonisolated func run() async -> String {
        let args = CommandLine.arguments
        guard args.count >= 3, let port = UInt16(args[1]) else { return "Invalid fixture" }
        let upload = args[2] == "send"
        let files = FileManager.default
        let root = files.urls(for: .documentDirectory, in: .userDomainMask)[0]
        let staging = root.appending(path: "staging")
        let local = staging.appending(path: "spike.bin")
        let report = root.appending(path: "spike-status.txt")
        do {
            try? files.removeItem(at: staging)
            try files.createDirectory(at: staging, withIntermediateDirectories: false)
            if upload {
                let bytes = (0..<96_015).map { UInt8(($0 * 37 + 17) & 255) }
                try Data(bytes).write(to: local)
            }
            let peer = try connect(to: port)
            let input = TerminalFileTransferInput()
            peer.readabilityHandler = { handle in
                let bytes = handle.availableData
                if bytes.isEmpty { input.finish() }
                else { input.feed(bytes) }
            }
            defer { peer.readabilityHandler = nil; try? peer.close() }
            let request: TerminalFileTransferRequest = upload ? .upload(local) : .download(remotePath: "spike.bin")
            let result = try await TerminalFileTransfer.perform(request, input: input) { bytes in
                try peer.write(contentsOf: bytes)
            }
            guard case .completed(let output) = result.outcome else { throw FixtureFailure() }
            if let output {
                try files.copyItem(at: output.fileURL, to: local)
                withExtendedLifetime(output) {}
            }
            try "1".write(to: report, atomically: true, encoding: .utf8)
            return "Transferred"
        } catch {
            try? String(describing: error).write(to: report, atomically: true, encoding: .utf8)
            return "Transfer error"
        }
    }

    private nonisolated func connect(to port: UInt16) throws -> FileHandle {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { throw FixtureFailure() }
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = port.bigEndian
        address.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))
        let connected = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard connected == 0 else { Darwin.close(fd); throw FixtureFailure() }
        return FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    }
}

private struct FixtureFailure: Error {}
