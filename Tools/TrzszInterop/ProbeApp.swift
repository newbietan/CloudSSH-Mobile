import Foundation
import SwiftUI

@main struct SpikeApp: App {
    var body: some Scene { WindowGroup { SpikeView() } }
}

private struct SpikeView: View {
    @State private var status = "Starting"

    var body: some View {
        Text(status).task { status = await Task.detached { run() }.value }
    }

    private nonisolated func run() -> String {
        let args = CommandLine.arguments
        guard args.count >= 3, let port = Int32(args[1]) else { return "Invalid fixture" }
        let upload = args[2] == "send"
        let files = FileManager.default
        let root = files.urls(for: .documentDirectory, in: .userDomainMask)[0]
        let staging = root.appending(path: "staging")
        let input = staging.appending(path: "spike.bin")
        let state = root.appending(path: "spike-status.txt")
        do {
            try? files.removeItem(at: staging)
            try files.createDirectory(at: staging, withIntermediateDirectories: false)
            if upload {
                let bytes = (0..<96_015).map { UInt8(($0 * 37 + 17) & 255) }
                try Data(bytes).write(to: input)
            }
            let path = upload ? input.path : staging.path
            let result = path.withCString { pointer in CloudSSHTrzszProbe(port, UnsafeMutablePointer(mutating: pointer), upload ? 1 : 0) }
            try String(result).write(to: state, atomically: true, encoding: .utf8)
            return "Transfer status \(result)"
        } catch {
            try? "local-io-error".write(to: state, atomically: true, encoding: .utf8)
            return "Local I/O error"
        }
    }
}
