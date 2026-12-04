import Foundation

private struct ProbeFailure: Error {}

@main
private struct NativeProbe {
    static func main() async throws {
        let args = CommandLine.arguments
        guard args.count == 4 else { throw ProbeFailure() }
        let upload = args[1] == "send"
        let cancelled = args[1] == "cancel"
        let expectedErrors: [String: TerminalFileTransferError] = [
            "missing": .peerRejected, "tooMany": .protocolMismatch, "nested": .invalidFile,
            "tooLarge": .tooLarge, "tooMuchData": .invalidData, "checksum": .checksumMismatch,
        ]
        let expectedError = expectedErrors[args[1]]
        let input = TerminalFileTransferInput()
        let cancelOnce = AsyncStream<Void>.makeStream(bufferingPolicy: .bufferingNewest(1))
        let cancelTransfer = Task {
            for await _ in cancelOnce.stream {
                input.cancel()
                return
            }
        }
        defer { cancelOnce.continuation.finish(); cancelTransfer.cancel() }
        let terminal = FileHandle.standardInput
        terminal.readabilityHandler = { source in
            let bytes = source.availableData
            if bytes.isEmpty { input.finish() }
            else { input.feed(bytes) }
        }
        defer { terminal.readabilityHandler = nil }
        let request: TerminalFileTransferRequest = upload ? .upload(URL(fileURLWithPath: args[2])) : .download(remotePath: args[2])
        let report = try await TerminalFileTransfer.perform(request, input: input) { bytes in
            try FileHandle.standardOutput.write(contentsOf: bytes)
        } progress: { current in
            if cancelled && current.processed >= 256 * 1024 && current.processed < current.total {
                cancelOnce.continuation.yield(())
            }
        }
        switch report.outcome {
        case .completed(let source) where !cancelled && expectedError == nil:
            if let source {
                try FileManager.default.copyItem(at: source.fileURL, to: URL(fileURLWithPath: args[3]))
                withExtendedLifetime(source) {}
            }
        case .cancelled where cancelled: break
        case .failed(let error) where error == expectedError: break
        default: throw ProbeFailure()
        }
    }
}
