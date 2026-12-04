import CloudSSHMobileCore
import Foundation

func checkWindowsConnectorSetup() async throws {
    let id = "12345678-1234-1234-1234-123456789abc"
    let filename = "cloudssh-windows-setup-12345678.zip"
    let instance = try CloudSSHInstanceOrigin("https://setup.example:8443")
    let path = "/api/mobile/v1/data/windows-profiles/\(id)/connector-setup"
    let request = try MobileWindowsConnectorSetupContract.request(instance: instance, profileID: id, revision: 7) { method, target, body in
        try require(method == "POST" && target == path, "connector setup proof signs the explicit profile path")
        let fields = try JSONSerialization.jsonObject(with: body) as? [String: Int]
        try require(fields == ["revision": 7], "connector setup proof binds the observed profile revision")
        return "CloudSSH-Device fixture-only"
    }
    try require(request.url?.absoluteString == instance.value + path, "connector setup retains the canonical instance and port")
    try require(request.value(forHTTPHeaderField: "Cookie") == nil, "connector setup uses device proof")
    for bad in [id.uppercased(), "../" + id, id + "?other=1"] {
        try requireError(MobileCloudError.unsupportedServer) {
            try MobileWindowsConnectorSetupContract.request(instance: instance, profileID: bad, revision: 7) { _, _, _ in "" }
        }
    }

    let length = 70 * 1024 + 3
    let headers = ["Content-Type": "application/zip", "Content-Length": String(length),
                   "Content-Disposition": "attachment; filename=\"\(filename)\"", "X-CloudSSH-Connector-Build": "test-unsigned"]
    func reply(_ edits: [String: String] = [:]) -> HTTPURLResponse {
        HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: "HTTP/1.1",
                        headerFields: headers.merging(edits, uniquingKeysWith: { _, new in new }))!
    }
    let meta = try MobileWindowsConnectorSetupContract.archive(reply(), profileID: id)
    try require(meta.length == length && meta.filename == filename && meta.preview, "accepts the exact Worker ZIP metadata")
    for edits in [["Content-Length": String(MobileWindowsConnectorSetup.maximumBytes + 1)],
                  ["Content-Encoding": "gzip"], ["Content-Type": "application/octet-stream"],
                  ["Content-Disposition": "attachment; filename=\"../setup.zip\""], ["X-CloudSSH-Connector-Build": "unknown"]] {
        try requireError(MobileCloudError.invalidResponse) { try MobileWindowsConnectorSetupContract.archive(reply(edits), profileID: id) }
    }

    var zip = [UInt8](repeating: 0, count: length)
    zip.replaceSubrange(0..<4, with: [0x50, 0x4b, 0x03, 0x04])
    let end = length - 22
    zip.replaceSubrange(end..<(end + 12), with: [0x50, 0x4b, 0x05, 0x06, 0, 0, 0, 0, 4, 0, 4, 0])
    let directoryBytes = 220
    func zipWord(_ value: Int) -> [UInt8] { (0..<4).map { UInt8(truncatingIfNeeded: value >> ($0 * 8)) } }
    zip.replaceSubrange((end + 12)..<(end + 16), with: zipWord(directoryBytes))
    zip.replaceSubrange((end + 16)..<(end + 20), with: zipWord(end - directoryBytes))

    var staged: MobileWindowsConnectorSetup? = try await MobileWindowsConnectorSetupContract.stage(setupBytes(zip), metadata: meta)
    let file = staged!.fileURL
    try require(staged!.isUnsignedPreview && staged!.byteCount == length, "exports the marked preview with its original size")
    try require(try Data(contentsOf: file) == Data(zip), "native staging preserves every archive byte")
    staged = nil
    try require(!FileManager.default.fileExists(atPath: file.path), "releasing the result cleans private staging")

    var malformed = zip
    malformed[end + 10] = 3
    for body in [Array(zip.dropLast()), zip + [0], malformed] {
        do {
            _ = try await MobileWindowsConnectorSetupContract.stage(setupBytes(body), metadata: meta)
            try require(false, "wrong ZIP framing or byte count was accepted")
        } catch MobileCloudError.invalidResponse {}
    }
}

private func setupBytes(_ bytes: [UInt8]) -> AsyncStream<UInt8> {
    AsyncStream { continuation in
        for byte in bytes { continuation.yield(byte) }
        continuation.finish()
    }
}
