import Foundation
import Vision

// Run on macOS. Use normalized coordinates from the actual simulator framebuffer.
struct Screenshot {
    struct Line {
        let text: String
        let midpointX: CGFloat
        let midpointY: CGFloat
    }

    let name: String
    let lines: [Line]

    init(_ directory: URL, _ name: String, language: String = "en-US") throws {
        self.name = name
        let request = VNRecognizeTextRequest()
        request.recognitionLevel = .accurate
        request.recognitionLanguages = [language]
        try VNImageRequestHandler(url: directory.appendingPathComponent(name + ".png")).perform([request])
        lines = (request.results ?? []).compactMap { observation in
            observation.topCandidates(1).first.map {
                Line(text: $0.string, midpointX: observation.boundingBox.midX, midpointY: observation.boundingBox.midY)
            }
        }
    }

    func verifyAbove(_ first: String, _ second: String) throws {
        guard let upper = lines.first(where: { $0.text.localizedCaseInsensitiveContains(first) }),
              let lower = lines.first(where: { $0.text.localizedCaseInsensitiveContains(second) }),
              upper.midpointY > lower.midpointY else {
            throw CheckError(description: "\(name): expected \(first) above \(second); read \(lines.map(\.text))")
        }
    }

    func verify(shown: [String], hidden: [String] = [], centered: [String] = []) throws {
        for value in shown where !lines.contains(where: { $0.text.localizedCaseInsensitiveContains(value) }) {
            throw CheckError(description: "\(name): missing \(value); read \(lines.map(\.text))")
        }
        for value in hidden where lines.contains(where: { $0.text.localizedCaseInsensitiveContains(value) }) {
            throw CheckError(description: "\(name): unexpectedly displayed \(value)")
        }
        for value in centered {
            let match = lines.first { $0.text.trimmingCharacters(in: .punctuationCharacters).caseInsensitiveCompare(value) == .orderedSame }
            guard let line = match, abs(line.midpointX - 0.5) < 0.035 else {
                throw CheckError(description: "\(name): this text did not appear centered: \(value); read \(lines.map(\.text))")
            }
        }
    }
}

struct CheckError: Error, CustomStringConvertible { let description: String }

let directory = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)
do {
    try Screenshot(directory, "local").verify(shown: ["Local", "Cloud", "Local Atlas"], hidden: ["Cloud Cedar", "Windows Quartz"])
    try Screenshot(directory, "ssh").verify(shown: ["SSH", "Windows", "Cloud Cedar"], hidden: ["Local Atlas", "Windows Quartz"])
    try Screenshot(directory, "ssh-trust").verify(shown: ["Private Cedar", "Verify Host"], hidden: ["on the web"])
    try Screenshot(directory, "windows").verify(shown: ["Windows Quartz", "3389"], hidden: ["Local Atlas", "Cloud Cedar"])
    try Screenshot(directory, "windows-recent").verifyAbove("Windows Quartz", "Windows Amber")
    try Screenshot(directory, "connect").verify(shown: ["Cloud Cedar"], centered: ["Connect"])
    try Screenshot(directory, "interactive").verify(shown: ["Keyboard-Interactive"], hidden: ["Password"], centered: ["Connect"])
    try Screenshot(directory, "two-step").verify(shown: ["Cloud Cedar", "Two-Step"], centered: ["Connect"])
    try Screenshot(directory, "ssh-tunnel-edit").verify(shown: ["Tunnel Juniper", "edge.example.org", "Keep Saved"], hidden: ["Client Secret"])
    try Screenshot(directory, "ssh-ca-edit").verify(shown: ["Edit Server", "Certificate Maple", "Cloudflare SSH certificate"], hidden: ["Import Private Key"])
    try Screenshot(directory, "ssh-status").verify(shown: ["Cloudflare Tunnel", "SSH RTT 24 ms"], hidden: ["Windows"])
    try Screenshot(directory, "ssh-disconnected").verify(shown: ["Disconnected", "Reconnect", "Connection Settings", "opens a new shell"])
    try Screenshot(directory, "mcp-consent").verify(shown: ["Share Terminal with MCP", "may include sensitive", "30 minutes", "Start Sharing"],
                                                  hidden: ["Copy MCP Arguments"])
    try Screenshot(directory, "mcp-sharing").verify(shown: ["Copy MCP Arguments", "Stop Sharing", "Expires"], hidden: ["Start Sharing"])
    try Screenshot(directory, "windows-edit").verify(shown: ["Windows Quartz", "Keep Saved", "desktop-operator"], hidden: ["Password"])
    try Screenshot(directory, "sessions").verify(shown: ["Local Atlas", "Cloud Cedar", "Cedar terminal active"],
                                                   hidden: ["Atlas terminal background"])
    try Screenshot(directory, "credential-dark", language: "zh-Hans")
        .verify(shown: ["Cloud Cedar"], centered: ["正在获取已保存的连接凭据"])
    try Screenshot(directory, "credential-large").verify(shown: ["credentials", "Cancel"])
    print("PASS: directory separation, recent Windows ordering, selected session visibility, reconnect controls, centered actions and loading, interactive setup, MCP consent and stop controls, Windows profile editing, dark mode and large text")
} catch {
    FileHandle.standardError.write(Data("FAIL: \(error)\n".utf8))
    exit(1)
}
