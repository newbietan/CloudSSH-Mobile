import Foundation
import Vision

// Run on macOS. Use normalized coordinates from the actual simulator framebuffer.
struct Screenshot {
    struct Line {
        let text: String
        let midpointX: CGFloat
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
            observation.topCandidates(1).first.map { Line(text: $0.string, midpointX: observation.boundingBox.midX) }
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
    try Screenshot(directory, "windows").verify(shown: ["Windows Quartz", "3389"], hidden: ["Local Atlas", "Cloud Cedar"])
    try Screenshot(directory, "connect").verify(shown: ["Cloud Cedar"], centered: ["Connect"])
    try Screenshot(directory, "credential-dark", language: "zh-Hans")
        .verify(shown: ["Cloud Cedar"], centered: ["正在获取已保存的连接凭据"])
    try Screenshot(directory, "credential-large").verify(shown: ["credentials", "Cancel"])
    print("PASS: local/cloud and SSH/Windows separation, centered actions and loading, dark mode and large text")
} catch {
    FileHandle.standardError.write(Data("FAIL: \(error)\n".utf8))
    exit(1)
}
