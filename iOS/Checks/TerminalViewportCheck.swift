import CloudSSHMobileCore
import Foundation
import SwiftTerm
import SwiftUI
import UIKit

// Standalone simulator fixture. It is not part of the CloudSSH app and never opens a network connection.
@main
struct TerminalViewportCheckApp: App {
    var body: some Scene { WindowGroup { CheckScene() } }
}

private struct CheckScene: UIViewControllerRepresentable {
    func makeUIViewController(context: Context) -> TerminalViewportCheck { TerminalViewportCheck() }
    func updateUIViewController(_ uiViewController: TerminalViewportCheck, context: Context) {}
}

@MainActor
private final class TerminalViewportCheck: UIViewController {
    private var started = false

    override func viewDidAppear(_ animated: Bool) {
        super.viewDidAppear(animated)
        guard !started else { return }
        started = true
        Task { @MainActor in
            let outcome: String
            do {
                try verifyBundledLaunchScreen()
                try await verify(in: view)
                outcome = "PASS: launch artwork, measured viewport, 80 columns, local pan, alternate screen and terminal modes"
            }
            catch { outcome = "FAIL: \(error)" }
            let result = URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent("Documents/viewport-result.txt")
            try? FileManager.default.createDirectory(at: result.deletingLastPathComponent(), withIntermediateDirectories: true)
            try? outcome.write(to: result, atomically: true, encoding: .utf8)
        }
    }

    private func verifyBundledLaunchScreen() throws {
        let launch = try require(UIStoryboard(name: "LaunchScreen", bundle: .main).instantiateInitialViewController(), "Missing static launch screen")
        launch.view.frame = CGRect(x: 0, y: 0, width: 390, height: 844)
        launch.view.layoutIfNeeded()
        let mark = try require(launch.view.subviews.compactMap { $0 as? UIImageView }.first, "Missing launch mark")
        try expect(mark.image != nil && mark.frame.size == CGSize(width: 80, height: 80) &&
                   mark.frame.midX == launch.view.bounds.midX && mark.frame.midY == launch.view.bounds.midY,
                   "Launch storyboard did not center the bundled mark")
        let color = try require(UIColor(named: "CloudLaunchBackground"), "Missing launch background asset")
        try expect(color.resolvedColor(with: UITraitCollection(userInterfaceStyle: .light)) !=
                   color.resolvedColor(with: UITraitCollection(userInterfaceStyle: .dark)), "Launch background ignores system appearance")
    }

    private func verify(in parent: UIView) async throws {
        let terminal = TerminalView(frame: .zero, font: .monospacedSystemFont(ofSize: 14, weight: .regular))
        let viewport = TerminalViewport(terminal: terminal)
        let engine = terminal.getTerminal()
        var grids: [(Int, Int)] = []
        viewport.onMeasured = { grids.append(($0, $1)) }
        viewport.frame = CGRect(x: 0, y: 0, width: 320, height: 260)
        await settle(viewport)
        try expect(grids.isEmpty, "Unattached canvas reported default columns")
        parent.addSubview(viewport)
        await settle(viewport)
        let first = try require(grids.last, "Missing first measured grid")
        try expect((30...60).contains(first.0) && first.0 == engine.cols && first.1 > 0, "Default geometry ignores the phone width")

        terminal.feed(text: "\u{1b}[?1049h\u{1b}[?1h\u{1b}[?1000h\u{1b}[1;1H中文 ALT")
        try expect(engine.applicationCursor && engine.mouseMode != .off, "Could not enter application cursor and mouse modes")
        let cell = try require(engine.getCharacter(col: 0, row: 0), "Missing alternate screen content")
        try expect(cell == "中", "Missing the original wide character")
        viewport.configure(fontPoints: 11, widthMode: .fit, positionLabel: "Horizontal position")
        await settle(viewport)
        try expect(engine.cols > first.0, "Smaller text did not increase the number of measured columns")
        try expect(engine.applicationCursor && engine.mouseMode != .off && engine.getCharacter(col: 0, row: 0) == cell,
                   "Font changes reset application mode or cleared alternate-screen content")

        viewport.configure(fontPoints: 14, widthMode: .columns80, positionLabel: "Horizontal position")
        await settle(viewport)
        try expect(engine.cols == 80 && grids.last?.0 == 80, "Wide mode did not report 80 columns")
        try expect(engine.applicationCursor && engine.mouseMode != .off, "Wide mode reset the interactive terminal")
        let countBeforePan = grids.count
        viewport.shift(columns: 12)
        await settle(viewport)
        try expect(terminal.transform.tx < 0 && grids.count == countBeforePan, "Panning changed remote geometry or did not pan")
        let rail = try require(viewport.subviews.compactMap { $0 as? UISlider }.first, "Missing width rail")
        try expect(!rail.isHidden, "No horizontal control in mouse mode")
        rail.value = 1
        rail.sendActions(for: .valueChanged)
        await settle(viewport)
        try expect(terminal.transform.tx < -200 && grids.count == countBeforePan, "Rail did not reach the end locally")

        viewport.frame.size = CGSize(width: 830, height: 175)
        await settle(viewport)
        try expect(engine.cols == 80 && grids.last?.0 == 80 && terminal.transform.tx == 0, "Landscape broke the width lock or offset clamp")
        viewport.configure(fontPoints: 14, widthMode: .fit, positionLabel: "Horizontal position")
        await settle(viewport)
        try expect(engine.cols > 80 && engine.applicationCursor && engine.mouseMode != .off, "Returning to fit lost the TUI state")
    }

    private func settle(_ view: UIView) async {
        view.setNeedsLayout()
        view.layoutIfNeeded()
        // Let the viewport's queued publication execute on the UIKit run loop.
        try? await Task.sleep(for: .milliseconds(35))
    }

    private func expect(_ predicate: Bool, _ message: String) throws {
        if !predicate { throw Failure(message: message) }
    }

    private func require<T>(_ value: T?, _ message: String) throws -> T {
        guard let value else { throw Failure(message: message) }
        return value
    }

    private struct Failure: Error, CustomStringConvertible {
        let message: String
        var description: String { message }
    }
}
