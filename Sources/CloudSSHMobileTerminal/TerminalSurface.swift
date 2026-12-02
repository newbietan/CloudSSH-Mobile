#if os(iOS)
import CloudSSHMobileCore
import Foundation
import SwiftTerm
import SwiftUI
import UIKit

@MainActor
public final class TerminalSurface: NSObject, @preconcurrency TerminalViewDelegate {
    public var onInput: ((Data) -> Void)?
    public var onResize: ((Int, Int) -> Void)?
    private let terminal: TerminalView
    private let viewport: TerminalViewport
    private var filter = TerminalOutputFilter()

    public override init() {
        var options = TerminalOptions.default
        options.scrollback = 2_000
        options.enableSixelReported = false
        options.kittyImageCacheLimitBytes = 64 * 1024
        terminal = TerminalView(frame: .zero,
                                font: .monospacedSystemFont(ofSize: CGFloat(TerminalFontSize.standard), weight: .regular),
                                options: options)
        viewport = TerminalViewport(terminal: terminal)
        super.init()
        terminal.terminalDelegate = self
        terminal.accessibilityIdentifier = "ssh-terminal"
        viewport.onMeasured = { [weak self] columns, rows in self?.onResize?(columns, rows) }
    }

    public func append(_ bytes: Data) {
        let safe = filter.feed(bytes)
        if !safe.isEmpty { terminal.feed(byteArray: safe[...]) }
    }

    public func focusKeyboard() {
        viewport.showCaret()
        _ = terminal.becomeFirstResponder()
    }
    public func dismissKeyboard() { _ = terminal.resignFirstResponder() }
    public func shiftViewport(columns: Int) { viewport.shift(columns: columns) }
    public func revealCaret() { viewport.showCaret() }

    public func content(fontPoints: Int, widthMode: TerminalWidthMode, positionLabel: String,
                        onFontChange: @escaping (Int) -> Void) -> some View {
        TerminalContent(viewport: viewport, fontPoints: fontPoints, widthMode: widthMode,
                        positionLabel: positionLabel, onFontChange: onFontChange)
    }

    // Only the host viewport, not provisional SwiftTerm font resets, sends an SSH resize.
    public func sizeChanged(source: TerminalView, newCols: Int, newRows: Int) {}
    public func send(source: TerminalView, data: ArraySlice<UInt8>) {
        if !data.isEmpty, data.count <= 64 * 1024 { onInput?(Data(data)) }
    }

    public func scrolled(source: TerminalView, position: Double) {}
    public func setTerminalTitle(source: TerminalView, title: String) {}
    public func hostCurrentDirectoryUpdate(source: TerminalView, directory: String?) {}
    public func requestOpenLink(source: TerminalView, link: String, params: [String: String]) {}
    public func bell(source: TerminalView) {}
    public func clipboardCopy(source: TerminalView, content: Data) {}
    public func clipboardRead(source: TerminalView) -> Data? { nil }
    public func rangeChanged(source: TerminalView, startY: Int, endY: Int) {}
    public func iTermContent(source: TerminalView, content: ArraySlice<UInt8>) {}
}

private struct TerminalContent: UIViewRepresentable {
    let viewport: TerminalViewport
    let fontPoints: Int
    let widthMode: TerminalWidthMode
    let positionLabel: String
    let onFontChange: (Int) -> Void

    func makeUIView(context: Context) -> TerminalViewport { viewport }
    func updateUIView(_ uiView: TerminalViewport, context: Context) {
        uiView.onFontChange = onFontChange
        uiView.configure(fontPoints: fontPoints, widthMode: widthMode, positionLabel: positionLabel)
    }

    static func dismantleUIView(_ uiView: TerminalViewport, coordinator: ()) {
        uiView.onFontChange = nil
    }
}
#endif
