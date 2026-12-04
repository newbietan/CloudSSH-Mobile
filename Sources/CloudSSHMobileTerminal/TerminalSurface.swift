#if os(iOS)
import CloudSSHMobileCore
import Foundation
import SwiftTerm
import SwiftUI
import UIKit

@MainActor
public final class TerminalSurface: NSObject, @preconcurrency TerminalViewDelegate {
    private static let scrollbackLimit = 2_000
    public var onInput: ((Data) -> Void)?
    public var onResize: ((Int, Int) -> Void)?
    public var onPasteRequest: (() -> Void)? {
        get { terminal.requestPaste }
        set { terminal.requestPaste = newValue }
    }
    private let terminal: CloudSSHTerminalView
    private let viewport: TerminalViewport
    private var filter = TerminalOutputFilter()
    private var clipboardCallback: ((String) -> Void)?
    private var originalAccessory: UIView?
    private var hasCustomKeyboard = false
    private var appliedPalette: TerminalPalette?

    public override init() {
        var options = TerminalOptions.default
        options.scrollback = Self.scrollbackLimit
        options.enableSixelReported = false
        options.kittyImageCacheLimitBytes = 64 * 1024
        terminal = CloudSSHTerminalView(frame: .zero,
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
        if let offer = filter.takeClipboardOffer() {
            let callback = clipboardCallback
            awaitRemoteClipboard(nil)
            callback?(offer)
        }
    }

    public func awaitRemoteClipboard(_ receive: ((String) -> Void)?) {
        clipboardCallback = receive
        filter.armClipboardOffer(receive != nil)
    }

    public func focusKeyboard() {
        viewport.showCaret()
        _ = terminal.becomeFirstResponder()
    }
    public func dismissKeyboard() { _ = terminal.resignFirstResponder() }
    public func resetKeyboardModifiers() {
        terminal.controlModifier = false
        terminal.metaModifier = false
    }

    public func useCustomKeyboard(_ enabled: Bool) {
        guard enabled != hasCustomKeyboard else { return }
        hasCustomKeyboard = enabled
        if enabled {
            originalAccessory = terminal.inputAccessoryView
            terminal.inputAccessoryView = nil
        } else {
            terminal.inputAccessoryView = originalAccessory
            originalAccessory = nil
        }
        if terminal.isFirstResponder { terminal.reloadInputViews() }
    }

    public func copySelection() { terminal.copy(nil) }
    public func selectedText() -> String? { terminal.getSelection() }

    public func applyShortcut(_ item: TerminalShortcut, shifted: Bool) {
        if item.type == "text", let text = item.value, item.canInsert {
            sendSnippet(text, execute: false)
            resetKeyboardModifiers()
            return
        }
        switch item.id {
        case "ctrl":
            focusKeyboard()
            terminal.controlModifier.toggle()
        case "alt":
            focusKeyboard()
            terminal.metaModifier.toggle()
        default:
            guard let keys = item.keys(applicationCursor: terminal.getTerminal().applicationCursor, shifted: shifted) else { return }
            var data = Array(keys.utf8)
            if terminal.controlModifier, let byte = data.first, data.count == 1,
               (0x40...0x5F).contains(byte) || (0x61...0x7A).contains(byte) {
                data[0] = byte & 0x1f
            }
            if terminal.metaModifier, data.first != 27 { data.insert(27, at: 0) }
            terminal.send(data: data[...])
            resetKeyboardModifiers()
        }
    }
    public func shiftViewport(columns: Int) { viewport.shift(columns: columns) }
    public func revealCaret() { viewport.showCaret() }

    public func transcript() -> Data { terminal.getTerminal().getBufferAsData() }

    public func mcpSnapshot() -> String {
        let buffer = terminal.getTerminal()
        var first = 0
        var end = Self.scrollbackLimit + buffer.rows
        while first < end {
            let index = (first + end) / 2
            if buffer.bufferLine(atRow: index) == nil { end = index }
            else { first = index + 1 }
        }
        var last = end
        while last > 0 && buffer.bufferLine(atRow: last - 1)?.translateToString(trimRight: true) == "" { last -= 1 }
        let lines = (max(0, last - MobileMCPContext.outputLineLimit)..<last).compactMap {
            buffer.bufferLine(atRow: $0)?.translateToString(trimRight: true)
        }
        return MobileMCPContext.boundedOutput(lines)
    }

    public func clearHistory() {
        terminal.clearSelection()
        terminal.feed(text: "\u{1B}[2J")
        terminal.clearScrollback()
    }

    public func sendSnippet(_ text: String, execute: Bool) {
        var input = Array(text.utf8)
        if terminal.getTerminal().bracketedPasteMode {
            input.insert(contentsOf: "\u{1B}[200~".utf8, at: 0)
            input.append(contentsOf: "\u{1B}[201~".utf8)
        }
        if execute { input.append(0x0D) }
        terminal.send(data: input[...])
    }

    public func content(fontPoints: Int, widthMode: TerminalWidthMode, positionLabel: String,
                        palette: TerminalPalette? = nil,
                        onFontChange: @escaping (Int) -> Void) -> some View {
        TerminalContent(viewport: viewport, fontPoints: fontPoints, widthMode: widthMode,
                        positionLabel: positionLabel, onFontChange: onFontChange,
                        updatePalette: { [weak self] in self?.apply(palette) })
    }

    private func apply(_ palette: TerminalPalette?) {
        guard let palette, palette != appliedPalette, palette.ansi.count == 16 else { return }
        appliedPalette = palette
        terminal.nativeForegroundColor = palette.foreground.uiColor
        let background = palette.background.uiColor
        terminal.nativeBackgroundColor = background
        terminal.layer.backgroundColor = background.cgColor
        viewport.backgroundColor = background
        terminal.caretColor = palette.cursor.uiColor
        terminal.caretTextColor = palette.cursorAccent.uiColor
        terminal.selectedTextBackgroundColor = palette.selectionBackground.uiColor
        terminal.selectedTextForegroundColor = palette.selectionForeground.uiColor
        terminal.installColors(palette.ansi.map {
            SwiftTerm.Color(red8: UInt16($0.red), green8: UInt16($0.green), blue8: UInt16($0.blue))
        })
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

private final class CloudSSHTerminalView: TerminalView {
    var requestPaste: (() -> Void)?

    override func paste(_ sender: Any?) { requestPaste?() }

    override func copy(_ sender: Any?) {
        guard getSelection()?.isEmpty == false else { return }
        super.copy(sender)
    }

    override func pressesBegan(_ presses: Set<UIPress>, with event: UIPressesEvent?) {
        let forwarded = presses.filter { !isPasteShortcut($0) }
        if forwarded.count != presses.count { paste(nil) }
        if !forwarded.isEmpty { super.pressesBegan(forwarded, with: event) }
    }

    private func isPasteShortcut(_ press: UIPress) -> Bool {
        guard markedTextRange == nil, let key = press.key, key.keyCode == .keyboardV else { return false }
        return key.modifierFlags.intersection([.command, .alternate, .control, .shift]) == .command
    }
}

private struct TerminalContent: UIViewRepresentable {
    let viewport: TerminalViewport
    let fontPoints: Int
    let widthMode: TerminalWidthMode
    let positionLabel: String
    let onFontChange: (Int) -> Void
    let updatePalette: () -> Void

    func makeUIView(context: Context) -> TerminalViewport { viewport }
    func updateUIView(_ uiView: TerminalViewport, context: Context) {
        updatePalette()
        uiView.onFontChange = onFontChange
        uiView.configure(fontPoints: fontPoints, widthMode: widthMode, positionLabel: positionLabel)
    }

    static func dismantleUIView(_ uiView: TerminalViewport, coordinator: ()) {
        uiView.onFontChange = nil
    }
}

private extension TerminalThemeColor {
    var uiColor: UIColor {
        UIColor(red: CGFloat(red) / 255, green: CGFloat(green) / 255, blue: CGFloat(blue) / 255, alpha: CGFloat(alpha) / 255)
    }
}
#endif
