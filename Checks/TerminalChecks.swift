import CloudSSHMobileCore
import Foundation

func checkTerminalDisplay() throws {
    try require(TerminalFontSize.clamped(Int.min) == 11 && TerminalFontSize.clamped(Int.max) == 20,
                "persisted font size remains legible and bounded")
    try require(TerminalFontSize.zoomed(14, scale: 1.22) == 17 && TerminalFontSize.zoomed(14, scale: 0.92) == 13,
                "pinch rounds to a discrete local point size")
    try require(TerminalFontSize.zoomed(14, scale: .greatestFiniteMagnitude) == 20 &&
                TerminalFontSize.zoomed(14, scale: 0.001) == 11 && TerminalFontSize.zoomed(14, scale: .nan) == 14,
                "extreme/invalid gesture scales must not overflow or change settings unexpectedly")
    let phone = try requireLayout(.columns80, width: 375, cell: 8.333333333333334)
    let rotated = try requireLayout(.columns80, width: 760, cell: phone.cellWidth)
    let fit = try requireLayout(.fit, width: 375, cell: phone.cellWidth)
    try require(Int(phone.canvasWidth / phone.cellWidth) == 80 && phone.canvasWidth == rotated.canvasWidth,
                "wide mode reports 80 columns independently of phone rotation")
    try require(phone.maxOffset > 0 && rotated.maxOffset == 0 && fit.maxOffset == 0 && fit.canvasWidth == fit.visibleWidth,
                "only a clipped wide view can move sideways")
    try require(phone.clampedOffset(-5) == 0 && phone.clampedOffset(1e300) == phone.maxOffset && phone.clampedOffset(.nan) == 0,
                "panning cannot reveal blank space beyond the grid")
    try require(phone.caretOffset(from: 24, minimumX: 190, maximumX: 199) == 24 &&
                phone.caretOffset(from: 0, minimumX: 500, maximumX: 509) > 0 &&
                phone.caretOffset(from: phone.maxOffset, minimumX: 1, maximumX: 9) == 0,
                "caret reveal moves the local viewport only when needed")
    try require(TerminalHorizontalLayout(mode: .columns80, visibleWidth: 0, cellWidth: 1) == nil &&
                TerminalHorizontalLayout(mode: .columns80, visibleWidth: 320, cellWidth: .infinity) == nil,
                "do not publish unmeasured geometry")
    try checkTerminalThemes()
    try checkTerminalPreferences()
}

private func checkTerminalPreferences() throws {
    let command = SnippetTemplate("printf '%s' '{{ name }}' '{{name}}' '{{version}}'")
    try require(command.variables == ["name", "version"], "snippet variables retain their first-use order")
    try require(command.resolved(with: ["name": "a$1", "version": ""]) == "printf '%s' 'a$1' 'a$1' ''",
                "snippet values preserve literal text and explicit empty values")
    try require(!SnippetTemplate.canSend("one\ntwo", execute: false) && SnippetTemplate.canSend("one\ntwo", execute: true),
                "plain insertion never sends Return")
    try require(!SnippetTemplate.canSend("\u{1b}[200~", execute: true), "command template cannot inject terminal control sequences")
    let custom = try TerminalShortcut.custom(label: "Pipe", text: " | ")
    try require(custom.canInsert, "local printable custom shortcut")
    try requireError(LocalProfileError.invalidConfiguration) { try TerminalShortcut.custom(label: "Run", text: "ls\n") }
    let settings = TerminalShortcutSettings(enabled: true, shortcuts: [custom])
    let restored = TerminalShortcutSettings.restore(try JSONEncoder().encode(settings))
    try require(restored.enabled && restored.shortcuts == [custom], "keyboard layout survives restart")
    let up = TerminalShortcut.defaults.first(where: { $0.id == "arrow_up" })!
    try require(up.keys(applicationCursor: true, shifted: false) == "\u{1b}OA" &&
                up.keys(applicationCursor: false, shifted: true) == "\u{1b}[1;2A", "shortcut uses the current application cursor mode")
    let analysis = try TerminalAnalysisSettings(endpoint: " https://models.example/v1/ ", model: "model", key: "fixture-key")
    try require(analysis.endpoint.absoluteString == "https://models.example/v1/responses", "API root appends /responses")
    try require(try analysis.replacing(endpoint: "https://models.example/v1", model: "model2", key: "").model == "model2",
                "same canonical origin and endpoint can preserve its saved key")
    for endpoint in ["https://other.example/v1", "https://models.example/other", "https://models.example:8443/v1"] {
        try requireError(TerminalAnalysisError.invalidConfiguration) {
            try analysis.replacing(endpoint: endpoint, model: "model", key: "")
        }
    }
    for url in ["http://models.example/v1", "https://user@models.example/v1", "https://models.example/../v1", "https://models.example/v1?k=1"] {
        try requireError(TerminalAnalysisError.invalidConfiguration) { try TerminalAnalysisSettings.responsesEndpoint(url) }
    }
}

private func checkTerminalThemes() throws {
    let json = ##"{"schemaVersion":4,"name":" Preview ","baseTheme":"glass","terminal":{"background":"#0000","foreground":"hsl(120deg, 100%, 50%)","red":"rgb(100%, 25%, 0%)","green":"var(--untrusted)","selectionBackground":"rgba(20,40,60,.5)"}}"##
    let theme = try TerminalCustomTheme.decodeFile(Data(json.utf8))
    let base = TerminalBuiltinTheme.liquidGlass.palette
    try require(theme.name == "Preview" && theme.palette.background == base.background, "Theme V4 legacy base and transparent background")
    try require(theme.palette.foreground.red == 0 && theme.palette.foreground.green == 255 && theme.palette.foreground.blue == 0,
                "Theme V4 HSL converts to RGB")
    try require(theme.palette.ansi.count == 16 && theme.palette.ansi[1].red == 255 && theme.palette.ansi[1].green == 64 &&
                theme.palette.ansi[2] == base.ansi[2], "Theme V4 accepts RGB colors and ignores nonliteral values")
    try require(theme.palette.selectionBackground.alpha == 128, "Theme V4 preserves selection alpha")
    try requireError(TerminalThemeError.invalidFile) { try TerminalCustomTheme.decodeFile(Data(#"{"schemaVersion":5}"#.utf8)) }
    try requireError(TerminalThemeError.fileTooLarge) {
        try TerminalCustomTheme.decodeFile(Data(count: TerminalCustomTheme.maximumFileBytes + 1))
    }

    var library = TerminalThemeLibrary.restore(Data())
    try library.add(theme)
    library.selectImport(theme.id)
    let restored = try TerminalThemeLibrary.restore(library.encoded())
    try require(restored.selectedImport == theme.id && restored.palette == theme.palette, "local theme persists as native palette")
    library.delete(theme.id)
    try require(library.selectedImport == nil && library.palette == library.builtin.palette, "deleting the active custom theme restores the built-in")
}

private func requireLayout(_ mode: TerminalWidthMode, width: Double, cell: Double) throws -> TerminalHorizontalLayout {
    guard let layout = TerminalHorizontalLayout(mode: mode, visibleWidth: width, cellWidth: cell) else {
        throw CheckFailure(description: "valid view and cell widths were rejected")
    }
    return layout
}

func checkTerminalFilter() throws {
    let ordinary = Array("中文\u{1b}[?1049h\u{1b}[38;2;10;20;30m😀\u{1b}[0m\r\n".utf8)
    let controlStrings: [[UInt8]] = [
        Array("\u{1b}]52;clipboard\u{7}".utf8),
        Array("\u{1b}_graphics\u{1b}\\".utf8),
        Array("\u{1b}Pdevice control\u{1b}\\".utf8),
        Array("\u{1b}^message\u{1a}".utf8),
        [0x9f] + Array("ignored".utf8) + [0x9c],
        Array("\u{1b}[8;500;900t".utf8),
        Array("\u{1b}[111111111111m".utf8),
        Array("\u{1b}[".utf8) + Array(repeating: 0x3b, count: 1024) + [0x6d],
        [0xc2, 0x9f],
    ]
    let bytes: [UInt8] = ordinary + Array(controlStrings.joined()) + [0x65, 0x6e, 0x64]
    let expected = ordinary + Array("end".utf8)
    for width in [1, 2, 5, 17, bytes.count] {
        var filter = TerminalOutputFilter()
        var observed: [UInt8] = []
        for index in stride(from: 0, to: bytes.count, by: width) {
            observed += filter.feed(Data(bytes[index..<min(bytes.count, index + width)]))
        }
        try require(observed == expected, "renderer control boundary or UTF-8 broken at chunk width \(width)")
    }
    var filter = TerminalOutputFilter()
    try require(filter.feed(Data([0xe4, 0x1b, 0x5f, 0x62, 0x1b, 0x5c, 0x41])) == [0xef, 0xbf, 0xbd, 0x41],
                "invalid UTF-8 must not conceal an escape")
    let first = Data("\u{1b}]52;c;aGVsbG8=".utf8)
    let second = Data("\u{1b}\\visible".utf8)
    _ = filter.feed(first + second)
    try require(filter.takeClipboardOffer() == nil, "OSC 52 is ignored without the foreground action")
    filter.armClipboardOffer(true)
    _ = filter.feed(Data("\u{1b}]52;c;?\u{07}".utf8))
    try require(filter.takeClipboardOffer() == nil, "OSC 52 read requests cannot disclose the device clipboard")
    let header = filter.feed(first)
    let tail = filter.feed(second)
    try require(header.isEmpty && String(decoding: tail, as: UTF8.self) == "visible" && filter.takeClipboardOffer() == "hello",
                "armed copy can receive one fragmented offer without giving the bytes to SwiftTerm")
    _ = filter.feed(first + second)
    try require(filter.takeClipboardOffer() == nil, "clipboard option is one shot")
}
