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
}
