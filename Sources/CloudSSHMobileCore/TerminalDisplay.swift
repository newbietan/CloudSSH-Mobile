import Foundation

/// A local display preference, independent of server credentials and cloud sync.
public enum TerminalFontSize {
    public static let preferenceKey = "cloudssh.terminal.fontPoints"
    public static let standard = 14
    public static let limits = 11...20

    public static func clamped(_ points: Int) -> Int {
        min(limits.upperBound, max(limits.lowerBound, points))
    }

    /// Commit a pinch once on release; don't reflow a live terminal on each touch update.
    public static func zoomed(_ points: Int, scale: Double) -> Int {
        let start = clamped(points)
        guard scale.isFinite, scale > 0 else { return start }
        let value = Double(start) * scale
        let bounded = min(Double(limits.upperBound), max(Double(limits.lowerBound), value))
        return Int(bounded.rounded())
    }
}

public enum TerminalWidthMode: String, Sendable {
    case fit, columns80

    public var columnCount: Int? { self == .columns80 ? 80 : nil }
}

/// The terminal and its visible viewport may have different widths. Offset is local to the viewport.
public struct TerminalHorizontalLayout: Equatable, Sendable {
    public let visibleWidth: Double
    public let cellWidth: Double
    public let canvasWidth: Double

    public init?(mode: TerminalWidthMode, visibleWidth: Double, cellWidth: Double) {
        guard visibleWidth.isFinite, visibleWidth > 0, cellWidth.isFinite, cellWidth >= 1 else { return nil }
        // SwiftTerm floors frame width / cell width. A fraction of a point prevents 79.999...
        // from becoming 79 without creating another column or scaling the glyphs.
        let canvas = mode.columnCount.map { Double($0) * cellWidth + 0.25 } ?? visibleWidth
        guard canvas.isFinite else { return nil }
        self.visibleWidth = visibleWidth
        self.cellWidth = cellWidth
        self.canvasWidth = canvas
    }

    public var maxOffset: Double { max(0, canvasWidth - visibleWidth) }

    public func clampedOffset(_ value: Double) -> Double {
        guard value.isFinite else { return 0 }
        return min(maxOffset, max(0, value))
    }

    public func caretOffset(from value: Double, minimumX: Double, maximumX: Double) -> Double {
        let current = clampedOffset(value)
        guard minimumX.isFinite, maximumX.isFinite, minimumX <= maximumX else { return current }
        if minimumX < current { return clampedOffset(minimumX - cellWidth) }
        if maximumX > current + visibleWidth { return clampedOffset(maximumX + cellWidth - visibleWidth) }
        return current
    }
}
