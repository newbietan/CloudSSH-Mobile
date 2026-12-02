#if os(iOS)
import CloudSSHMobileCore
import SwiftTerm
import UIKit

/// Only an attached, laid-out UIKit canvas may publish dimensions to the SSH session.
@MainActor
final class TerminalViewport: UIView, UIGestureRecognizerDelegate {
    private struct Grid: Equatable {
        let columns: Int
        let rows: Int
    }

    let terminal: TerminalView
    var onMeasured: ((Int, Int) -> Void)?
    var onFontChange: ((Int) -> Void)?
    private let clip = UIView()
    private let position = UISlider()
    private var fontPoints = TerminalFontSize.standard
    private var widthMode = TerminalWidthMode.fit
    private var horizontal: TerminalHorizontalLayout?
    private var offset = 0.0
    private var panStart = 0.0
    private var measured: Grid?
    private var reported: Grid?
    private var reporting = false
    private lazy var pinch = UIPinchGestureRecognizer(target: self, action: #selector(resizeFont(_:)))
    private lazy var pan = UIPanGestureRecognizer(target: self, action: #selector(panWidth(_:)))

    init(terminal: TerminalView) {
        self.terminal = terminal
        super.init(frame: .zero)
        clipsToBounds = true
        backgroundColor = terminal.nativeBackgroundColor
        terminal.contentInsetAdjustmentBehavior = .never
        clip.clipsToBounds = true
        clip.addSubview(terminal)
        addSubview(clip)
        position.isHidden = true
        position.accessibilityIdentifier = "terminal-horizontal-position"
        position.addTarget(self, action: #selector(slideWidth(_:)), for: .valueChanged)
        addSubview(position)
        pinch.delegate = self
        clip.addGestureRecognizer(pinch)
        pan.delegate = self
        pan.maximumNumberOfTouches = 1
        pan.allowedTouchTypes = [NSNumber(value: UITouch.TouchType.direct.rawValue)]
        pan.isEnabled = false
        clip.addGestureRecognizer(pan)
        // A dominant horizontal drag wins only in an offscreen, non-mouse grid.
        // The SwiftTerm scroll view remains responsible for vertical history.
        terminal.panGestureRecognizer.require(toFail: pan)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) { fatalError("Use the programmatic terminal viewport") }

    func configure(fontPoints: Int, widthMode: TerminalWidthMode, positionLabel: String) {
        position.accessibilityLabel = positionLabel
        let value = TerminalFontSize.clamped(fontPoints)
        guard value != self.fontPoints || widthMode != self.widthMode else { return }
        self.fontPoints = value
        if widthMode != self.widthMode {
            self.widthMode = widthMode
            offset = 0
        }
        setNeedsLayout()
    }

    func shift(columns: Int) {
        guard let horizontal else { return }
        setOffset(offset + Double(columns) * horizontal.cellWidth)
    }

    func showCaret() {
        guard let horizontal, horizontal.maxOffset > 0 else { return }
        let caret = terminal.caretFrame
        if !caret.isEmpty {
            setOffset(horizontal.caretOffset(from: offset, minimumX: Double(caret.minX), maximumX: Double(caret.maxX)))
        }
    }

    override func didMoveToWindow() {
        super.didMoveToWindow()
        if window == nil { measured = nil; reported = nil }
        else { setNeedsLayout() }
    }

    override func layoutSubviews() {
        super.layoutSubviews()
        guard window != nil, bounds.width >= 44, bounds.height >= 32 else { measured = nil; return }
        let previous = horizontal
        let zoomed = terminal.font.pointSize != CGFloat(fontPoints)
        if zoomed {
            // SwiftTerm 1.19's font setter calls its public resize/softReset path on a
            // nonzero frame. Update metrics on an empty frame, then let normal layout
            // resize the same buffer, keeping the alternate screen and terminal modes.
            terminal.transform = .identity
            terminal.frame = .zero
            terminal.setNeedsLayout()
            terminal.layoutIfNeeded()
            terminal.font = .monospacedSystemFont(ofSize: CGFloat(fontPoints), weight: .regular)
        }
        let engine = terminal.getTerminal()
        // SwiftTerm's own pixel-snapped advance, not a hand-estimated glyph width.
        let cellWidth = Double(terminal.getOptimalFrameSize().width) / Double(engine.cols)
        guard let next = TerminalHorizontalLayout(mode: widthMode, visibleWidth: Double(bounds.width), cellWidth: cellWidth) else {
            measured = nil
            return
        }
        horizontal = next
        if zoomed, let previous { offset = offset / previous.cellWidth * next.cellWidth }
        let canPan = next.maxOffset >= 1
        // The rail consumes space only when useful and fits above the software keyboard.
        let rail: CGFloat = canPan && bounds.height >= 100 ? 44 : 0
        clip.frame = CGRect(x: 0, y: 0, width: bounds.width, height: bounds.height - rail)
        position.isHidden = rail == 0
        if rail > 0 { position.frame = CGRect(x: 16, y: clip.frame.maxY, width: bounds.width - 32, height: rail) }
        if pan.isEnabled != canPan { pan.isEnabled = canPan }
        let size = CGSize(width: CGFloat(next.canvasWidth), height: clip.bounds.height)
        if terminal.bounds.size != size {
            terminal.transform = .identity
            terminal.frame = CGRect(origin: .zero, size: size)
        }
        terminal.layoutIfNeeded()
        setOffset(offset)
        guard widthMode.columnCount.map({ $0 == engine.cols }) ?? true else { measured = nil; return }
        measured = Grid(columns: engine.cols, rows: engine.rows)
        report()
    }

    private func report() {
        guard !reporting, measured != reported else { return }
        reporting = true
        // UIKit may lay out during a SwiftUI update. Publish the latest geometry once
        // after that pass, never from the library's intermediate font-size callback.
        DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            self.reporting = false
            guard self.window != nil, let latest = self.measured, latest != self.reported else { return }
            self.reported = latest
            self.onMeasured?(latest.columns, latest.rows)
        }
    }

    override func gestureRecognizerShouldBegin(_ gestureRecognizer: UIGestureRecognizer) -> Bool {
        guard window != nil, !terminal.selectionActive else { return false }
        if gestureRecognizer === pan {
            // If Vim/tmux negotiated mouse input, leave gestures inside the terminal intact.
            // The dedicated rail and menu remain available and never send SSH input.
            guard terminal.getTerminal().mouseMode == .off, (horizontal?.maxOffset ?? 0) >= 1 else { return false }
            let velocity = pan.velocity(in: clip)
            return abs(velocity.x) > abs(velocity.y) * 1.35
        }
        return super.gestureRecognizerShouldBegin(gestureRecognizer)
    }

    private func setOffset(_ desired: Double) {
        guard let horizontal else { return }
        offset = horizontal.clampedOffset(desired)
        terminal.transform = CGAffineTransform(translationX: -CGFloat(offset), y: 0)
        if !position.isHidden { position.value = Float(offset / horizontal.maxOffset) }
    }

    @objc private func slideWidth(_ sender: UISlider) {
        guard let horizontal else { return }
        setOffset(Double(sender.value) * horizontal.maxOffset)
    }

    @objc private func panWidth(_ gesture: UIPanGestureRecognizer) {
        switch gesture.state {
        case .began: panStart = offset
        case .changed, .ended: setOffset(panStart - Double(gesture.translation(in: clip).x))
        default: break
        }
    }

    @objc private func resizeFont(_ gesture: UIPinchGestureRecognizer) {
        guard gesture.state == .ended else { return }
        let next = TerminalFontSize.zoomed(fontPoints, scale: Double(gesture.scale))
        if next != fontPoints { onFontChange?(next) }
    }
}
#endif
