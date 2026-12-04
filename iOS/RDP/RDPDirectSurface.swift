#if os(iOS) && canImport(CloudSSHRDPShim)
import CloudSSHRDPShim
import CoreGraphics
import Foundation
import SwiftUI
import UIKit

struct RDPDirectLogin: CustomStringConvertible {
    let host: String
    let port: UInt16
    let fingerprint: String
    let username, domain, password: String

    var description: String { "RDPDirectLogin(<redacted>)" }
}

/// Observes the remote TLS leaf on a dedicated connection without taking Windows credentials.
final class RDPCertificateProbe: @unchecked Sendable {
    enum Failure: Error, Equatable {
        case invalidEndpoint
        case timedOut
        case negotiationFailed(UInt32)
    }

    private static let timeout: UInt32 = 8_000
    private let session: OpaquePointer
    private let lock = NSLock()
    private var outcome: Result<String, any Error>?
    private var waiter: CheckedContinuation<String, any Error>?

    @MainActor
    static func observe(host: String, port: UInt16, streamFD: Int32? = nil,
                        activateTransport: () throws -> Void = {}) async throws -> String {
        try Task.checkCancellation()
        let probe = try RDPCertificateProbe(host: host, port: port, streamFD: streamFD)
        try activateTransport()
        return try await withTaskCancellationHandler {
            let fingerprint = try await withCheckedThrowingContinuation { probe.start($0) }
            try Task.checkCancellation()
            return fingerprint
        } onCancel: {
            probe.finish(.failure(CancellationError()), stop: true)
        }
    }

    private init(host: String, port: UInt16, streamFD: Int32?) throws {
        guard !host.utf8.contains(0), let handle = host.withCString({ cloudssh_rdp_create_probe($0, port) }) else {
            throw Failure.invalidEndpoint
        }
        if let streamFD, !cloudssh_rdp_use_stream_fd(handle, streamFD) {
            cloudssh_rdp_destroy(handle)
            throw Failure.invalidEndpoint
        }
        session = handle
    }

    deinit { cloudssh_rdp_destroy(session) }

    private func start(_ continuation: CheckedContinuation<String, any Error>) {
        let completed = lock.withLock {
            if outcome == nil { waiter = continuation }
            return outcome
        }
        if let completed {
            continuation.resume(with: completed)
            return
        }
        let queue = DispatchQueue.global(qos: .userInitiated)
        // System DNS can outlast FreeRDP's abort event. Keep its context owned until the worker returns.
        queue.asyncAfter(deadline: .now() + .milliseconds(Int(Self.timeout) + 250)) { [weak self] in
            self?.finish(.failure(Failure.timedOut), stop: true)
        }
        queue.async { [self] in
            var digest = [UInt8](repeating: 0, count: 32)
            var code: UInt32 = 0
            let result = cloudssh_rdp_observe(session, Self.timeout, &digest, &code)
            switch result {
            case CLOUDSSH_RDP_CERTIFICATE_OBSERVED:
                finish(.success(digest.map { String(format: "%02x", $0) }.joined()))
            case CLOUDSSH_RDP_TIMED_OUT:
                finish(.failure(Failure.timedOut))
            case CLOUDSSH_RDP_CANCELLED:
                finish(.failure(CancellationError()))
            default:
                finish(.failure(Failure.negotiationFailed(code)))
            }
        }
    }

    private func finish(_ result: Result<String, any Error>, stop: Bool = false) {
        let completed = lock.withLock { () -> (Bool, CheckedContinuation<String, any Error>?) in
            guard outcome == nil else { return (false, nil) }
            outcome = result
            let continuation = waiter
            waiter = nil
            return (true, continuation)
        }
        guard completed.0 else { return }
        if stop { cloudssh_rdp_stop(session) }
        completed.1?.resume(with: result)
    }
}

struct RDPDirectStatistics {
    let width, height: UInt32
    let displayControlReady: Bool
    let firstFrameMilliseconds, frames, layoutsSent, inputsSent, inputsDropped: UInt64
    let windowsRTTMilliseconds: UInt32?
}

@MainActor
final class RDPDirectController: ObservableObject {
    enum State: Equatable {
        case idle, connecting, displaying, closed, certificateRejected, failed(UInt32)
    }

    @Published private(set) var state: State = .idle
    @Published private(set) var image: CGImage?
    private var worker: RDPDirectWorker?
    private var connectionID = UUID()
    private var inputActivity: (() -> Void)?

    func connect(_ login: RDPDirectLogin, streamFD: Int32? = nil, inputActivity: (() -> Void)? = nil,
                 firstFrame: @escaping @MainActor () -> Void, finished: @escaping @MainActor (Bool) -> Void) -> Bool {
        disconnect()
        let id = UUID()
        connectionID = id
        guard let engine = RDPDirectWorker(login: login, streamFD: streamFD,
            render: { [weak self] frame in
                guard let self, self.connectionID == id, let image = frame.image else { return }
                self.image = image
                if self.state == .connecting {
                    self.state = .displaying
                    firstFrame()
                }
            }, finish: { [weak self] result, code in
                guard let self, self.connectionID == id else { return }
                let hadFrame = self.state == .displaying
                self.worker = nil
                self.image = nil
                self.inputActivity = nil
                switch result {
                case CLOUDSSH_RDP_CERTIFICATE_REJECTED: self.state = .certificateRejected
                case CLOUDSSH_RDP_CLOSED, CLOUDSSH_RDP_CANCELLED: self.state = .closed
                default: self.state = .failed(code)
                }
                finished(hadFrame)
            }) else {
            state = .failed(0)
            return false
        }
        worker = engine
        self.inputActivity = inputActivity
        state = .connecting
        engine.start()
        return true
    }

    func disconnect() {
        connectionID = UUID()
        worker?.stop()
        worker = nil
        inputActivity = nil
        image = nil
        state = .idle
    }

    func pointer(_ flags: Int, _ x: UInt16, _ y: UInt16) -> Bool {
        recordActivity(worker?.pointer(flags, x, y) == true)
    }

    func key(_ code: UInt16, down: Bool) -> Bool { recordActivity(worker?.key(code, down: down) == true) }

    func shortcut(_ codes: [UInt16]) { _ = recordActivity(worker?.shortcut(codes) == true) }

    func text(_ input: String) -> Bool { recordActivity(worker?.text(input) == true) }

    private func recordActivity(_ accepted: Bool) -> Bool {
        if accepted { inputActivity?() }
        return accepted
    }

    func statistics() -> RDPDirectStatistics? { worker?.statistics() }

    fileprivate func updateViewport(_ size: CGSize, scale: CGFloat, enabled: Bool) {
        guard enabled, scale.isFinite, size.width.isFinite, size.height.isFinite,
              size.width >= 100, size.height >= 100 else {
            worker?.setViewport(width: 0, height: 0)
            return
        }
        let areaLimit: CGFloat = 1920 * 1200
        let pixelScale = min(scale, 1920 / max(size.width, size.height), sqrt(areaLimit / size.width / size.height))
        let width = UInt32(size.width * pixelScale) / 8 * 8
        let height = UInt32(size.height * pixelScale) / 8 * 8
        worker?.setViewport(width: width, height: height)
    }
}

private struct RDPDirectFrame: Sendable {
    let pixels: Data
    let width, height, stride: Int

    var image: CGImage? {
        guard let provider = CGDataProvider(data: pixels as CFData) else { return nil }
        let bitmap = CGBitmapInfo.byteOrder32Little.union(CGBitmapInfo(rawValue: CGImageAlphaInfo.noneSkipFirst.rawValue))
        return CGImage(width: width, height: height, bitsPerComponent: 8, bitsPerPixel: 32, bytesPerRow: stride,
                       space: CGColorSpaceCreateDeviceRGB(), bitmapInfo: bitmap, provider: provider,
                       decode: nil, shouldInterpolate: false, intent: .defaultIntent)
    }
}

/// The C client owns its event loop. The main actor sees a single newest pending frame.
private final class RDPDirectWorker: @unchecked Sendable {
    private let session: OpaquePointer
    private let render: @MainActor @Sendable (RDPDirectFrame) -> Void
    private let finished: @MainActor @Sendable (CloudSSHRDPResult, UInt32) -> Void
    private let lock = NSLock()
    private var queuedFrame: RDPDirectFrame?
    private var deliveryPending = false

    init?(login: RDPDirectLogin, streamFD: Int32?, render: @escaping @MainActor @Sendable (RDPDirectFrame) -> Void,
          finish: @escaping @MainActor @Sendable (CloudSSHRDPResult, UInt32) -> Void) {
        guard let pin = Self.digest(login.fingerprint),
              ![login.host, login.username, login.domain, login.password].contains(where: { $0.utf8.contains(0) }) else { return nil }
        let handle = pin.withUnsafeBufferPointer { digest in
            login.host.withCString { host in
                login.username.withCString { user in
                    login.domain.withCString { domain in
                        login.password.withCString { password in
                            var config = CloudSSHRDPConfiguration(host: host, port: login.port, leaf_sha256: digest.baseAddress,
                                username: user, domain: domain, password: password, width: 1280, height: 800)
                            return cloudssh_rdp_create(&config)
                        }
                    }
                }
            }
        }
        guard let handle else { return nil }
        if let streamFD, !cloudssh_rdp_use_stream_fd(handle, streamFD) {
            cloudssh_rdp_destroy(handle)
            return nil
        }
        session = handle
        self.render = render
        finished = finish
    }

    deinit { cloudssh_rdp_destroy(session) }

    func start() {
        DispatchQueue.global(qos: .userInitiated).async { [self] in
            let opaque = Unmanaged.passUnretained(self).toOpaque()
            var error: UInt32 = 0
            let result = cloudssh_rdp_run(session, opaque, { context, pixels, width, height, stride in
                guard let context, let pixels else { return }
                let worker = Unmanaged<RDPDirectWorker>.fromOpaque(context).takeUnretainedValue()
                let frame = RDPDirectFrame(pixels: Data(bytes: pixels, count: Int(height) * Int(stride)),
                                           width: Int(width), height: Int(height), stride: Int(stride))
                worker.add(frame)
            }, &error)
            let code = error
            DispatchQueue.main.async { [self] in finished(result, code) }
        }
    }

    func stop() { cloudssh_rdp_stop(session) }
    func pointer(_ flags: Int, _ x: UInt16, _ y: UInt16) -> Bool {
        guard let wire = UInt16(exactly: flags) else { return false }
        return cloudssh_rdp_mouse(session, wire, x, y)
    }
    func key(_ code: UInt16, down: Bool) -> Bool { cloudssh_rdp_key(session, code, down) }

    func shortcut(_ codes: [UInt16]) -> Bool {
        codes.withUnsafeBufferPointer { cloudssh_rdp_key_chord(session, $0.baseAddress, $0.count) }
    }

    func setViewport(width: UInt32, height: UInt32) { cloudssh_rdp_set_viewport(session, width, height) }

    func statistics() -> RDPDirectStatistics? {
        var value = CloudSSHRDPStatistics()
        guard cloudssh_rdp_statistics(session, &value) else { return nil }
        return RDPDirectStatistics(width: value.width, height: value.height, displayControlReady: value.display_control_ready,
            firstFrameMilliseconds: value.first_frame_ms, frames: value.frames, layoutsSent: value.layouts_sent,
            inputsSent: value.inputs_sent, inputsDropped: value.inputs_dropped,
            windowsRTTMilliseconds: value.has_windows_rtt ? value.windows_rtt_ms : nil)
    }

    func text(_ input: String) -> Bool {
        let units = Array(input.utf16.prefix(257))
        return units.withUnsafeBufferPointer { cloudssh_rdp_text(session, $0.baseAddress, $0.count) }
    }

    private func add(_ frame: RDPDirectFrame) {
        let needsDelivery = lock.withLock {
            queuedFrame = frame
            guard !deliveryPending else { return false }
            deliveryPending = true
            return true
        }
        guard needsDelivery else { return }
        DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            let frame = self.lock.withLock {
                let frame = self.queuedFrame
                self.queuedFrame = nil
                self.deliveryPending = false
                return frame
            }
            if let frame { self.render(frame) }
        }
    }

    private static func digest(_ fingerprint: String) -> [UInt8]? {
        let bytes = Array(fingerprint.utf8)
        guard bytes.count == 64 else { return nil }
        func nibble(_ byte: UInt8) -> UInt8? {
            switch byte {
            case 48...57: byte - 48
            case 97...102: byte - 87
            default: nil
            }
        }
        var digest = [UInt8]()
        digest.reserveCapacity(32)
        for index in stride(from: 0, to: bytes.count, by: 2) {
            guard let first = nibble(bytes[index]), let second = nibble(bytes[index + 1]) else { return nil }
            digest.append((first << 4) | second)
        }
        return digest
    }
}

struct RDPDirectSurface: UIViewRepresentable {
    @ObservedObject var controller: RDPDirectController
    var showKeyboard: Bool
    var dynamicResize: Bool = true
    var allowsInput: Bool = true

    func makeUIView(context: Context) -> RDPInputView { RDPInputView(frame: .zero) }

    func updateUIView(_ view: RDPInputView, context: Context) {
        view.controller = controller
        view.image = controller.image.map { UIImage(cgImage: $0) }
        view.allowsViewportUpdates = dynamicResize && !showKeyboard
        view.updateViewport()
        view.configureInput(enabled: allowsInput && controller.image != nil, softwareKeyboard: showKeyboard)
    }

    static func dismantleUIView(_ view: RDPInputView, coordinator: ()) {
        view.allowsViewportUpdates = false
        view.updateViewport()
        view.configureInput(enabled: false, softwareKeyboard: false)
        view.controller = nil
    }
}

enum RDPNativeInput {
    private static let letters: [UInt16] = [
        0x1e, 0x30, 0x2e, 0x20, 0x12, 0x21, 0x22, 0x23, 0x17, 0x24, 0x25, 0x26, 0x32,
        0x31, 0x18, 0x19, 0x10, 0x13, 0x1f, 0x14, 0x16, 0x2f, 0x11, 0x2d, 0x15, 0x2c,
    ]
    private static let special: [Int: UInt16] = [
        0x28: 0x1c, 0x29: 0x01, 0x2a: 0x0e, 0x2b: 0x0f, 0x2c: 0x39, // Enter, Escape, Backspace, Tab, Space
        0x2d: 0x0c, 0x2e: 0x0d, 0x2f: 0x1a, 0x30: 0x1b, 0x31: 0x2b, 0x32: 0x2b,
        0x33: 0x27, 0x34: 0x28, 0x35: 0x29, 0x36: 0x33, 0x37: 0x34, 0x38: 0x35, 0x39: 0x3a,
        0x44: 0x57, 0x45: 0x58, 0x46: 0x137, 0x47: 0x46, // F11, F12, Print Screen, Scroll Lock
        0x49: 0x152, 0x4a: 0x147, 0x4b: 0x149, 0x4c: 0x153, 0x4d: 0x14f, 0x4e: 0x151,
        0x4f: 0x14d, 0x50: 0x14b, 0x51: 0x150, 0x52: 0x148, // Right, Left, Down, Up
        0x53: 0x45, 0x54: 0x135, 0x55: 0x37, 0x56: 0x4a, 0x57: 0x4e, 0x58: 0x11c,
        0x59: 0x4f, 0x5a: 0x50, 0x5b: 0x51, 0x5c: 0x4b, 0x5d: 0x4c, 0x5e: 0x4d, 0x5f: 0x47,
        0x60: 0x48, 0x61: 0x49, 0x62: 0x52, 0x63: 0x53, 0x64: 0x56, 0x65: 0x15d,
        0xe0: 0x1d, 0xe1: 0x2a, 0xe2: 0x38, 0xe3: 0x15b, // Left Control, Shift, Alt, Windows
        0xe4: 0x11d, 0xe5: 0x36, 0xe6: 0x138, 0xe7: 0x15c,
    ]

    static func scancode(usage: Int) -> UInt16? {
        switch usage {
        case 0x04...0x1d: letters[usage - 0x04]
        case 0x1e...0x27: UInt16(usage - 0x1e + 0x02)
        case 0x3a...0x43: UInt16(usage - 0x3a + 0x3b)
        default: special[usage]
        }
    }

    static func wheelFlags(units: Int) -> Int? {
        guard (-255...255).contains(units), units != 0 else { return nil }
        return Int(CLOUDSSH_RDP_MOUSE_WHEEL) | (units & 0x01ff)
    }
}

final class RDPInputView: UIView, UIKeyInput, UIScrollViewDelegate {
    weak var controller: RDPDirectController?
    var allowsViewportUpdates = true
    var image: UIImage? {
        get { canvas.image }
        set {
            if newValue == nil, canvas.image != nil { scrollView.setZoomScale(1, animated: false) }
            canvas.image = newValue
        }
    }
    private let scrollView = UIScrollView()
    private let canvas = UIImageView()
    private var layoutSize = CGSize.zero
    private var dragLocation: (x: UInt16, y: UInt16)?
    private var heldKeys: [ObjectIdentifier: UInt16] = [:]
    private var acceptsInput = false
    private var usesSoftwareKeyboard = false
    private let hardwareInputView = UIView(frame: .zero)
    private var wheelFraction: CGFloat = 0

    override init(frame: CGRect) {
        super.init(frame: frame)
        backgroundColor = .black
        scrollView.delegate = self
        scrollView.contentInsetAdjustmentBehavior = .never
        scrollView.maximumZoomScale = 3
        scrollView.bounces = false
        scrollView.showsHorizontalScrollIndicator = false
        scrollView.showsVerticalScrollIndicator = false
        scrollView.delaysContentTouches = false
        scrollView.panGestureRecognizer.minimumNumberOfTouches = 2
        scrollView.panGestureRecognizer.allowedScrollTypesMask = []
        canvas.isUserInteractionEnabled = true
        canvas.contentMode = .scaleAspectFit
        scrollView.addSubview(canvas)
        addSubview(scrollView)
        let tap = UITapGestureRecognizer(target: self, action: #selector(click(_:)))
        let long = UILongPressGestureRecognizer(target: self, action: #selector(rightClick(_:)))
        let pan = UIPanGestureRecognizer(target: self, action: #selector(drag(_:)))
        pan.minimumNumberOfTouches = 1
        pan.maximumNumberOfTouches = 1
        tap.require(toFail: long)
        for gesture in [tap, long, pan] { canvas.addGestureRecognizer(gesture) }
        let finger = [NSNumber(value: UITouch.TouchType.direct.rawValue), NSNumber(value: UITouch.TouchType.pencil.rawValue)]
        long.allowedTouchTypes = finger
        let secondary = UITapGestureRecognizer(target: self, action: #selector(secondaryClick(_:)))
        secondary.allowedTouchTypes = [NSNumber(value: UITouch.TouchType.indirectPointer.rawValue)]
        secondary.buttonMaskRequired = .secondary
        let hover = UIHoverGestureRecognizer(target: self, action: #selector(hovered(_:)))
        let wheel = UIPanGestureRecognizer(target: self, action: #selector(wheelScrolled(_:)))
        wheel.allowedTouchTypes = []
        wheel.allowedScrollTypesMask = [.discrete, .continuous]
        for gesture in [secondary, hover, wheel] { canvas.addGestureRecognizer(gesture) }
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) { fatalError("Use the programmatic RDP surface") }

    override func layoutSubviews() {
        super.layoutSubviews()
        if layoutSize != bounds.size {
            layoutSize = bounds.size
            scrollView.setZoomScale(1, animated: false)
            scrollView.frame = bounds
            canvas.frame = CGRect(origin: .zero, size: layoutSize)
            scrollView.contentSize = layoutSize
            scrollView.contentOffset = .zero
        }
        updateViewport()
    }

    override func didMoveToWindow() {
        super.didMoveToWindow()
        updateViewport()
        updateInputFocus()
    }

    func updateViewport() {
        controller?.updateViewport(bounds.size, scale: max(1, traitCollection.displayScale),
                                   enabled: allowsViewportUpdates && window != nil)
    }

    func viewForZooming(in scrollView: UIScrollView) -> UIView? { canvas }

    override var canBecomeFirstResponder: Bool { acceptsInput }
    override var inputView: UIView? { usesSoftwareKeyboard ? nil : hardwareInputView }
    var hasText: Bool { true }
    var keyboardType: UIKeyboardType = .default
    var autocorrectionType: UITextAutocorrectionType = .no
    var autocapitalizationType: UITextAutocapitalizationType = .none

    func insertText(_ text: String) {
        guard acceptsInput else { return }
        if text == "\n" { press(0x1c) }
        else { _ = controller?.text(text) }
    }

    func deleteBackward() { press(0x0e) }

    private func press(_ code: UInt16) {
        if acceptsInput { controller?.shortcut([code]) }
    }

    func configureInput(enabled: Bool, softwareKeyboard: Bool) {
        let changedInput = acceptsInput != enabled
        let changedKeyboard = usesSoftwareKeyboard != softwareKeyboard
        usesSoftwareKeyboard = softwareKeyboard
        acceptsInput = enabled
        if changedInput || changedKeyboard { updateInputFocus() }
        if changedKeyboard && isFirstResponder { reloadInputViews() }
    }

    private func updateInputFocus() {
        guard acceptsInput, window != nil else {
            releaseInputs()
            if isFirstResponder { _ = resignFirstResponder() }
            return
        }
        if !isFirstResponder { _ = becomeFirstResponder() }
    }

    override func resignFirstResponder() -> Bool {
        let resigned = super.resignFirstResponder()
        if resigned { releaseInputs() }
        return resigned
    }

    private func releaseInputs() {
        for code in Set(heldKeys.values) { _ = controller?.key(code, down: false) }
        heldKeys.removeAll()
        if let dragLocation {
            _ = controller?.pointer(Int(CLOUDSSH_RDP_MOUSE_LEFT), dragLocation.x, dragLocation.y)
        }
        dragLocation = nil
        wheelFraction = 0
    }

    override func pressesBegan(_ presses: Set<UIPress>, with event: UIPressesEvent?) {
        var unhandled = presses
        if acceptsInput {
            for press in presses.sorted(by: { isModifier($0) && !isModifier($1) }) {
                guard let usage = press.key?.keyCode.rawValue, let code = RDPNativeInput.scancode(usage: usage) else { continue }
                unhandled.remove(press)
                let id = ObjectIdentifier(press)
                if controller?.key(code, down: true) == true { heldKeys[id] = code }
            }
        }
        if !unhandled.isEmpty { super.pressesBegan(unhandled, with: event) }
    }

    override func pressesEnded(_ presses: Set<UIPress>, with event: UIPressesEvent?) {
        let unhandled = release(presses)
        if !unhandled.isEmpty { super.pressesEnded(unhandled, with: event) }
    }

    override func pressesCancelled(_ presses: Set<UIPress>, with event: UIPressesEvent?) {
        let unhandled = release(presses)
        if !unhandled.isEmpty { super.pressesCancelled(unhandled, with: event) }
    }

    private func release(_ presses: Set<UIPress>) -> Set<UIPress> {
        var unhandled = presses
        for press in presses.sorted(by: { !isModifier($0) && isModifier($1) }) {
            if let code = heldKeys.removeValue(forKey: ObjectIdentifier(press)) {
                if !heldKeys.values.contains(code) { _ = controller?.key(code, down: false) }
                unhandled.remove(press)
            } else if let usage = press.key?.keyCode.rawValue, RDPNativeInput.scancode(usage: usage) != nil {
                unhandled.remove(press)
            }
        }
        return unhandled
    }

    private func isModifier(_ press: UIPress) -> Bool {
        press.key.map { (0xe0...0xe7).contains($0.keyCode.rawValue) } == true
    }

    @objc private func click(_ tap: UITapGestureRecognizer) { click(tap.location(in: canvas), button: Int(CLOUDSSH_RDP_MOUSE_LEFT)) }

    @objc private func rightClick(_ touch: UILongPressGestureRecognizer) {
        if touch.state == .began { click(touch.location(in: canvas), button: Int(CLOUDSSH_RDP_MOUSE_RIGHT)) }
    }

    @objc private func secondaryClick(_ tap: UITapGestureRecognizer) {
        click(tap.location(in: canvas), button: Int(CLOUDSSH_RDP_MOUSE_RIGHT))
    }

    @objc private func hovered(_ gesture: UIHoverGestureRecognizer) {
        guard acceptsInput, gesture.state == .began || gesture.state == .changed,
              let point = remotePoint(gesture.location(in: canvas)) else { return }
        _ = controller?.pointer(Int(CLOUDSSH_RDP_MOUSE_MOVE), point.x, point.y)
    }

    @objc private func wheelScrolled(_ gesture: UIPanGestureRecognizer) {
        let delta = gesture.translation(in: self).y
        gesture.setTranslation(.zero, in: self)
        guard acceptsInput, delta.isFinite, [.began, .changed, .ended].contains(gesture.state),
              let point = remotePoint(gesture.location(in: canvas)) else { wheelFraction = 0; return }
        let rotation = wheelFraction + min(240, max(-240, delta * 3))
        let units = Int(rotation)
        if let flags = RDPNativeInput.wheelFlags(units: units) {
            _ = controller?.pointer(Int(CLOUDSSH_RDP_MOUSE_MOVE), point.x, point.y)
            _ = controller?.pointer(flags, point.x, point.y)
        }
        wheelFraction = gesture.state == .ended ? 0 : rotation - CGFloat(units)
    }

    private func click(_ location: CGPoint, button: Int) {
        guard acceptsInput, let point = remotePoint(location) else { return }
        if !isFirstResponder { _ = becomeFirstResponder() }
        _ = controller?.pointer(Int(CLOUDSSH_RDP_MOUSE_MOVE), point.x, point.y)
        if controller?.pointer(button | Int(CLOUDSSH_RDP_MOUSE_DOWN), point.x, point.y) == true {
            _ = controller?.pointer(button, point.x, point.y)
        }
    }

    @objc private func drag(_ pan: UIPanGestureRecognizer) {
        guard acceptsInput else { return }
        let point = remotePoint(pan.location(in: canvas), clamp: dragLocation != nil)
        let left = Int(CLOUDSSH_RDP_MOUSE_LEFT)
        switch pan.state {
        case .began:
            guard let point else { return }
            _ = controller?.pointer(Int(CLOUDSSH_RDP_MOUSE_MOVE), point.x, point.y)
            if controller?.pointer(left | Int(CLOUDSSH_RDP_MOUSE_DOWN), point.x, point.y) == true { dragLocation = point }
        case .changed:
            if dragLocation != nil, let point {
                _ = controller?.pointer(Int(CLOUDSSH_RDP_MOUSE_MOVE), point.x, point.y)
                dragLocation = point
            }
        case .ended, .cancelled, .failed:
            if let dragLocation {
                let release = point ?? dragLocation
                _ = controller?.pointer(left, release.x, release.y)
            }
            dragLocation = nil
        default: break
        }
    }

    private func remotePoint(_ point: CGPoint, clamp: Bool = false) -> (x: UInt16, y: UInt16)? {
        let bounds = canvas.bounds
        guard let frame = image?.cgImage, bounds.width > 0, bounds.height > 0 else { return nil }
        let width = CGFloat(frame.width)
        let height = CGFloat(frame.height)
        let scale = min(bounds.width / width, bounds.height / height)
        let origin = CGPoint(x: (bounds.width - width * scale) / 2, y: (bounds.height - height * scale) / 2)
        let x = (point.x - origin.x) / scale
        let y = (point.y - origin.y) / scale
        guard clamp || (x >= 0 && x < width && y >= 0 && y < height) else { return nil }
        return (UInt16(min(max(x, 0), width - 1)), UInt16(min(max(y, 0), height - 1)))
    }
}
#endif
