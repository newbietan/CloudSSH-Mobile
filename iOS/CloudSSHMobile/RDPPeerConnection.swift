#if canImport(CloudSSHRDPShim)
import CloudSSHMobileCore
import CloudSSHRDPShim
import Foundation

struct RDPPeerConnectionSettings {
    let credentials: MobileRDPPeerCredentials
    let request: URLRequest
    let renew: @MainActor (String) async throws -> Void
}

/// The Worker authorizes and signals the peer. RDP bytes stay in the selected,
/// ordered WebRTC data channel and the private socket consumed by FreeRDP.
@MainActor
final class RDPPeerConnection {
    enum Purpose: Equatable { case desktop, certificate }
    enum PreflightError: Error { case unavailable }

    private let rdp: RDPStreamSocket
    private let bridge: RDPStreamSocket
    private let peer: NativeRDPPeer
    private let delegate: RDPPeerWebSocketDelegate
    private let session: URLSession
    private let socket: URLSessionWebSocketTask
    private var tasks: [Task<Void, Never>] = []
    private var outbound = RDPPeerCredit()
    private var inbound = RDPPeerCredit()
    private var stopped = false
    private var ready = false
    private var purpose = Purpose.desktop
    private var reportedDesktop = false
    private var lastActivity: ContinuousClock.Instant?
    private var probeID = 0
    private var pendingProbe: (id: Int, time: ContinuousClock.Instant)?
    private var roundTrip: (milliseconds: Int, time: ContinuousClock.Instant)?
    private var lastBinaryFrame: ContinuousClock.Instant?

    var engineSocket: Int32 { rdp.descriptor }

    init(request: URLRequest, useSTUN: Bool = true) throws {
        let (rdp, bridge) = try RDPStreamSocket.makePair()
        self.rdp = rdp
        self.bridge = bridge
        peer = try NativeRDPPeer(useSTUN: useSTUN)
        delegate = RDPPeerWebSocketDelegate()
        let configuration = URLSessionConfiguration.ephemeral
        configuration.httpShouldSetCookies = false
        configuration.httpCookieStorage = nil
        configuration.urlCredentialStorage = nil
        configuration.urlCache = nil
        configuration.timeoutIntervalForRequest = 12
        session = URLSession(configuration: configuration, delegate: delegate, delegateQueue: nil)
        socket = session.webSocketTask(with: request)
        socket.maximumMessageSize = 14_000
    }

    func negotiate(ticket: String, renew: (@MainActor (String) async throws -> Void)? = nil) async throws {
        let routeDeadline = ContinuousClock.now + .seconds(20)
        let deadline = Task { @MainActor [weak self] in
            do { try await Task.sleep(for: .seconds(21)) } catch { return }
            self?.stop()
        }
        defer { deadline.cancel() }
        socket.resume()
        var opened = delegate.opened.makeAsyncIterator()
        guard await opened.next() == true, !stopped else { throw Failure.signalling }
        try await signal(Control(type: "ticket", ticket: ticket))
        let pairing: Control
        do { pairing = try await nextSignal() }
        catch {
            try Task.checkCancellation()
            if !stopped, socket.closeCode == .normalClosure, socket.closeReason == Data("peer_unavailable".utf8) {
                throw PreflightError.unavailable
            }
            throw error
        }
        guard pairing.type == "paired", let lease = pairing.lease,
              UUID(uuidString: lease)?.uuidString.lowercased() == lease else { throw Failure.signalling }
        if let renew {
            run { connection in
                while !Task.isCancelled {
                    try await Task.sleep(for: .seconds(12))
                    try await renew(lease)
                    guard !connection.stopped else { return }
                }
            }
        }

        try peer.start()
        let offerDeadline = ContinuousClock.now + .seconds(7)
        var offer: String?
        while offer == nil, !stopped, ContinuousClock.now < offerDeadline {
            offer = try peer.offer()
            if offer == nil { try await Task.sleep(for: .milliseconds(35)) }
        }
        guard let offer, !stopped else { throw Failure.channel }
        try await signal(Control(type: "offer", sdp: offer))
        let answer = try await nextSignal()
        guard answer.type == "answer", let sdp = answer.sdp else { throw Failure.signalling }
        try peer.setAnswer(sdp)
        let directDeadline = min(routeDeadline, ContinuousClock.now + .seconds(14))
        while !stopped {
            try Task.checkCancellation()
            guard let frame = try await peer.receive() else {
                if !stopped, ContinuousClock.now >= directDeadline { throw PreflightError.unavailable }
                continue
            }
            guard frame.text,
                  let control = try? decodeControl(frame.bytes, maximum: 192), control.type == "direct_ready",
                  let local = control.local, let remote = control.remote,
                  Self.directCandidates.contains(local), Self.directCandidates.contains(remote),
                  peer.hasDirectPath else { throw Failure.channel }
            return
        }
        throw Failure.channel
    }

    /// Run only after FreeRDP has duplicated the engine descriptor.
    func activate(purpose: Purpose = .desktop) -> Bool {
        guard !stopped, !ready, peer.hasDirectPath else { return false }
        self.purpose = purpose
        ready = true
        run { connection in
            while !Task.isCancelled {
                let message = try await connection.nextSignal()
                guard connection.purpose == .desktop, connection.reportedDesktop,
                      message.type == "desktop_recorded" else { throw Failure.signalling }
            }
        }
        run { connection in
            while !Task.isCancelled, let bytes = try await connection.bridge.read(maximumBytes: RDPPeerCredit.frameBytes) {
                try await connection.sendData(bytes, outgoing: true)
            }
        }
        run { connection in
            while !Task.isCancelled {
                guard let frame = try await connection.peer.receive() else { continue }
                try await connection.acceptFrame(frame)
            }
        }
        run { connection in
            while !Task.isCancelled {
                let pending = connection.inbound.transferred != connection.inbound.acknowledged
                try await Task.sleep(for: .milliseconds(pending ? 12 : 100))
                try await connection.reportReadCredit()
            }
        }
        if purpose == .desktop {
            run { connection in
                while !Task.isCancelled {
                    try await Task.sleep(for: .seconds(5))
                    connection.probeLatency()
                }
            }
        }
        return true
    }

    func desktopReady() {
        guard purpose == .desktop, ready, !stopped, !reportedDesktop else { return }
        reportedDesktop = true
        report("desktop_ready")
    }

    func activity() {
        let now = ContinuousClock.now
        guard purpose == .desktop, ready, !stopped, lastActivity.map({ now - $0 >= .seconds(5) }) ?? true else { return }
        lastActivity = now
        report("activity")
    }

    func roundTripMilliseconds() -> Int? {
        guard !stopped, let roundTrip, ContinuousClock.now - roundTrip.time <= .seconds(15) else { return nil }
        return roundTrip.milliseconds
    }

    func stop() {
        guard !stopped else { return }
        stopped = true
        for task in tasks { task.cancel() }
        tasks.removeAll()
        bridge.interrupt()
        peer.stop()
        socket.cancel(with: .goingAway, reason: nil)
        session.invalidateAndCancel()
    }

    deinit {
        for task in tasks { task.cancel() }
        bridge.interrupt()
        peer.stop()
        socket.cancel(with: .goingAway, reason: nil)
        session.invalidateAndCancel()
    }

    private func acceptFrame(_ frame: NativeRDPPeer.Frame) async throws {
        if frame.text {
            let control = try decodeControl(frame.bytes, maximum: 192)
            switch control.type {
            case "ack":
                guard let bytes = control.bytes, outbound.acknowledge(bytes) else { throw Failure.channel }
            case "pong":
                guard let id = control.id, (1...Int(Int32.max)).contains(id) else { throw Failure.channel }
                recordLatency(id: id)
            default:
                throw Failure.channel
            }
        } else {
            guard inbound.canTransfer(frame.bytes.count) else { throw Failure.channel }
            lastBinaryFrame = .now
            try await bridge.deliver(frame.bytes)
            guard inbound.transfer(frame.bytes.count) else { throw Failure.channel }
        }
    }

    private func probeLatency() {
        guard ready, reportedDesktop, !stopped, inbound.transferred == inbound.acknowledged,
              outbound.transferred == outbound.acknowledged,
              lastBinaryFrame.map({ ContinuousClock.now - $0 >= .milliseconds(250) }) ?? true else { return }
        let id = probeID == Int(Int32.max) ? 1 : probeID + 1
        let probe = Data("{\"type\":\"ping\",\"id\":\(id)}".utf8)
        let sent = ContinuousClock.now
        // The data channel can be full. A skipped probe leaves the stream's credit intact.
        if (try? peer.send(probe, text: true)) == true {
            probeID = id
            pendingProbe = (id, sent)
        }
    }

    private func recordLatency(id: Int) {
        guard let probe = pendingProbe, probe.id == id else { return }
        pendingProbe = nil
        let now = ContinuousClock.now
        let elapsed = now - probe.time
        guard elapsed >= .zero, elapsed <= .seconds(15) else { return }
        let parts = elapsed.components
        roundTrip = (Int(parts.seconds * 1_000 + parts.attoseconds / 1_000_000_000_000_000), now)
    }

    private func reportReadCredit() async throws {
        let pending = Int(cloudssh_peer_socket_pending(engineSocket))
        guard let consumed = inbound.consumed(bufferedBytes: pending) else { throw Failure.channel }
        guard consumed > inbound.acknowledged else { return }
        let ack = Data("{\"type\":\"ack\",\"bytes\":\(consumed)}".utf8)
        // A full send queue can drain while more bytes reach the engine. The ACK
        // carries the earlier lower bound and is committed only once queued.
        try await sendData(ack, outgoing: false)
        guard inbound.acknowledge(consumed) else { throw Failure.channel }
    }

    private func sendData(_ bytes: Data, outgoing: Bool) async throws {
        let deadline = ContinuousClock.now + .seconds(25)
        while !stopped, ContinuousClock.now < deadline {
            try Task.checkCancellation()
            if (!outgoing || outbound.canTransfer(bytes.count)), try peer.send(bytes, text: !outgoing) {
                if outgoing { outbound.transfer(bytes.count) }
                return
            }
            try await Task.sleep(for: .milliseconds(12))
        }
        throw Failure.channel
    }

    private func nextSignal() async throws -> Control {
        guard case .string(let message) = try await socket.receive() else { throw Failure.signalling }
        return try decodeControl(Data(message.utf8), maximum: 14_000)
    }

    private func signal(_ message: Control) async throws {
        let encoded = try JSONEncoder().encode(message)
        try await socket.send(.string(String(decoding: encoded, as: UTF8.self)))
    }

    private func report(_ type: String) {
        Task { @MainActor [weak self] in
            guard let self, !self.stopped else { return }
            do { try await self.signal(Control(type: type)) }
            catch { self.stop() }
        }
    }

    private func run(_ action: @escaping @MainActor (RDPPeerConnection) async throws -> Void) {
        tasks.append(Task { @MainActor [weak self] in
            guard let self else { return }
            defer { self.stop() }
            try? await action(self)
        })
    }

    private func decodeControl(_ data: Data, maximum: Int) throws -> Control {
        guard data.count <= maximum else { throw Failure.signalling }
        return try JSONDecoder().decode(Control.self, from: data)
    }

    private static let directCandidates: Set<String> = ["host", "srflx", "prflx"]
    private enum Failure: Error { case signalling, channel }
    private struct Control: Codable {
        let type: String
        var ticket: String? = nil
        var lease: String? = nil
        var sdp: String? = nil
        var local: String? = nil
        var remote: String? = nil
        var bytes: UInt64? = nil
        var id: Int? = nil
    }
}

private final class RDPPeerWebSocketDelegate: NSObject, URLSessionWebSocketDelegate {
    private let upgrade = AsyncStream<Bool>.makeStream(bufferingPolicy: .bufferingNewest(1))
    var opened: AsyncStream<Bool> { upgrade.stream }

    func urlSession(_ session: URLSession, webSocketTask: URLSessionWebSocketTask, didOpenWithProtocol protocolName: String?) {
        upgrade.continuation.yield(protocolName == CloudMobileAPI.rdpPeerSubprotocol)
        upgrade.continuation.finish()
    }

    func urlSession(_ session: URLSession, webSocketTask: URLSessionWebSocketTask,
                    didCloseWith closeCode: URLSessionWebSocketTask.CloseCode, reason: Data?) {
        upgrade.continuation.finish()
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: (any Error)?) {
        upgrade.continuation.finish()
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping @Sendable (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}

/// libdatachannel owns the callbacks and receive queue. An outstanding receive
/// retains this object until the serialized blocking C call has returned.
private final class NativeRDPPeer: @unchecked Sendable {
    private let handle: OpaquePointer
    private let reader = DispatchQueue(label: "com.cloudssh.rdp.peer.receive")
    private enum Failure: Error { case peer }

    struct Frame: Sendable {
        let bytes: Data
        let text: Bool
    }

    init(useSTUN: Bool) throws {
        guard let handle = cloudssh_peer_create(useSTUN) else { throw Failure.peer }
        self.handle = handle
    }

    func start() throws {
        guard cloudssh_peer_start(handle) else { throw Failure.peer }
    }

    func offer() throws -> String? {
        var buffer = [CChar](repeating: 0, count: 12_289)
        let size = Int(cloudssh_peer_offer(handle, &buffer, buffer.count))
        if size == 0 { return nil }
        guard size > 0, size < buffer.count else { throw Failure.peer }
        return String(decoding: buffer.prefix(size).map { UInt8(bitPattern: $0) }, as: UTF8.self)
    }

    func setAnswer(_ answer: String) throws {
        guard answer.withCString({ cloudssh_peer_set_answer(handle, $0, answer.utf8.count) }) else {
            throw Failure.peer
        }
    }

    var hasDirectPath: Bool { cloudssh_peer_has_direct_path(handle) }

    func send(_ bytes: Data, text: Bool) throws -> Bool {
        let count = bytes.withUnsafeBytes {
            cloudssh_peer_send(handle, $0.bindMemory(to: UInt8.self).baseAddress, $0.count, text)
        }
        if count == 0 { return false }
        guard Int(count) == bytes.count else { throw Failure.peer }
        return true
    }

    func receive() async throws -> Frame? {
        try await withCheckedThrowingContinuation { continuation in
            reader.async { [self] in
                var text = false
                var bytes = Data(count: RDPPeerCredit.frameBytes)
                let size = Int(bytes.withUnsafeMutableBytes {
                    cloudssh_peer_receive(handle, $0.bindMemory(to: UInt8.self).baseAddress, $0.count, &text, 500)
                })
                if size == 0 { continuation.resume(returning: nil) }
                else if size < 0 || size > bytes.count { continuation.resume(throwing: Failure.peer) }
                else {
                    bytes.count = size
                    continuation.resume(returning: Frame(bytes: bytes, text: text))
                }
            }
        }
    }

    func stop() { cloudssh_peer_stop(handle) }
    deinit { cloudssh_peer_destroy(handle) }
}
#endif
