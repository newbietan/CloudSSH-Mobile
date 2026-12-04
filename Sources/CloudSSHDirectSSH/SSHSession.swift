import CloudSSHMobileCore
import Foundation
import NIOCore
import NIOPosix
import NIOSSH

public struct SSHTerminalSize: Equatable, Sendable {
    public let columns: Int
    public let rows: Int

    public init?(columns: Int, rows: Int) {
        guard (1...500).contains(columns), (1...300).contains(rows) else { return nil }
        self.columns = columns
        self.rows = rows
    }

    public static let standard = Self(columns: 80, rows: 24)!
}

public struct ObservedSSHHostKey: Equatable, Sendable {
    public let address: SSHAddress
    public let algorithm: String
    public let fingerprint: SSHFingerprint
}

public enum SSHSessionFailure: Error, Equatable, Sendable {
    case invalidPassword
    case missingPrivateKey(SSHAddress)
    case invalidRoute
    case jumpUnavailable(SSHAddress)
    case transportUnavailable
    case handshakeFailed
    case hostKeyRequiresTrust(ObservedSSHHostKey)
    case hostKeyChanged(ObservedSSHHostKey, expected: SSHFingerprint)
    case hostKeyChangedDuringSession
    case authenticationRejected
    case ptyRejected
    case shellRejected
    case timedOut
    case outputBacklog
    case inputBacklog
}

public enum SSHSessionEvent: Equatable, Sendable {
    case checkingHost
    case authenticating
    case authenticationChallenge(SSHKeyboardInteractiveChallenge)
    case openingShell
    case shellReady
    case output(Data)
    case closed(SSHSessionFailure?)
}

public enum SSHAuthenticationPolicy: Hashable, Sendable {
    public enum Order: CaseIterable, Hashable, Sendable {
        case serverDirected, credentialFirst, keyboardInteractiveFirst
    }

    case single
    case credentialAndKeyboardInteractive(order: Order)
}

public struct SSHConnectionHop: Sendable {
    public let profile: LocalServerProfile
    let password: String?
    let trustedFingerprint: SSHFingerprint?
    let identity: SSHPrivateKeyIdentity?
    let tunnel: SSHTunnelEndpoint?
    let authentication: LocalSSHAuthentication
    let authenticationPolicy: SSHAuthenticationPolicy

    public init(profile: LocalServerProfile, password: String? = nil, trustedFingerprint: SSHFingerprint?,
                identity: SSHPrivateKeyIdentity? = nil, tunnel: SSHTunnelEndpoint? = nil, keyboardInteractive: Bool = false,
                authenticationPolicy: SSHAuthenticationPolicy = .single) {
        let method: LocalSSHAuthentication = keyboardInteractive && profile.authentication == .password ? .keyboardInteractive : profile.authentication
        self.profile = profile
        self.authentication = method
        self.authenticationPolicy = authenticationPolicy
        self.password = method == .password ? password : nil
        self.trustedFingerprint = trustedFingerprint
        self.identity = method == .publicKey ? identity : nil
        self.tunnel = tunnel
    }
}

/// One device-originated SSH session, confined to a single SwiftNIO event loop.
public final class DirectSSHSession: Sendable {
    public typealias Observer = @Sendable (SSHSessionEvent) async -> Void
    private let loop: any EventLoop
    private let state: SessionState
    private let mailbox: InputMailbox
    private let fileData: SSHFileDataLane

    public convenience init(observer: @escaping Observer) {
        self.init(makeCarrierPeer: SSHCarrierPeer.webSocket, observer: observer)
    }

    package init(makeCarrierPeer: @escaping SSHCarrierPeer.Factory, observer: @escaping Observer) {
        let loop = MultiThreadedEventLoopGroup.singleton.next()
        let mailbox = InputMailbox()
        let fileData = SSHFileDataLane(loop: loop)
        self.loop = loop
        self.mailbox = mailbox
        self.fileData = fileData
        self.state = SessionState(loop: loop, mailbox: mailbox, fileData: fileData, makeCarrierPeer: makeCarrierPeer, observer: observer)
    }

    /// Observe the final SSH host key without attempting authentication against it.
    /// Every preceding jump host must already have a trusted key. A pending jump
    /// challenge response is cancelled if the inspection ends before it returns.
    public static func inspectHost(
        at address: SSHAddress, via jumps: [SSHConnectionHop] = [], tunnel: SSHTunnelEndpoint? = nil,
        answerChallenge: (@Sendable (SSHKeyboardInteractiveChallenge) async throws -> [String])? = nil
    ) async throws -> ObservedSSHHostKey {
        try await inspectHost(at: address, via: jumps, tunnel: tunnel, answerChallenge: answerChallenge,
                              makeCarrierPeer: SSHCarrierPeer.webSocket)
    }

    package static func inspectHost(
        at address: SSHAddress, via jumps: [SSHConnectionHop] = [], tunnel: SSHTunnelEndpoint? = nil,
        answerChallenge: (@Sendable (SSHKeyboardInteractiveChallenge) async throws -> [String])? = nil,
        makeCarrierPeer: @escaping SSHCarrierPeer.Factory
    ) async throws -> ObservedSSHHostKey {
        try Task.checkCancellation()
        let (stream, result) = AsyncThrowingStream<SSHSessionEvent, any Error>.makeStream(bufferingPolicy: .bufferingNewest(2))
        let session = DirectSSHSession(makeCarrierPeer: makeCarrierPeer) { event in
            switch event {
            case .authenticationChallenge:
                result.yield(event)
            case .closed:
                result.yield(event)
                result.finish()
            default:
                break
            }
        }
        // The final leg always stops at key exchange, before starting user authentication.
        let profile = try LocalServerProfile(name: "Host verification", address: address, username: "probe",
                                             authentication: .none, jumpServerID: jumps.last?.profile.id)
        let target = SSHConnectionHop(profile: profile, trustedFingerprint: nil, tunnel: tunnel)
        return try await withTaskCancellationHandler {
            var answerTask: Task<Void, Never>?
            defer {
                answerTask?.cancel()
                session.disconnect()
            }
            try Task.checkCancellation()
            session.start(route: jumps + [target], size: .standard, purpose: .hostInspection)
            for try await event in stream {
                try Task.checkCancellation()
                switch event {
                case .closed(.hostKeyRequiresTrust(let observed)) where observed.address == address:
                    return observed
                case .closed(let failure):
                    throw failure ?? SSHSessionFailure.transportUnavailable
                case .authenticationChallenge(let challenge):
                    guard let answerChallenge else { throw SSHSessionFailure.authenticationRejected }
                    answerTask?.cancel()
                    answerTask = Task {
                        do {
                            try Task.checkCancellation()
                            let responses = try await answerChallenge(challenge)
                            try Task.checkCancellation()
                            guard challenge.validResponses(responses) else { throw SSHSessionFailure.authenticationRejected }
                            session.respondToAuthentication(id: challenge.id, responses: responses)
                        } catch {
                            if !Task.isCancelled { result.finish(throwing: error) }
                        }
                    }
                default:
                    break
                }
            }
            try Task.checkCancellation()
            throw SSHSessionFailure.handshakeFailed
        } onCancel: { session.disconnect() }
    }

    /// Single-use. For password mode `nil` is missing; `""` is an explicit empty password.
    public func start(
        profile: LocalServerProfile, password: String?, trustedFingerprint: SSHFingerprint?,
        size: SSHTerminalSize = .standard
    ) {
        start(route: [.init(profile: profile, password: password, trustedFingerprint: trustedFingerprint)], size: size)
    }

    /// Jump profiles come first, ordered from the device outward. The target comes last.
    public func start(route: [SSHConnectionHop], size: SSHTerminalSize = .standard) {
        start(route: route, size: size, purpose: .session)
    }

    /// Measure the round trip to the authenticated SSH destination over the active route.
    public func measureRoundTripMilliseconds() async -> Int? {
        guard !Task.isCancelled else { return nil }
        let result = loop.makePromise(of: Int?.self)
        loop.execute { [state] in state.measureRoundTrip(result) }
        return try? await result.futureResult.get()
    }

    public func detectOperatingSystem() async -> ServerOperatingSystem? {
        guard !Task.isCancelled else { return nil }
        let result = loop.makePromise(of: ServerOperatingSystem?.self)
        loop.execute { [state] in state.detectOperatingSystem(result) }
        return try? await result.futureResult.get()
    }

    private func start(route: [SSHConnectionHop], size: SSHTerminalSize, purpose: SSHRoutePurpose) {
        loop.execute { [state] in
            state.start(route: route, size: size, purpose: purpose)
        }
    }

    /// Drops pre-shell or inactive input rather than deferring it into a later shell.
    public func send(_ bytes: Data) {
        schedule(mailbox.offer(bytes))
    }

    public func respondToAuthentication(id: UUID, responses: [String]) {
        loop.execute { [state] in state.respondToAuthentication(id: id, responses: responses) }
    }

    public func cancelAuthentication(id: UUID) {
        loop.execute { [state] in state.cancelAuthentication(id: id) }
    }

    /// Lease this shell's input for one explicitly initiated transfer. The callback must
    /// return successfully only after the peer's protocol has exited, including an orderly
    /// cancel. Begin inside the lease when issuing a command. A peer-initiated trigger
    /// requires a protocol response even when the user declines the transfer.
    /// An error after sending data closes an uncertain shell before interactive input resumes.
    public func withFileDataWriter<T: Sendable>(
        _ transfer: @Sendable (SSHFileDataWriter) async throws -> T
    ) async throws -> T {
        try Task.checkCancellation()
        let lease = try fileData.reserveLease()
        defer { fileData.releaseLease(lease) }
        do {
            try await loop.submit { [state] in try state.beginFileData(lease) }.get()
            try Task.checkCancellation()
            let result = try await transfer(SSHFileDataWriter(lane: fileData, lease: lease))
            try await loop.submit { [state] in try state.endFileData(lease, failed: false) }.get()
            return result
        } catch {
            try? await loop.submit { [state] in try state.endFileData(lease, failed: true) }.get()
            throw error
        }
    }

    public func resize(_ size: SSHTerminalSize) {
        schedule(mailbox.resize(size))
    }

    /// Open a separate SFTP subsystem on this already-authenticated SSH connection.
    public func openSFTP() async throws -> DirectSFTPClient {
        let transport = SFTPTransport(loop: loop)
        return try await withTaskCancellationHandler {
            try Task.checkCancellation()
            let promise = loop.makePromise(of: Void.self)
            loop.execute { [state] in state.openFiles(using: transport, promise: promise) }
            do { try await promise.futureResult.get() }
            catch {
                try Task.checkCancellation()
                throw error
            }
            try Task.checkCancellation()
            return DirectSFTPClient(transport: transport)
        } onCancel: { transport.close() }
    }

    public func disconnect() {
        mailbox.finish()
        loop.execute { [state] in state.finish(nil) }
    }

    deinit {
        mailbox.finish()
        loop.execute { [state] in state.finish(nil) }
    }

    private func schedule(_ necessary: Bool) {
        guard necessary else { return }
        loop.execute { [mailbox, state] in mailbox.drain(into: state) }
    }
}

private final class InputMailbox: @unchecked Sendable {
    private let lock = NSLock()
    private var chunks: [Data] = []
    private var bytes = 0
    private var size: SSHTerminalSize?
    private var failure: SSHSessionFailure?
    private var scheduled = false
    private var ended = false
    private var ready = false
    private var fileDataActive = false

    func offer(_ data: Data) -> Bool {
        guard !data.isEmpty else { return false }
        return lock.withLock {
            guard ready, !ended, !fileDataActive, failure == nil else { return false }
            if chunks.count >= 128 || data.count > 128 * 1024 - bytes {
                failure = .inputBacklog
                chunks.removeAll()
                bytes = 0
            } else {
                chunks.append(data)
                bytes += data.count
            }
            return markScheduled()
        }
    }

    func resize(_ size: SSHTerminalSize) -> Bool {
        lock.withLock {
            guard !ended else { return false }
            self.size = size
            return markScheduled()
        }
    }

    func openForInput() {
        lock.withLock { if !ended { ready = true } }
    }

    func setFileDataActive(_ active: Bool) {
        lock.withLock { fileDataActive = active }
    }

    func finish() {
        lock.withLock {
            ended = true
            ready = false
            chunks.removeAll()
            bytes = 0
            size = nil
            failure = nil
        }
    }

    private func markScheduled() -> Bool {
        guard !scheduled else { return false }
        scheduled = true
        return true
    }

    func drain(into state: SessionState) {
        let batch = lock.withLock {
            let batch = (chunks, size, failure)
            chunks = []
            bytes = 0
            size = nil
            failure = nil
            scheduled = false
            return batch
        }
        if let failure = batch.2 { state.finish(failure); return }
        if let size = batch.1 { state.resize(size) }
        for chunk in batch.0 { state.send(chunk) }
    }
}

private enum SSHRoutePurpose: Sendable {
    case session
    case hostInspection
}

/// Mutable network state only touched on `loop`, including callbacks from NIOSSH.
private final class SessionState: @unchecked Sendable {
    private static let roundTripLimit = TimeAmount.seconds(3)
    let loop: any EventLoop
    let observer: DirectSSHSession.Observer
    private let mailbox: InputMailbox
    let fileData: SSHFileDataLane
    private var root: (any Channel)?
    private var carrier: SSHWebSocketCarrier?
    private let makeCarrierPeer: SSHCarrierPeer.Factory
    var parent: (any Channel)?
    var shell: (any Channel)?
    var size = SSHTerminalSize.standard
    var deadline: Scheduled<Void>?
    private var interactiveUntil: NIODeadline?
    private var pendingAuthentication: PendingAuthentication?
    var started = false
    var ended = false
    var ready = false
    var authenticationSucceeded = false
    private var legs: [SSHLeg] = []
    private var activeLeg: SSHLeg?
    private var roundTripPending = false
    private var roundTripResult: EventLoopPromise<Int?>?
    private var roundTripTimeout: Scheduled<Void>?
    private var osProbeStarted = false

    private var files: SFTPTransport?
    // An uncooperative server may never acknowledge channel CLOSE. Also bound how many
    // child-channel objects can be awaiting remote cleanup over this parent lifetime.
    private var fileChannelAttempts = 0
    private var events = CircularBuffer<SSHSessionEvent>()
    private var bufferedOutput = 0
    private var emitting = false

    init(loop: any EventLoop, mailbox: InputMailbox, fileData: SSHFileDataLane,
         makeCarrierPeer: @escaping SSHCarrierPeer.Factory, observer: @escaping DirectSSHSession.Observer) {
        self.loop = loop
        self.mailbox = mailbox
        self.fileData = fileData
        self.makeCarrierPeer = makeCarrierPeer
        self.observer = observer
    }

    func start(route: [SSHConnectionHop], size: SSHTerminalSize, purpose: SSHRoutePurpose) {
        loop.preconditionInEventLoop()
        guard !started, !ended else { return }
        started = true
        self.size = size
        guard let first = route.first, route.count <= LocalServerProfile.maximumJumpHosts + 1,
              Set(route.map(\.profile.id)).count == route.count,
              zip(route.dropFirst(), route).allSatisfy({ $0.profile.jumpServerID == $1.profile.id }),
              first.profile.jumpServerID == nil,
              route.allSatisfy({ $0.tunnel == nil || (route.count == 1 && (purpose == .hostInspection || $0.trustedFingerprint != nil)) }),
              route.allSatisfy({ $0.authenticationPolicy == .single || $0.authentication == .password || $0.authentication == .publicKey }) else {
            finish(.invalidRoute)
            return
        }
        if purpose == .hostInspection {
            guard route.last?.trustedFingerprint == nil, route.dropLast().allSatisfy({ $0.trustedFingerprint != nil }) else {
                finish(.invalidRoute)
                return
            }
        }
        guard route.allSatisfy({ $0.authentication != .password || $0.password.map({ $0.utf8.count <= 16 * 1024 }) == true }) else {
            finish(.invalidPassword)
            return
        }
        if let missing = route.first(where: { $0.authentication == .publicKey && $0.identity == nil }) {
            finish(.missingPrivateKey(missing.profile.address))
            return
        }
        legs = route.map(SSHLeg.init)
        deadline = loop.scheduleTask(in: .seconds(20)) { [weak self] in self?.finish(.timedOut) }
        let connected: EventLoopFuture<any Channel>
        if let endpoint = first.tunnel {
            let carrier = SSHWebSocketCarrier(loop: loop, endpoint: endpoint, makePeer: makeCarrierPeer) { [weak self] in
                self?.finish(.transportUnavailable)
            }
            self.carrier = carrier
            connected = carrier.connect()
        } else {
            connected = ClientBootstrap(group: loop)
                .connectTimeout(.seconds(10))
                .channelOption(ChannelOptions.autoRead, value: false)
                .channelOption(ChannelOptions.socketOption(.tcp_nodelay), value: 1)
                .connect(host: first.profile.address.host.value, port: Int(first.profile.address.port))
        }
        connected.whenComplete { [self] result in
            switch result {
            case .success(let channel):
                if ended { channel.close(promise: nil); return }
                // Install SSH on the single Happy Eyeballs winner, not on each TCP candidate.
                // No bytes are read and no SSH credentials are attached to the losing sockets.
                root = channel
                channel.closeFuture.whenComplete { [weak self] _ in self?.connectionClosed() }
                do {
                    try activate(channel, leg: legs[0], index: 0, forwarded: false)
                    channel.setOption(ChannelOptions.autoRead, value: true).whenFailure { [weak self] _ in
                        self?.finish(.transportUnavailable)
                    }
                } catch { finish(.handshakeFailed) }
            case .failure:
                finish(.transportUnavailable)
            }
        }
    }

    private func activate(_ channel: any Channel, leg: SSHLeg, index: Int, forwarded: Bool) throws {
        activeLeg = leg
        emit(.checkingHost)
        var configuration = SSHClientConfiguration(
            userAuthDelegate: AuthenticationDelegate(state: self, leg: leg),
            serverAuthDelegate: HostTrustDelegate(state: self, leg: leg)
        )
        configuration.maximumPacketSize = 128 * 1024
        let handler = NIOSSHHandler(
            role: .client(configuration), allocator: channel.allocator,
            inboundChildChannelInitializer: { child, _ in
                self.finish(.handshakeFailed)
                return child.eventLoop.makeFailedFuture(ChannelError.operationUnsupported)
            }
        )
        let pipeline = channel.pipeline.syncOperations
        try pipeline.addHandler(ParentEvents(state: self, leg: leg, index: index))
        if forwarded {
            let bytes = SSHTunnelBytes(state: self, leg: leg)
            try pipeline.addHandler(bytes, position: .first)
            try pipeline.addHandler(handler, position: .after(bytes))
        } else {
            try pipeline.addHandler(handler, position: .first)
        }
    }

    func authenticated(on channel: any Channel, leg: SSHLeg, index: Int) throws {
        guard !ended else { return }
        guard activeLeg === leg, !leg.authenticated, leg.verified, pendingAuthentication == nil else {
            finish(.handshakeFailed)
            return
        }
        guard leg.canCompleteAuthentication else {
            finish(.authenticationRejected)
            return
        }
        leg.authenticated = true
        leg.releaseCredential()
        let ssh = try channel.pipeline.syncOperations.handler(type: NIOSSHHandler.self)
        if index + 1 < legs.count {
            try openForward(using: ssh, index: index + 1)
            return
        }
        parent = channel
        authenticationSucceeded = true
        emit(.openingShell)
        let opened = loop.makePromise(of: (any Channel).self)
        ssh.createChannel(opened) { [self] child, channelType in
            guard channelType == .session, !ended else {
                return child.eventLoop.makeFailedFuture(ChannelError.ioOnClosedChannel)
            }
            return child.eventLoop.makeCompletedFuture {
                try child.pipeline.syncOperations.addHandler(ShellEvents(state: self))
            }
        }
        opened.futureResult.whenFailure { [weak self] _ in self?.finish(.shellRejected) }
    }

    private struct PendingAuthentication {
        let leg: SSHLeg
        let challenge: SSHKeyboardInteractiveChallenge
        let promise: EventLoopPromise<[String]>
    }

    func requestAuthentication(_ remote: NIOSSHKeyboardInteractiveChallenge, on leg: SSHLeg,
                               promise: EventLoopPromise<[String]>) {
        loop.preconditionInEventLoop()
        guard mayAuthenticate(leg), leg.lastAttempt == .keyboardInteractive,
              pendingAuthentication == nil else {
            promise.fail(SSHSessionFailure.authenticationRejected)
            return
        }
        let challenge = SSHKeyboardInteractiveChallenge(from: remote, address: leg.profile.address)
        pendingAuthentication = PendingAuthentication(leg: leg, challenge: challenge, promise: promise)
        if interactiveUntil == nil { interactiveUntil = NIODeadline.now() + .seconds(300) }
        armInteractiveDeadline(wait: .seconds(85))
        emit(.authenticationChallenge(challenge))
    }

    func respondToAuthentication(id: UUID, responses: [String]) {
        loop.preconditionInEventLoop()
        guard !ended, let pendingAuthentication, pendingAuthentication.challenge.id == id,
              mayAuthenticate(pendingAuthentication.leg), pendingAuthentication.leg.lastAttempt == .keyboardInteractive,
              pendingAuthentication.challenge.validResponses(responses) else { return }
        self.pendingAuthentication = nil
        pendingAuthentication.leg.answeredKeyboardInteractive = true
        armInteractiveDeadline(wait: .seconds(20))
        pendingAuthentication.promise.succeed(responses)
    }

    func cancelAuthentication(id: UUID) {
        loop.preconditionInEventLoop()
        guard pendingAuthentication?.challenge.id == id else { return }
        finish(nil)
    }

    func mayAuthenticate(_ leg: SSHLeg) -> Bool {
        !ended && activeLeg === leg && leg.verified && !leg.authenticated
    }

    private func armInteractiveDeadline(wait: TimeAmount) {
        guard let interactiveUntil else { return }
        let expires = min(interactiveUntil, NIODeadline.now() + wait)
        deadline?.cancel()
        deadline = loop.scheduleTask(deadline: expires) { [weak self] in self?.finish(.timedOut) }
    }

    private func openForward(using ssh: NIOSSHHandler, index: Int) throws {
        let leg = legs[index]
        let destination = leg.profile.address
        let originator = try SocketAddress(ipAddress: "127.0.0.1", port: 0)
        let request = SSHChannelType.directTCPIP(.init(
            targetHost: destination.host.value, targetPort: Int(destination.port), originatorAddress: originator
        ))
        let opened = loop.makePromise(of: (any Channel).self)
        ssh.createChannel(opened, channelType: request) { [self] child, channelType in
            guard channelType == request, !ended else { return loop.makeFailedFuture(ChannelError.ioOnClosedChannel) }
            return loop.makeCompletedFuture { try activate(child, leg: leg, index: index, forwarded: true) }
        }
        opened.futureResult.whenComplete { [weak self] result in
            switch result {
            case .success(let child): child.closeFuture.whenComplete { [weak self] _ in self?.connectionClosed() }
            case .failure: self?.finish(.jumpUnavailable(destination))
            }
        }
    }

    func shellReady(on channel: any Channel) {
        guard !ended, !ready else { return }
        ready = true
        deadline?.cancel()
        deadline = nil
        mailbox.openForInput()
        emit(.shellReady)
        if let shell, let handler = try? shell.pipeline.syncOperations.handler(type: ShellEvents.self),
           handler.requestedSize != size { writeSize(size, to: channel) }
    }

    func measureRoundTrip(_ result: EventLoopPromise<Int?>) {
        loop.preconditionInEventLoop()
        guard ready, !ended, !roundTripPending, let parent,
              let ssh = try? parent.pipeline.syncOperations.handler(type: NIOSSHHandler.self) else {
            result.succeed(nil)
            return
        }
        roundTripPending = true
        roundTripResult = result
        let started = NIODeadline.now()
        roundTripTimeout = loop.scheduleTask(in: Self.roundTripLimit) { [weak self] in self?.completeRoundTrip(nil) }
        let reply = loop.makePromise(of: Void.self)
        reply.futureResult.whenComplete { [weak self] response in
            guard let self else { return }
            self.roundTripPending = false
            guard case .success = response, !self.ended else { self.completeRoundTrip(nil); return }
            let elapsed = (NIODeadline.now() - started).nanoseconds
            guard elapsed <= Self.roundTripLimit.nanoseconds else { self.completeRoundTrip(nil); return }
            self.completeRoundTrip(max(1, Int((elapsed + 999_999) / 1_000_000)))
        }
        ssh.sendRoundTripProbe(promise: reply)
    }

    private func completeRoundTrip(_ milliseconds: Int?) {
        roundTripTimeout?.cancel()
        roundTripTimeout = nil
        let result = roundTripResult
        roundTripResult = nil
        // After a timeout keep the wire request outstanding. SSH replies are ordered,
        // so another probe would otherwise accumulate behind an unresponsive peer.
        result?.succeed(milliseconds)
    }

    func openFiles(using transport: SFTPTransport, promise: EventLoopPromise<Void>) {
        loop.preconditionInEventLoop()
        guard ready, !ended, let parent else { promise.fail(DirectSFTPError.sshNotReady); return }
        guard files == nil else { promise.fail(DirectSFTPError.alreadyOpen); return }
        guard fileChannelAttempts < 64,
              let ssh = try? parent.pipeline.syncOperations.handler(type: NIOSSHHandler.self) else {
            promise.fail(DirectSFTPError.subsystemRejected)
            return
        }
        fileChannelAttempts += 1
        files = transport
        transport.open(using: ssh, promise: promise) { [weak self, weak transport] in
            if self?.files === transport { self?.files = nil }
        }
    }

    func detectOperatingSystem(_ result: EventLoopPromise<ServerOperatingSystem?>) {
        loop.preconditionInEventLoop()
        guard ready, !ended, !osProbeStarted, let parent,
              let ssh = try? parent.pipeline.syncOperations.handler(type: NIOSSHHandler.self) else {
            result.succeed(nil)
            return
        }
        osProbeStarted = true
        SSHOperatingSystemProbe(result: result).start(using: ssh, loop: loop)
    }

    func beginFileData(_ lease: UUID) throws {
        loop.preconditionInEventLoop()
        guard ready, !ended, let shell else { throw SSHFileDataError.sessionNotReady }
        mailbox.setFileDataActive(true)
        // Input already accepted before the lease must precede every transfer frame.
        mailbox.drain(into: self)
        guard !ended else { throw SSHFileDataError.closed }
        fileData.activate(lease, on: shell) { [weak self] in self?.finish(.transportUnavailable) }
    }

    func endFileData(_ lease: UUID, failed: Bool) throws {
        if fileData.finish(lease, failed: failed) {
            finish(.transportUnavailable)
            throw SSHFileDataError.closed
        }
        mailbox.setFileDataActive(false)
    }

    func send(_ bytes: Data) {
        guard ready, !ended, let shell else { return }
        guard shell.isWritable else { finish(.inputBacklog); return }
        let payload = SSHChannelData(type: .channel, data: .byteBuffer(shell.allocator.buffer(bytes: bytes)))
        shell.writeAndFlush(payload).whenFailure { [weak self] _ in self?.finish(.transportUnavailable) }
    }

    func resize(_ value: SSHTerminalSize) {
        guard !ended, size != value else { return }
        size = value
        if ready, let shell { writeSize(value, to: shell) }
    }

    private func writeSize(_ value: SSHTerminalSize, to channel: any Channel) {
        channel.triggerUserOutboundEvent(SSHChannelRequestEvent.WindowChangeRequest(
            terminalCharacterWidth: value.columns, terminalRowHeight: value.rows,
            terminalPixelWidth: 0, terminalPixelHeight: 0
        )).whenFailure { [weak self] _ in self?.finish(.transportUnavailable) }
    }

    func receive(_ buffer: ByteBuffer) {
        guard !ended, buffer.readableBytes > 0 else { return }
        // Bound both retained payload bytes and event overhead before copying.
        guard buffer.readableBytes <= 1024 * 1024 - bufferedOutput, events.count < 512 else {
            finish(.outputBacklog)
            return
        }
        bufferedOutput += buffer.readableBytes
        emit(.output(Data(buffer.readableBytesView)))
    }

    private func connectionClosed() {
        guard !ended else { return }
        if ready { finish(nil) }
        else if let activeLeg { parentFailed(leg: activeLeg) }
        else { finish(.handshakeFailed) }
    }

    func parentFailed(leg: SSHLeg) {
        if ready { finish(.transportUnavailable) }
        else if authenticationSucceeded { finish(.shellRejected) }
        else if leg.authenticated { finish(.transportUnavailable) }
        else if leg.verified { finish(.authenticationRejected) }
        else { finish(.handshakeFailed) }
    }

    func finish(_ failure: SSHSessionFailure?) {
        loop.preconditionInEventLoop()
        guard !ended else { return }
        ended = true
        ready = false
        completeRoundTrip(nil)
        mailbox.finish()
        fileData.close()
        deadline?.cancel()
        deadline = nil
        carrier?.stop()
        carrier = nil
        let previousRoot = root
        root = nil
        parent = nil
        shell = nil
        activeLeg = nil
        for leg in legs { leg.releaseCredential() }
        legs.removeAll()
        let previousFiles = files
        files = nil
        let previousAuthentication = pendingAuthentication?.promise
        pendingAuthentication = nil
        // A trust/authentication callback can be on the nested SSH parser's stack.
        // Defer teardown so closing the root cannot re-enter a child parser synchronously.
        loop.execute {
            previousAuthentication?.fail(failure ?? SSHSessionFailure.authenticationRejected)
            previousFiles?.finish(.closed)
            previousRoot?.close(promise: nil)
        }
        if failure == .outputBacklog {
            // Stop rendering queued bytes on this explicit terminal error.
            for case .output(let data) in events { bufferedOutput -= data.count }
            events.removeAll()
        }
        emit(.closed(failure))
    }

    func emit(_ event: SSHSessionEvent) {
        events.append(event)
        pump()
    }

    private func pump() {
        guard !emitting, !events.isEmpty else { return }
        emitting = true
        let event = events.removeFirst()
        Task { [self] in
            await observer(event)
            loop.execute { [self] in
                if case .output(let bytes) = event { bufferedOutput -= bytes.count }
                emitting = false
                pump()
            }
        }
    }
}

private final class SSHLeg {
    private typealias Method = NIOSSHClientAuthenticationMethod
    let profile: LocalServerProfile
    let expected: SSHFingerprint?
    private let primary: Method
    private let policy: SSHAuthenticationPolicy
    private var password: String?
    private var identity: SSHPrivateKeyIdentity?
    private var acceptedFirstFactor: Method?
    var verified = false
    private(set) var lastAttempt: NIOSSHClientAuthenticationMethod?
    var answeredKeyboardInteractive = false
    var authenticated = false

    init(_ hop: SSHConnectionHop) {
        profile = hop.profile
        expected = hop.trustedFingerprint
        primary = switch hop.authentication {
        case .none: .none
        case .password: .password
        case .publicKey: .publicKey
        case .keyboardInteractive: .keyboardInteractive
        }
        policy = hop.authenticationPolicy
        password = hop.password
        identity = hop.identity
    }

    var canCompleteAuthentication: Bool {
        guard let lastAttempt else { return false }
        switch policy {
        case .single:
            return lastAttempt == primary
        case .credentialAndKeyboardInteractive:
            guard let acceptedFirstFactor, answeredKeyboardInteractive else { return false }
            return (acceptedFirstFactor == primary && lastAttempt == .keyboardInteractive)
                || (acceptedFirstFactor == .keyboardInteractive && lastAttempt == primary)
        }
    }

    func nextOffer(available: NIOSSHAvailableUserAuthenticationMethods,
                   progress: NIOSSHClientAuthenticationProgress) -> NIOSSHUserAuthenticationOffer.Offer? {
        guard let method = nextMethod(available: available, progress: progress) else { return nil }
        let offer: NIOSSHUserAuthenticationOffer.Offer
        switch method {
        case .none:
            offer = .none
        case .password:
            guard let password else { return nil }
            offer = .password(.init(password: password))
            self.password = nil
        case .publicKey:
            guard let identity else { return nil }
            offer = identity.offer()
            self.identity = nil
        case .keyboardInteractive:
            offer = .keyboardInteractive
        }
        lastAttempt = method
        return offer
    }

    private func nextMethod(available: NIOSSHAvailableUserAuthenticationMethods, progress: NIOSSHClientAuthenticationProgress) -> Method? {
        switch progress {
        case .initial:
            return lastAttempt == nil ? Method.none : nil
        case .rejected(.none) where lastAttempt == Method.none:
            return firstFactor(available: available)
        case .partialSuccess(let accepted):
            guard case .credentialAndKeyboardInteractive = policy, acceptedFirstFactor == nil, lastAttempt == accepted,
                  accepted == primary || (accepted == .keyboardInteractive && answeredKeyboardInteractive) else { return nil }
            let complement: Method = accepted == primary ? .keyboardInteractive : primary
            guard isAdvertised(complement, in: available) else { return nil }
            acceptedFirstFactor = accepted
            return complement
        case .rejected:
            return nil
        }
    }

    private func firstFactor(available: NIOSSHAvailableUserAuthenticationMethods) -> Method? {
        if case .credentialAndKeyboardInteractive(let order) = policy {
            switch order {
            case .serverDirected:
                if isAdvertised(primary, in: available) { return primary }
                return available.contains(.keyboardInteractive) ? .keyboardInteractive : nil
            case .credentialFirst:
                return isAdvertised(primary, in: available) ? primary : nil
            case .keyboardInteractiveFirst:
                return available.contains(.keyboardInteractive) ? .keyboardInteractive : nil
            }
        }
        return isAdvertised(primary, in: available) ? primary : nil
    }

    private func isAdvertised(_ method: Method, in available: NIOSSHAvailableUserAuthenticationMethods) -> Bool {
        switch method {
        case .none: false
        case .password: available.contains(.password)
        case .publicKey: available.contains(.publicKey)
        case .keyboardInteractive: available.contains(.keyboardInteractive)
        }
    }

    func releaseCredential() {
        password = nil
        identity = nil
    }
}

private final class SSHTunnelBytes: ChannelDuplexHandler {
    typealias InboundIn = SSHChannelData
    typealias InboundOut = ByteBuffer
    typealias OutboundIn = ByteBuffer
    typealias OutboundOut = SSHChannelData

    private let state: SessionState
    private let leg: SSHLeg

    init(state: SessionState, leg: SSHLeg) {
        self.state = state
        self.leg = leg
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        let data = unwrapInboundIn(data)
        guard data.type == .channel, case .byteBuffer(let buffer) = data.data else {
            state.parentFailed(leg: leg)
            return
        }
        context.fireChannelRead(wrapInboundOut(buffer))
    }

    func write(context: ChannelHandlerContext, data: NIOAny, promise: EventLoopPromise<Void>?) {
        let buffer = unwrapOutboundIn(data)
        context.write(wrapOutboundOut(.init(type: .channel, data: .byteBuffer(buffer))), promise: promise)
    }
}

private final class HostTrustDelegate: NIOSSHClientServerAuthenticationDelegate {
    private let state: SessionState
    private let leg: SSHLeg

    init(state: SessionState, leg: SSHLeg) {
        self.state = state
        self.leg = leg
    }

    func validateHostKey(hostKey: NIOSSHPublicKey, validationCompletePromise: EventLoopPromise<Void>) {
        // NIOSSH verifies the KEX signature and algorithm before invoking this delegate.
        let parts = String(openSSHPublicKey: hostKey).split(separator: " ", maxSplits: 2)
        guard !state.ended, parts.count >= 2,
              ["ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-rsa"].contains(parts[0]),
              let blob = Data(base64Encoded: String(parts[1])) else {
            validationCompletePromise.fail(SSHSessionFailure.handshakeFailed)
            state.finish(.handshakeFailed)
            return
        }
        let observed = ObservedSSHHostKey(address: leg.profile.address, algorithm: String(parts[0]),
                                          fingerprint: SSHFingerprint(publicKeyBlob: blob))
        let failure: SSHSessionFailure
        if let expected = leg.expected, observed.fingerprint == expected {
            if !leg.verified {
                leg.verified = true
                state.emit(.authenticating)
            }
            validationCompletePromise.succeed(())
            return
        } else if leg.verified {
            failure = .hostKeyChangedDuringSession
        } else if let expected = leg.expected {
            failure = .hostKeyChanged(observed, expected: expected)
        } else {
            failure = .hostKeyRequiresTrust(observed)
        }
        // Commit the fixed local failure before the pipeline sees the failed promise.
        state.finish(failure)
        validationCompletePromise.fail(failure)
    }
}

private final class AuthenticationDelegate: NIOSSHClientUserAuthenticationDelegate {
    private let state: SessionState
    private let leg: SSHLeg

    init(state: SessionState, leg: SSHLeg) {
        self.state = state
        self.leg = leg
    }

    func nextAuthenticationType(
        availableMethods: NIOSSHAvailableUserAuthenticationMethods,
        nextChallengePromise: EventLoopPromise<NIOSSHUserAuthenticationOffer?>
    ) {
        nextAuthenticationType(availableMethods: availableMethods, progress: .initial, nextChallengePromise: nextChallengePromise)
    }

    func nextAuthenticationType(
        availableMethods: NIOSSHAvailableUserAuthenticationMethods,
        progress: NIOSSHClientAuthenticationProgress,
        nextChallengePromise: EventLoopPromise<NIOSSHUserAuthenticationOffer?>
    ) {
        // Require trust even if a peer sends early NEWKEYS or auth messages while KEX failed.
        guard state.mayAuthenticate(leg) else {
            if !state.ended { state.finish(leg.verified ? .authenticationRejected : .handshakeFailed) }
            nextChallengePromise.succeed(nil)
            return
        }
        guard let offer = leg.nextOffer(available: availableMethods, progress: progress) else {
            state.finish(.authenticationRejected)
            nextChallengePromise.succeed(nil)
            return
        }
        nextChallengePromise.succeed(.init(username: leg.profile.username, serviceName: "ssh-connection", offer: offer))
    }

    func respondToKeyboardInteractive(_ challenge: NIOSSHKeyboardInteractiveChallenge,
                                      responsePromise: EventLoopPromise<[String]>) {
        state.requestAuthentication(challenge, on: leg, promise: responsePromise)
    }
}

private final class ParentEvents: ChannelInboundHandler {
    typealias InboundIn = Never
    private let state: SessionState
    private let leg: SSHLeg
    private let index: Int

    init(state: SessionState, leg: SSHLeg, index: Int) {
        self.state = state
        self.leg = leg
        self.index = index
    }

    func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
        if event is UserAuthSuccessEvent {
            do { try state.authenticated(on: context.channel, leg: leg, index: index) }
            catch { state.parentFailed(leg: leg) }
        } else {
            context.fireUserInboundEventTriggered(event)
        }
    }

    func errorCaught(context: ChannelHandlerContext, error: any Error) { state.parentFailed(leg: leg) }
}

private final class ShellEvents: ChannelInboundHandler {
    typealias InboundIn = SSHChannelData
    private enum Phase { case pty, shell, ready }
    private var phase = Phase.pty
    private let state: SessionState
    private(set) var requestedSize = SSHTerminalSize.standard

    init(state: SessionState) { self.state = state }

    func channelActive(context: ChannelHandlerContext) {
        guard !state.ended else { return }
        state.shell = context.channel
        requestedSize = state.size
        let request = SSHChannelRequestEvent.PseudoTerminalRequest(
            wantReply: true, term: "xterm-256color", terminalCharacterWidth: requestedSize.columns,
            terminalRowHeight: requestedSize.rows, terminalPixelWidth: 0, terminalPixelHeight: 0,
            terminalModes: SSHTerminalModes([:])
        )
        context.channel.triggerUserOutboundEvent(request).whenFailure { [state] _ in state.finish(.ptyRejected) }
    }

    func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
        guard !state.ended else { return }
        if event is ChannelSuccessEvent {
            switch phase {
            case .pty:
                phase = .shell
                context.channel.triggerUserOutboundEvent(SSHChannelRequestEvent.ShellRequest(wantReply: true))
                    .whenFailure { [state] _ in state.finish(.shellRejected) }
            case .shell:
                phase = .ready
                state.shellReady(on: context.channel)
            case .ready:
                break
            }
        } else if event is ChannelFailureEvent {
            state.finish(phase == .pty ? .ptyRejected : .shellRejected)
        } else {
            context.fireUserInboundEventTriggered(event)
        }
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        let payload = unwrapInboundIn(data)
        guard (payload.type == .channel || payload.type == .stdErr),
              case .byteBuffer(let buffer) = payload.data else { return }
        state.receive(buffer)
    }

    func channelWritabilityChanged(context: ChannelHandlerContext) {
        state.fileData.flushIfWritable()
        context.fireChannelWritabilityChanged()
    }

    func errorCaught(context: ChannelHandlerContext, error: any Error) {
        state.finish(phase == .ready ? .transportUnavailable : .shellRejected)
    }
    func channelInactive(context: ChannelHandlerContext) {
        if phase == .ready { state.finish(nil) }
        else { state.finish(phase == .pty ? .ptyRejected : .shellRejected) }
        context.fireChannelInactive()
    }
}
