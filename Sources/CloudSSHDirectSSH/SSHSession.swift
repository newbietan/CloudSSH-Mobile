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
    public let algorithm: String
    public let fingerprint: SSHFingerprint
}

public enum SSHSessionFailure: Error, Equatable, Sendable {
    case invalidPassword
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
    case openingShell
    case shellReady
    case output(Data)
    case closed(SSHSessionFailure?)
}

/// One device-to-target TCP session. All SSH objects are confined to one SwiftNIO
/// event loop and there is no CloudSSH HTTP or WebSocket dependency in this module.
public final class DirectSSHSession: Sendable {
    public typealias Observer = @Sendable (SSHSessionEvent) async -> Void
    private let loop: any EventLoop
    private let state: SessionState
    private let mailbox: InputMailbox

    public init(observer: @escaping Observer) {
        let loop = MultiThreadedEventLoopGroup.singleton.next()
        let mailbox = InputMailbox()
        self.loop = loop
        self.mailbox = mailbox
        self.state = SessionState(loop: loop, mailbox: mailbox, observer: observer)
    }

    /// Single-use. For password mode `nil` is missing; `""` is an explicit empty password.
    public func start(
        profile: LocalServerProfile, password: String?, trustedFingerprint: SSHFingerprint?,
        size: SSHTerminalSize = .standard
    ) {
        loop.execute { [state] in
            state.start(profile, password: password, trusted: trustedFingerprint, size: size)
        }
    }

    /// Drops pre-shell or inactive input rather than deferring it into a later shell.
    public func send(_ bytes: Data) {
        schedule(mailbox.offer(bytes))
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

    func offer(_ data: Data) -> Bool {
        guard !data.isEmpty else { return false }
        return lock.withLock {
            guard ready, !ended, failure == nil else { return false }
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

/// Mutable network state only touched on `loop`, including callbacks from NIOSSH.
private final class SessionState: @unchecked Sendable {
    let loop: any EventLoop
    let observer: DirectSSHSession.Observer
    private let mailbox: InputMailbox
    var parent: (any Channel)?
    var shell: (any Channel)?
    var size = SSHTerminalSize.standard
    var deadline: Scheduled<Void>?
    var started = false
    var ended = false
    var ready = false
    var verifiedHost = false
    var authenticationSucceeded = false
    var attemptedAuthentication = false
    var sentPassword = false

    private var files: SFTPTransport?
    // An uncooperative server may never acknowledge channel CLOSE. Also bound how many
    // child-channel objects can be awaiting remote cleanup over this parent lifetime.
    private var fileChannelAttempts = 0
    private var events = CircularBuffer<SSHSessionEvent>()
    private var bufferedOutput = 0
    private var emitting = false

    init(loop: any EventLoop, mailbox: InputMailbox, observer: @escaping DirectSSHSession.Observer) {
        self.loop = loop
        self.mailbox = mailbox
        self.observer = observer
    }

    func start(_ profile: LocalServerProfile, password: String?, trusted: SSHFingerprint?, size: SSHTerminalSize) {
        loop.preconditionInEventLoop()
        guard !started, !ended else { return }
        started = true
        self.size = size
        if profile.authentication == .password, password.map({ $0.utf8.count <= 16 * 1024 }) != true {
            finish(.invalidPassword)
            return
        }
        deadline = loop.scheduleTask(in: .seconds(20)) { [weak self] in self?.finish(.timedOut) }
        let bootstrap = ClientBootstrap(group: loop)
            .connectTimeout(.seconds(10))
            .channelOption(ChannelOptions.socketOption(.tcp_nodelay), value: 1)
            .channelOption(ChannelOptions.autoRead, value: false)
        bootstrap.connect(host: profile.address.host.value, port: Int(profile.address.port)).whenComplete { [self] result in
            switch result {
            case .success(let channel):
                if ended { channel.close(promise: nil); return }
                // Install SSH on the single Happy Eyeballs winner, not on each TCP candidate.
                // No bytes are read and no SSH credentials are attached to the losing sockets.
                activate(channel, profile: profile, password: password, trusted: trusted)
            case .failure:
                finish(.transportUnavailable)
            }
        }
    }

    private func activate(
        _ channel: any Channel, profile: LocalServerProfile, password: String?, trusted: SSHFingerprint?
    ) {
        parent = channel
        channel.closeFuture.whenComplete { [weak self] _ in
            guard let self, !ended else { return }
            if ready { finish(nil) }
            else { parentFailed() }
        }
        emit(.checkingHost)
        var configuration = SSHClientConfiguration(
            userAuthDelegate: AuthenticationDelegate(state: self, profile: profile, password: password),
            serverAuthDelegate: HostTrustDelegate(state: self, expected: trusted)
        )
        configuration.maximumPacketSize = 128 * 1024
        let handler = NIOSSHHandler(
            role: .client(configuration), allocator: channel.allocator,
            inboundChildChannelInitializer: { child, _ in
                self.finish(.handshakeFailed) // This preview accepts no peer-initiated channels.
                return child.eventLoop.makeFailedFuture(ChannelError.operationUnsupported)
            }
        )
        do {
            let pipeline = channel.pipeline.syncOperations
            try pipeline.addHandler(ParentEvents(state: self))
            try pipeline.addHandler(handler, position: .first)
            channel.setOption(ChannelOptions.autoRead, value: true).whenFailure { [weak self] _ in
                self?.finish(.transportUnavailable)
            }
        } catch { finish(.handshakeFailed) }
    }

    func authenticated(on channel: any Channel) throws {
        guard !ended, !authenticationSucceeded, verifiedHost, attemptedAuthentication else {
            finish(.handshakeFailed)
            return
        }
        authenticationSucceeded = true
        emit(.openingShell)
        let opened = loop.makePromise(of: (any Channel).self)
        try channel.pipeline.syncOperations.handler(type: NIOSSHHandler.self).createChannel(opened) { [self] child, channelType in
            guard channelType == .session, !ended else {
                return child.eventLoop.makeFailedFuture(ChannelError.ioOnClosedChannel)
            }
            return child.eventLoop.makeCompletedFuture {
                try child.pipeline.syncOperations.addHandler(ShellEvents(state: self))
            }
        }
        opened.futureResult.whenFailure { [weak self] _ in self?.finish(.shellRejected) }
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

    func parentFailed() {
        if ready { finish(.transportUnavailable) }
        else if authenticationSucceeded { finish(.shellRejected) }
        else if verifiedHost { finish(.authenticationRejected) }
        else { finish(.handshakeFailed) }
    }

    func finish(_ failure: SSHSessionFailure?) {
        loop.preconditionInEventLoop()
        guard !ended else { return }
        ended = true
        ready = false
        mailbox.finish()
        deadline?.cancel()
        deadline = nil
        let previousParent = parent
        parent = nil
        shell = nil
        files?.finish(.closed)
        files = nil
        previousParent?.close(promise: nil)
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

private final class HostTrustDelegate: NIOSSHClientServerAuthenticationDelegate {
    private let state: SessionState
    private let expected: SSHFingerprint?

    init(state: SessionState, expected: SSHFingerprint?) {
        self.state = state
        self.expected = expected
    }

    func validateHostKey(hostKey: NIOSSHPublicKey, validationCompletePromise: EventLoopPromise<Void>) {
        // NIOSSH verifies the KEX signature and algorithm before invoking this delegate.
        let parts = String(openSSHPublicKey: hostKey).split(separator: " ", maxSplits: 2)
        guard !state.ended, parts.count >= 2,
              ["ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"].contains(parts[0]),
              let blob = Data(base64Encoded: String(parts[1])) else {
            validationCompletePromise.fail(SSHSessionFailure.handshakeFailed)
            state.finish(.handshakeFailed)
            return
        }
        let observed = ObservedSSHHostKey(algorithm: String(parts[0]), fingerprint: SSHFingerprint(publicKeyBlob: blob))
        let failure: SSHSessionFailure
        if let expected, observed.fingerprint == expected {
            if !state.verifiedHost {
                state.verifiedHost = true
                state.emit(.authenticating)
            }
            validationCompletePromise.succeed(())
            return
        } else if state.verifiedHost {
            failure = .hostKeyChangedDuringSession
        } else if let expected {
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
    private let profile: LocalServerProfile
    private var password: String?

    init(state: SessionState, profile: LocalServerProfile, password: String?) {
        self.state = state
        self.profile = profile
        self.password = password
    }

    func nextAuthenticationType(
        availableMethods: NIOSSHAvailableUserAuthenticationMethods,
        nextChallengePromise: EventLoopPromise<NIOSSHUserAuthenticationOffer?>
    ) {
        // Require trust even if a peer sends early NEWKEYS or auth messages while KEX failed.
        guard !state.ended, state.verifiedHost,
              !state.attemptedAuthentication || (profile.authentication == .password && !state.sentPassword) else {
            password = nil
            if !state.ended { state.finish(state.verifiedHost ? .authenticationRejected : .handshakeFailed) }
            nextChallengePromise.succeed(nil)
            return
        }
        let offer: NIOSSHUserAuthenticationOffer.Offer
        switch profile.authentication {
        case .none:
            offer = .none
        case .password:
            if !state.attemptedAuthentication {
                // The initial delegate call has no peer method list yet. Probe without a
                // password, then offer it only when advertised. No other method fallback.
                offer = .none
                break
            }
            guard !state.sentPassword, availableMethods.contains(.password), let password else {
                self.password = nil
                state.finish(.authenticationRejected)
                nextChallengePromise.succeed(nil)
                return
            }
            offer = .password(.init(password: password))
            state.sentPassword = true
        }
        state.attemptedAuthentication = true
        if state.sentPassword { password = nil }
        nextChallengePromise.succeed(.init(username: profile.username, serviceName: "ssh-connection", offer: offer))
    }
}

private final class ParentEvents: ChannelInboundHandler {
    typealias InboundIn = Never
    private let state: SessionState

    init(state: SessionState) { self.state = state }

    func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
        if event is UserAuthSuccessEvent {
            do { try state.authenticated(on: context.channel) }
            catch { state.finish(.shellRejected) }
        } else {
            context.fireUserInboundEventTriggered(event)
        }
    }

    func errorCaught(context: ChannelHandlerContext, error: any Error) { state.parentFailed() }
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

    func errorCaught(context: ChannelHandlerContext, error: any Error) { state.parentFailed() }
    func channelInactive(context: ChannelHandlerContext) {
        if phase == .ready { state.finish(nil) }
        else { state.finish(phase == .pty ? .ptyRejected : .shellRejected) }
        context.fireChannelInactive()
    }
}
