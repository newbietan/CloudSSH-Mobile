import CloudSSHDirectSSH
import CloudSSHMobileCore
import Crypto
import Foundation
import NIOCore
import NIOPosix
import NIOSSH

/// In-process test SSH server. Listens only on loopback and never invokes a real shell.
func checkSSHLoopback() async throws {
    let group = MultiThreadedEventLoopGroup(numberOfThreads: 1)
    do {
        try await runLoopback(group, allowNone: false)
        try await runLoopback(group, allowNone: true)
        try await group.shutdownGracefully()
    } catch {
        try? await group.shutdownGracefully()
        throw error
    }
}

private func runLoopback(_ group: MultiThreadedEventLoopGroup, allowNone: Bool) async throws {
    let key = NIOSSHPrivateKey(ed25519Key: Curve25519.Signing.PrivateKey())
    let publicText = String(openSSHPublicKey: key.publicKey)
    guard let base64 = publicText.split(separator: " ").dropFirst().first,
          let blob = Data(base64Encoded: String(base64)) else {
        throw CheckFailure(description: "test host key serialization failed")
    }
    let fingerprint = SSHFingerprint(publicKeyBlob: blob)
    let counters = FixtureCounters()
    let listener = try await ServerBootstrap(group: group)
        .childChannelInitializer { channel in
            channel.eventLoop.makeCompletedFuture {
                let server = NIOSSHHandler(
                    role: .server(.init(hostKeys: [key], userAuthDelegate: FixtureAuth(
                        counters: counters, allowNone: allowNone
                    ))), allocator: channel.allocator,
                    inboundChildChannelInitializer: { child, type in
                        guard type == .session else { return child.eventLoop.makeFailedFuture(ChannelError.operationUnsupported) }
                        return child.eventLoop.makeCompletedFuture {
                            try child.pipeline.syncOperations.addHandler(FixtureShell(counters: counters))
                        }
                    }
                )
                try channel.pipeline.syncOperations.addHandlers(server, FixtureCloseOnError())
            }
        }
        .bind(host: "127.0.0.1", port: 0).get()
    do {
        guard let port = listener.localAddress?.port else { throw CheckFailure(description: "missing ephemeral test port") }
        // `localhost` may resolve to both families; the fixture listens only on IPv4.
        let address = try SSHAddress(host: allowNone ? "localhost" : "127.0.0.1", port: String(port))
        let profile = try LocalServerProfile(name: "Loopback", address: address, username: "fixture",
                                             authentication: allowNone ? .none : .password)
        let localOnly = "loopback test (not a real credential)"
        let credential: String? = allowNone ? nil : ""
        if !allowNone {
            let unknown = try await observe(profile, password: localOnly, fingerprint: nil)
            if case .closed(.hostKeyRequiresTrust(let actual)) = unknown.last {
                try require(actual.fingerprint == fingerprint && actual.algorithm == "ssh-ed25519", "first trust fingerprint mismatch")
            } else { throw CheckFailure(description: "unknown host was not blocked") }
            let otherKey = SSHFingerprint(publicKeyBlob: Data([0x04]))
            let changed = try await observe(profile, password: localOnly, fingerprint: otherKey)
            if case .closed(.hostKeyChanged(let actual, let expected)) = changed.last {
                try require(actual.fingerprint == fingerprint && expected == otherKey, "changed host reports exact pins")
            } else { throw CheckFailure(description: "changed host not blocked") }
            try require(counters.auth.isEmpty, "authentication was attempted before trust")

            let rejected = try await observe(profile, password: localOnly, fingerprint: fingerprint)
            try require(rejected.last == .closed(.authenticationRejected), "mismatched password not classified: \(rejected), \(counters.auth)")
            try require(counters.auth == [.none, .nonemptyPassword], "password must be probed and never retried")
            let noFallback = try LocalServerProfile(name: "Loopback", address: address,
                                                     username: "fixture", authentication: .none)
            let baseline = counters.auth.count
            let noneRejected = try await observe(noFallback, password: localOnly, fingerprint: fingerprint)
            try require(noneRejected.last == .closed(.authenticationRejected), "none rejection not classified")
            try require(Array(counters.auth.dropFirst(baseline)) == [.none], "none must not fall back")
        }
        let initialTrace = counters.auth.count
        let events = try await observe(profile, password: credential, fingerprint: fingerprint, exchange: true)
        guard let checking = events.firstIndex(of: .checkingHost), let auth = events.firstIndex(of: .authenticating) else {
            throw CheckFailure(description: "missing handshake notifications")
        }
        try require(checking < auth, "out-of-order handshake notifications")
        try require(events.contains(.shellReady), "shell not ready")
        try require(events.last == .closed(nil), "user disconnect not clean")
        let trace = Array(counters.auth.dropFirst(initialTrace))
        try require(trace == (allowNone ? [.none] : [.none, .emptyPassword]), "explicit empty password / none changed on wire")
        try require(counters.termEvents == [.pty(initialMeasuredSize), .shell, .resize(wideMeasuredSize), .input],
                    "PTY must start at the measured grid and later send one 80-column resize before input")
        if allowNone {
            try await checkSFTP(over: profile, fingerprint: fingerprint)
            counters.refuseShell()
            let denied = try await observe(profile, password: credential, fingerprint: fingerprint)
            try require(!denied.contains(.shellReady) && denied.last == .closed(.shellRejected), "a refused shell must never be shown as ready")
        }
        try await listener.close().get()
    } catch {
        try? await listener.close().get()
        throw error
    }
}

private let initialMeasuredSize = SSHTerminalSize(columns: 43, rows: 19)!
private let wideMeasuredSize = SSHTerminalSize(columns: 80, rows: 26)!

private func observe(
    _ profile: LocalServerProfile, password: String?, fingerprint: SSHFingerprint?, exchange: Bool = false
) async throws -> [SSHSessionEvent] {
    let (stream, continuation) = AsyncStream<SSHSessionEvent>.makeStream(bufferingPolicy: .bufferingNewest(32))
    let session = DirectSSHSession { event in
        continuation.yield(event)
        if case .closed = event { continuation.finish() }
    }
    let timeout = Task {
        try? await Task.sleep(for: .seconds(4))
        if !Task.isCancelled { session.disconnect(); continuation.finish() }
    }
    defer { timeout.cancel(); session.disconnect() }
    session.send(Data("must not be sent before ready".utf8))
    session.start(profile: profile, password: password, trustedFingerprint: fingerprint, size: initialMeasuredSize)
    if exchange { session.send(Data("also pre-shell".utf8)) }
    var events: [SSHSessionEvent] = []
    var output = Data()
    let sent = Data([0x00, 0xe4, 0xb8, 0xad, 0x0d, 0xff])
    for await event in stream {
        events.append(event)
        if event == .shellReady, exchange {
            session.resize(wideMeasuredSize)
            session.resize(wideMeasuredSize)
            session.send(sent)
        }
        if case .output(let data) = event, exchange {
            output.append(data)
            if output.count >= sent.count { session.disconnect() }
        }
    }
    if exchange { try require(output == sent, "terminal input or binary output was dropped, transcoded or reordered") }
    return events
}

private final class FixtureCounters: @unchecked Sendable {
    enum Auth: Equatable { case none, emptyPassword, nonemptyPassword, other }
    enum Terminal: Equatable { case pty(SSHTerminalSize?), shell, resize(SSHTerminalSize?), input }
    private let lock = NSLock()
    private var authTrace: [Auth] = []
    private var termTrace: [Terminal] = []
    private var shellRefused = false
    var shouldRefuseShell: Bool { lock.withLock { shellRefused } }
    func refuseShell() { lock.withLock { shellRefused = true } }
    var auth: [Auth] { lock.withLock { authTrace } }
    var termEvents: [Terminal] { lock.withLock { termTrace } }
    func log(_ event: Auth) { lock.withLock { authTrace.append(event) } }
    func log(_ event: Terminal) { lock.withLock { termTrace.append(event) } }
}

private struct FixtureAuth: NIOSSHServerUserAuthenticationDelegate {
    let counters: FixtureCounters
    let allowNone: Bool
    var supportedAuthenticationMethods: NIOSSHAvailableUserAuthenticationMethods { .password }
    func requestReceived(request: NIOSSHUserAuthenticationRequest, responsePromise: EventLoopPromise<NIOSSHUserAuthenticationOutcome>) {
        guard request.username == "fixture" else { responsePromise.succeed(.failure); return }
        switch request.request {
        case .none:
            counters.log(FixtureCounters.Auth.none)
            responsePromise.succeed(allowNone ? .success : .failure)
        case .password(let credentials):
            counters.log(credentials.password.isEmpty ? .emptyPassword : .nonemptyPassword)
            responsePromise.succeed(!allowNone && credentials.password.isEmpty ? .success : .failure)
        default:
            counters.log(.other)
            responsePromise.succeed(.failure)
        }
    }
}

private final class FixtureCloseOnError: ChannelInboundHandler {
    typealias InboundIn = Never
    func errorCaught(context: ChannelHandlerContext, error: any Error) { context.close(promise: nil) }
}

private final class FixtureShell: ChannelDuplexHandler {
    typealias InboundIn = SSHChannelData
    typealias OutboundIn = SSHChannelData
    typealias OutboundOut = SSHChannelData
    private let counters: FixtureCounters
    private var sftp: LoopbackSFTPFixture?
    init(counters: FixtureCounters) { self.counters = counters }

    func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
        switch event {
        case let request as SSHChannelRequestEvent.SubsystemRequest where request.subsystem == "sftp":
            sftp = LoopbackSFTPFixture()
            context.triggerUserOutboundEvent(ChannelSuccessEvent(), promise: nil)
        case let request as SSHChannelRequestEvent.PseudoTerminalRequest:
            counters.log(.pty(SSHTerminalSize(columns: request.terminalCharacterWidth, rows: request.terminalRowHeight)))
            context.triggerUserOutboundEvent(ChannelSuccessEvent(), promise: nil)
        case is SSHChannelRequestEvent.ShellRequest:
            counters.log(.shell)
            if counters.shouldRefuseShell {
                context.triggerUserOutboundEvent(ChannelFailureEvent(), promise: nil)
            } else {
                context.triggerUserOutboundEvent(ChannelSuccessEvent(), promise: nil)
            }
        case let request as SSHChannelRequestEvent.WindowChangeRequest:
            counters.log(.resize(SSHTerminalSize(columns: request.terminalCharacterWidth, rows: request.terminalRowHeight)))
        default:
            context.fireUserInboundEventTriggered(event)
        }
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        let message = unwrapInboundIn(data)
        if let sftp {
            guard case .byteBuffer(let request) = message.data, var reply = sftp.respond(request) else { return }
            // Split inside the length field; the receiver must not equate SSH chunks with SFTP frames.
            if let headerPart = reply.readSlice(length: 2) {
                context.write(wrapOutboundOut(SSHChannelData(type: .channel, data: .byteBuffer(headerPart))), promise: nil)
            }
            context.writeAndFlush(wrapOutboundOut(SSHChannelData(type: .channel, data: .byteBuffer(reply))), promise: nil)
        } else {
            counters.log(.input)
            context.writeAndFlush(wrapOutboundOut(message), promise: nil)
        }
    }
}
