import CloudSSHDirectSSH
import CloudSSHMobileCore
import Crypto
import Foundation
import Network
import NIOCore
import NIOPosix
import NIOSSH

/// In-process test SSH server. Listens only on loopback and never invokes a real shell.
func checkSSHLoopback() async throws {
    try checkCloudSSHRouteContract()
    let group = MultiThreadedEventLoopGroup(numberOfThreads: 1)
    do {
        try await runLoopback(group, allowNone: false)
        try await runLoopback(group, allowNone: true)
        try await checkPrivateKeyLogin(group)
        print("SSH round-trip probes passed over direct, three-jump and Tunnel fixtures, including timeout and late reply handling.")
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
                var configuration = SSHServerConfiguration(hostKeys: [key], userAuthDelegate: FixtureAuth(
                    counters: counters, allowNone: allowNone
                ))
                configuration.maximumPacketSize = SSHFileDataWriter.maximumChunkBytes
                let server = NIOSSHHandler(role: .server(configuration), allocator: channel.allocator,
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
            let probed = try await DirectSSHSession.inspectHost(at: address)
            try require(probed.address == address && probed.fingerprint == fingerprint && counters.auth.isEmpty,
                        "cloud first-trust probe obtains host key without requesting authentication")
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
        let events = try await observe(route: [.init(profile: profile, password: credential, trustedFingerprint: fingerprint)],
                                       exchange: true, readyCheck: { session in
            try await checkSSHProbe(session)
            let system = await session.detectOperatingSystem()
            try require(system == .ubuntu, "OS probe uses the authenticated destination without changing shell output")
        })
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
        if !allowNone {
            let beforeReconnect = counters.auth
            let stalePin = SSHFingerprint(publicKeyBlob: Data([0x05]))
            let refusedReconnect = try await observe(profile, password: credential, fingerprint: stalePin)
            if case .closed(.hostKeyChanged(_, let expected)) = refusedReconnect.last {
                try require(expected == stalePin, "reconnect reports the newly supplied pin")
            } else {
                throw CheckFailure(description: "a fresh connection bypassed its SSH host pin")
            }
            try require(counters.auth == beforeReconnect, "reconnect must verify the host before reusing a credential")
            let beforeNewShell = counters.termEvents.count
            let reconnected = try await observe(route: [.init(profile: profile, password: credential, trustedFingerprint: fingerprint)],
                                                exchange: true, payload: Data("fresh shell".utf8))
            try require(reconnected.contains(.shellReady) && reconnected.last == .closed(nil),
                        "the verified reconnect opens a new shell")
            try require(Array(counters.termEvents.dropFirst(beforeNewShell)) ==
                        [.pty(initialMeasuredSize), .shell, .resize(wideMeasuredSize), .input],
                        "reconnect allocates a new PTY and discards inputs sent before its shell is ready")
            try await checkTunnelCarrier(profile: profile, pin: fingerprint, serverPort: port, counters: counters)
        }
        if allowNone {
            try await checkJumpRoutes(group, target: profile, fingerprint: fingerprint, counters: counters)
            try await checkSFTP(over: profile, fingerprint: fingerprint)
            try await checkFileDataLease(over: profile, fingerprint: fingerprint)
            try await checkFileDataWindow(over: profile, fingerprint: fingerprint, counters: counters, cancel: false)
            try await checkFileDataWindow(over: profile, fingerprint: fingerprint, counters: counters, cancel: true)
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
    try await observe(route: [.init(profile: profile, password: password, trustedFingerprint: fingerprint)], exchange: exchange)
}

private func observe(route: [SSHConnectionHop], exchange: Bool = false,
                     makeCarrierPeer: SSHCarrierPeer.Factory? = nil, payload: Data? = nil,
                     checkFileChannel: Bool = false, timeoutSeconds: Int = 4,
                     readyCheck: ((DirectSSHSession) async throws -> Void)? = nil) async throws -> [SSHSessionEvent] {
    let (stream, continuation) = AsyncStream<SSHSessionEvent>.makeStream(bufferingPolicy: .bufferingNewest(32))
    let observer: DirectSSHSession.Observer = { event in
        continuation.yield(event)
        if case .closed = event { continuation.finish() }
    }
    let session = makeCarrierPeer.map { DirectSSHSession(makeCarrierPeer: $0, observer: observer) } ?? DirectSSHSession(observer: observer)
    let timeout = Task {
        try? await Task.sleep(for: .seconds(timeoutSeconds))
        if !Task.isCancelled { session.disconnect(); continuation.finish() }
    }
    defer { timeout.cancel(); session.disconnect() }
    if readyCheck != nil {
        let beforeAuthentication = await session.measureRoundTripMilliseconds()
        try require(beforeAuthentication == nil, "RTT cannot send a probe before the SSH shell is ready")
    }
    session.send(Data("must not be sent before ready".utf8))
    session.start(route: route, size: initialMeasuredSize)
    if exchange { session.send(Data("also pre-shell".utf8)) }
    var events: [SSHSessionEvent] = []
    var output = Data()
    let sent = payload ?? Data([0x00, 0xe4, 0xb8, 0xad, 0x0d, 0xff])
    for await event in stream {
        events.append(event)
        if event == .shellReady {
            try await readyCheck?(session)
            if checkFileChannel {
                let files = try await session.openSFTP()
                let file = try await files.download(SFTPPath("/data/report.txt"))
                try require(try Data(contentsOf: file.fileURL) == LoopbackSFTPFixture.report, "SFTP bytes changed over the Tunnel")
                files.close()
            }
            if exchange {
                session.resize(wideMeasuredSize)
                session.resize(wideMeasuredSize)
                session.send(sent)
            } else {
                session.disconnect()
            }
        }
        if case .output(let data) = event, exchange {
            output.append(data)
            if output.count >= sent.count { session.disconnect() }
        }
    }
    if exchange {
        try require(output == sent, "terminal bytes changed (received \(output.count), expected \(sent.count), final state \(String(describing: events.last)))")
    }
    return events
}

private func checkSSHProbe(_ session: DirectSSHSession) async throws {
    let roundTrip = await session.measureRoundTripMilliseconds()
    try require(roundTrip.map { (1...3_000).contains($0) } == true, "authenticated SSH responds to an in-band round-trip probe")
}

private func checkTunnelCarrier(profile: LocalServerProfile, pin: SSHFingerprint, serverPort: Int, counters: FixtureCounters) async throws {
    let endpoint = try SSHTunnelEndpoint(host: "fixture-gateway.example.test", access: .init(clientID: "fixture-id", clientSecret: "fixture-secret"))
    let fixture = TunnelCarrierFixture(port: serverPort)
    let factory: SSHCarrierPeer.Factory = { fixture.makePeer($0) }
    let initialAuth = counters.auth
    let unknown = try await observe(route: [.init(profile: profile, password: "", trustedFingerprint: nil, tunnel: endpoint)],
                                    makeCarrierPeer: factory)
    try require(unknown.last == .closed(.invalidRoute) && fixture.frames.isEmpty, "a Tunnel must have an SSH pin before opening")
    let differentPin = SSHFingerprint(publicKeyBlob: Data([42]))
    let invalid = try await observe(route: [.init(profile: profile, password: "", trustedFingerprint: differentPin, tunnel: endpoint)],
                                    makeCarrierPeer: factory)
    guard case .closed(.hostKeyChanged(_, let expected)) = invalid.last, expected == differentPin else {
        throw CheckFailure(description: "the Tunnel reached authentication without the applicable SSH host key: \(invalid)")
    }
    try require(counters.auth == initialAuth, "the Tunnel must not send even an SSH authentication probe to a changed host key")
    let payload = Data((0..<96 * 1024).map { UInt8(truncatingIfNeeded: $0) })
    let good = try await observe(route: [.init(profile: profile, password: "", trustedFingerprint: pin, tunnel: endpoint)],
                                 exchange: true, makeCarrierPeer: factory, payload: payload, checkFileChannel: true,
                                 readyCheck: checkSSHProbe)
    try require(good.contains(.shellReady) && good.last == .closed(nil), "SSH terminal crosses the private AF_UNIX carrier")
    try require(counters.auth == initialAuth + [.none, .emptyPassword], "the Tunnel preserves the exact empty SSH password")
    try require(fixture.frames.allSatisfy({ (1...16 * 1024).contains($0) }) && fixture.frames.reduce(0, +) > payload.count,
                "the Tunnel splits encrypted stream data after SSH into messages at most 16 KiB long")
    try require(fixture.validRequests == 2, "only the exact canonical Tunnel gateway gets its saved headers")

    let beforeProbe = counters.auth
    let inspected = try await DirectSSHSession.inspectHost(at: profile.address, tunnel: endpoint, makeCarrierPeer: factory)
    try require(inspected.address == profile.address && inspected.fingerprint == pin && inspected.algorithm == "ssh-ed25519",
                "an explicit Tunnel inspection returns the raw SSH endpoint key")
    try require(counters.auth == beforeProbe && fixture.validRequests == 3,
                "Tunnel inspection leaves SSH authentication untouched but includes the exact gateway Access headers")

    let delayed = TunnelCarrierFixture(port: serverPort)
    let recovered = try await observe(route: [.init(profile: profile, password: "", trustedFingerprint: pin, tunnel: endpoint)],
                                      exchange: true, makeCarrierPeer: { delayed.makePeer($0) }, timeoutSeconds: 8) { session in
        delayed.delayNextFrame(by: .milliseconds(3_250))
        let timedOut = await session.measureRoundTripMilliseconds()
        let beforeReply = delayed.frames.count
        let stillOutstanding = await session.measureRoundTripMilliseconds()
        try require(timedOut == nil && stillOutstanding == nil && delayed.frames.count == beforeReply,
                    "timeout hides the sample and does not queue a second SSH probe")
        try await Task.sleep(for: .milliseconds(600))
        try await checkSSHProbe(session)
    }
    try require(recovered.last == .closed(nil), "late probe reply does not interrupt terminal traffic")
}

final class TunnelCarrierFixture: @unchecked Sendable {
    private let port: NWEndpoint.Port
    private let lock = NSLock()
    private var sizes: [Int] = []
    private var requests = 0
    private var frameDelay: Duration?

    init(port: Int) { self.port = NWEndpoint.Port(rawValue: UInt16(port))! }
    var frames: [Int] { lock.withLock { sizes } }
    var validRequests: Int { lock.withLock { requests } }
    func delayNextFrame(by delay: Duration) { lock.withLock { frameDelay = delay } }

    func makePeer(_ request: URLRequest) -> SSHCarrierPeer {
        if request.url?.absoluteString == "wss://fixture-gateway.example.test/" &&
            request.value(forHTTPHeaderField: "CF-Access-Client-Id") == "fixture-id" &&
            request.value(forHTTPHeaderField: "CF-Access-Client-Secret") == "fixture-secret" {
            lock.withLock { requests += 1 }
        }
        let socket = NWConnection(host: "127.0.0.1", port: port, using: .tcp)
        return SSHCarrierPeer(resume: { socket.start(queue: .global()) }, receive: {
            try await withCheckedThrowingContinuation { continuation in
                socket.receive(minimumIncompleteLength: 1, maximumLength: 16 * 1024) { content, _, _, error in
                    if let content, !content.isEmpty { continuation.resume(returning: content) }
                    else if let error { continuation.resume(throwing: error) }
                    else { continuation.resume(throwing: SSHSessionFailure.transportUnavailable) }
                }
            }
        }, send: { [self] frame in
            let delay = lock.withLock {
                sizes.append(frame.count)
                defer { frameDelay = nil }
                return frameDelay
            }
            if let delay { try await Task.sleep(for: delay) }
            guard frame.count <= 16 * 1024 else { throw SSHSessionFailure.transportUnavailable }
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, any Error>) in
                socket.send(content: frame, completion: .contentProcessed { error in
                    if let error { continuation.resume(throwing: error) }
                    else { continuation.resume() }
                })
            }
        }, stop: { socket.cancel() })
    }
}

private func checkFileDataLease(over profile: LocalServerProfile, fingerprint: SSHFingerprint) async throws {
    let (events, observed) = AsyncStream<SSHSessionEvent>.makeStream(bufferingPolicy: .bufferingNewest(64))
    let session = DirectSSHSession { event in
        observed.yield(event)
        if case .closed = event { observed.finish() }
    }
    let timeout = Task {
        try? await Task.sleep(for: .seconds(8))
        if !Task.isCancelled { session.disconnect(); observed.finish() }
    }
    defer { timeout.cancel(); session.disconnect() }
    do {
        try await session.withFileDataWriter { _ in }
        throw CheckFailure(description: "file data lease could be opened before shell readiness")
    } catch SSHFileDataError.sessionNotReady {}
    session.start(profile: profile, password: nil, trustedFingerprint: fingerprint)
    var iterator = events.makeAsyncIterator()
    while let event = await iterator.next() { if event == .shellReady { break } }

    let chunk = Data((0..<SSHFileDataWriter.maximumChunkBytes).map { UInt8($0 & 0xff) })
    let normal = Data("interactive prompt recovered".utf8)
    let escaped = try await session.withFileDataWriter { writer in
        do {
            try await writer.send(Data(repeating: 0, count: SSHFileDataWriter.maximumChunkBytes + 1))
            throw CheckFailure(description: "file data exceeded the bounded chunk")
        } catch SSHFileDataError.chunkTooLarge {}
        do {
            try await session.withFileDataWriter { _ in }
            throw CheckFailure(description: "multiple protocols acquired the same shell input")
        } catch SSHFileDataError.busy {}
        session.send(Data("interactive input during file data".utf8))
        for _ in 0..<6 { try await writer.send(chunk) }
        return writer
    }
    do {
        try await escaped.send(chunk)
        throw CheckFailure(description: "an expired writer sent bytes into the recovered interactive shell")
    } catch SSHFileDataError.closed {}
    session.send(normal)
    var expected = Data()
    for _ in 0..<6 { expected.append(chunk) }
    expected.append(normal)
    var received = Data()
    while let event = await iterator.next() {
        if case .output(let bytes) = event {
            received.append(bytes)
            if received.count >= expected.count { break }
        }
    }
    try require(received == expected, "exclusive file data ordering or restored interactive input changed")
}

private func checkFileDataWindow(over profile: LocalServerProfile, fingerprint: SSHFingerprint,
                                 counters: FixtureCounters, cancel: Bool) async throws {
    let (events, observed) = AsyncStream<SSHSessionEvent>.makeStream(bufferingPolicy: .bufferingNewest(16))
    let (progress, filled) = AsyncStream<Int>.makeStream(bufferingPolicy: .bufferingNewest(1))
    let (writers, published) = AsyncStream<SSHFileDataWriter>.makeStream(bufferingPolicy: .bufferingNewest(1))
    let session = DirectSSHSession { event in
        observed.yield(event)
        if case .closed = event { observed.finish() }
    }
    let deadline = Task {
        try? await Task.sleep(for: .seconds(8))
        if !Task.isCancelled { session.disconnect(); observed.finish(); filled.finish(); published.finish() }
    }
    defer { deadline.cancel(); session.disconnect(); filled.finish(); published.finish() }
    counters.pauseNextShell()
    session.start(profile: profile, password: nil, trustedFingerprint: fingerprint)
    var observer = events.makeAsyncIterator()
    while let event = await observer.next() { if event == .shellReady { break } }
    let chunk = Data(repeating: 0xb5, count: SSHFileDataWriter.maximumChunkBytes)
    let writer = Task {
        defer { filled.finish() }
        try await session.withFileDataWriter { output in
            published.yield(output)
            published.finish()
            // NIOSSH advertises a 64-packet window, each of 32 KiB in this test server.
            for index in 1...65 {
                // Leave half a packet available in the cancellation case to exercise a
                // frame that has already been partially accepted by SSH.
                let bytes = cancel && index == 64 ? Data(chunk.prefix(chunk.count / 2)) : chunk
                try await output.send(bytes)
                filled.yield(index)
            }
        }
    }
    defer { writer.cancel(); counters.clearPausedShell() }
    var steps = progress.makeAsyncIterator()
    while let written = await steps.next() { if written >= 64 { break } }
    try await Task.sleep(for: .milliseconds(75))
    try require(counters.pausedFileBytes == 0, "the server read while its SSH receive window was blocked")
    var current = writers.makeAsyncIterator()
    guard let active = await current.next() else { throw CheckFailure(description: "file-data lease was never ready") }
    do {
        try await active.send(Data([0xa4]))
        throw CheckFailure(description: "a second file write bypassed SSH backpressure")
    } catch SSHFileDataError.busy {}
    if cancel {
        writer.cancel()
        do {
            try await writer.value
            throw CheckFailure(description: "file data exceeded zero available window without blocking")
        } catch is CancellationError {}
        var closed = false
        while let event = await observer.next() {
            if event == .closed(.transportUnavailable) { closed = true }
        }
        try require(closed, "an interrupted file stream must not resume interactive input")
    } else {
        try await counters.resumePausedShell()
        try await writer.value
        let until = ContinuousClock.now + .seconds(2)
        while counters.pausedFileBytes < 65 * chunk.count && ContinuousClock.now < until {
            try await Task.sleep(for: .milliseconds(5))
        }
        try require(counters.pausedFileBytes == 65 * chunk.count, "SSH window reopened without delivering buffered file data")
    }
}

private func checkJumpRoutes(_ group: MultiThreadedEventLoopGroup, target: LocalServerProfile,
                             fingerprint: SSHFingerprint, counters: FixtureCounters) async throws {
    var listeners: [any Channel] = []
    do {
        var next = target.address
        var nodes: [(SSHAddress, SSHFingerprint, FixtureCounters)] = []
        for _ in 0..<3 {
            let key = NIOSSHPrivateKey(ed25519Key: Curve25519.Signing.PrivateKey())
            let text = String(openSSHPublicKey: key.publicKey).split(separator: " ")
            let blob = try requireKeyBlob(text)
            let log = FixtureCounters()
            let destination = next
            let listener = try await ServerBootstrap(group: group)
                .childChannelInitializer { channel in
                    channel.eventLoop.makeCompletedFuture {
                        let server = NIOSSHHandler(
                            role: .server(.init(hostKeys: [key], userAuthDelegate: FixtureAuth(counters: log, allowNone: false))),
                            allocator: channel.allocator,
                            inboundChildChannelInitializer: { child, type in
                                guard case .directTCPIP(let request) = type,
                                      request.targetHost == destination.host.value, request.targetPort == destination.port else {
                                    return child.eventLoop.makeFailedFuture(ChannelError.operationUnsupported)
                                }
                                return forwardFixture(child, destination: destination)
                            }
                        )
                        try channel.pipeline.syncOperations.addHandlers(server, FixtureCloseOnError())
                    }
                }
                .bind(host: "127.0.0.1", port: 0).get()
            listeners.append(listener)
            guard let port = listener.localAddress?.port else { throw CheckFailure(description: "missing jump listener port") }
            next = try SSHAddress(host: "127.0.0.1", port: String(port))
            nodes.append((next, SSHFingerprint(publicKeyBlob: blob), log))
        }

        var route: [SSHConnectionHop] = []
        for (address, pin, _) in nodes.reversed() {
            let hop = try LocalServerProfile(name: "Jump", address: address, username: "fixture", authentication: .password,
                                             jumpServerID: route.last?.profile.id)
            route.append(.init(profile: hop, password: "", trustedFingerprint: pin))
        }
        let routedTarget = try LocalServerProfile(name: target.name, address: target.address, username: target.username,
                                                  authentication: target.authentication, jumpServerID: route.last?.profile.id)
        let previousAuth = counters.auth
        let unknown = try await observe(route: route + [.init(profile: routedTarget, trustedFingerprint: nil)])
        guard case .closed(.hostKeyRequiresTrust(let observed)) = unknown.last else {
            throw CheckFailure(description: "target first trust must be reported independently of jump hosts: \(unknown)")
        }
        try require(observed.address == target.address && observed.fingerprint == fingerprint, "target trust pin belongs to target")
        try require(counters.auth == previousAuth, "no authentication before target trust")
        let reached = try await observe(route: route + [.init(profile: routedTarget, trustedFingerprint: fingerprint)],
                                        exchange: true, readyCheck: checkSSHProbe)
        try require(reached.filter { $0 == .checkingHost }.count == 4 && reached.contains(.shellReady), "three-hop SSH route reached shell")
        try require(nodes.allSatisfy { $0.2.auth == [.none, .emptyPassword, .none, .emptyPassword] }, "each jump server received its own password")

        let origin = route[0].profile
        let untrustedOrigin = SSHConnectionHop(profile: origin, password: "", trustedFingerprint: nil)
        let blocked = try await observe(route: [untrustedOrigin] + route.dropFirst() + [.init(profile: routedTarget, trustedFingerprint: fingerprint)])
        guard case .closed(.hostKeyRequiresTrust(let untrusted)) = blocked.last else {
            throw CheckFailure(description: "jump host must be verified before opening its outgoing channel")
        }
        try require(untrusted.address == origin.address, "untrusted jump address is identified")

        let deniedTarget = try LocalServerProfile(name: target.name, address: route[0].profile.address, username: target.username,
                                                  authentication: .none, jumpServerID: route.last?.profile.id)
        let refused = try await observe(route: route + [.init(profile: deniedTarget, trustedFingerprint: fingerprint)])
        try require(refused.last == .closed(.jumpUnavailable(deniedTarget.address)), "jump forwarding rejection reports destination")
        let targetAttempts = counters.auth
        let inspected = try await DirectSSHSession.inspectHost(at: target.address, via: route)
        try require(inspected.address == target.address && inspected.fingerprint == fingerprint,
                    "three pinned jumps produce only the target fingerprint")
        try require(counters.auth == targetAttempts, "SSH inspection must not send target authentication")

        let beforeUnpinned = nodes.map { $0.2.auth }
        do {
            _ = try await DirectSSHSession.inspectHost(at: target.address, via: [untrustedOrigin] + route.dropFirst())
            throw CheckFailure(description: "an unpinned jump was treated as the target during inspection")
        } catch SSHSessionFailure.invalidRoute {}
        try require(nodes.map { $0.2.auth } == beforeUnpinned, "known missing jump pins stop inspection before authentication")

        let incorrectPin = SSHFingerprint(publicKeyBlob: Data([1, 7]))
        let changedOrigin = SSHConnectionHop(profile: origin, password: "", trustedFingerprint: incorrectPin)
        do {
            _ = try await DirectSSHSession.inspectHost(at: target.address, via: [changedOrigin] + route.dropFirst())
            throw CheckFailure(description: "a mismatched jump was treated as the target during inspection")
        } catch SSHSessionFailure.hostKeyChanged(let actual, let expected) {
            try require(actual.address == origin.address && actual.fingerprint == nodes.last?.1 && expected == incorrectPin,
                        "a jump mismatch retains its own endpoint and pin")
        }
        try require(nodes.map { $0.2.auth } == beforeUnpinned && counters.auth == targetAttempts,
                    "neither the changed jump nor the target receives authentication")
        for listener in listeners { try await listener.close().get() }
    } catch {
        for listener in listeners { try? await listener.close().get() }
        throw error
    }
}

private func requireKeyBlob(_ text: [Substring]) throws -> Data {
    guard text.count > 1, let data = Data(base64Encoded: String(text[1])) else {
        throw CheckFailure(description: "test host key serialization failed")
    }
    return data
}

func keyboardTestJump(to destination: SSHAddress) async throws -> (any Channel, SSHConnectionHop) {
    let key = NIOSSHPrivateKey(ed25519Key: Curve25519.Signing.PrivateKey())
    let pin = try SSHFingerprint(publicKeyBlob: requireKeyBlob(String(openSSHPublicKey: key.publicKey).split(separator: " ")))
    let listener = try await ServerBootstrap(group: MultiThreadedEventLoopGroup.singleton)
        .childChannelInitializer { channel in
            channel.eventLoop.makeCompletedFuture {
                let fixture = FixtureAuth(counters: FixtureCounters(), allowNone: false)
                let server = NIOSSHHandler(role: .server(.init(hostKeys: [key], userAuthDelegate: fixture)), allocator: channel.allocator,
                    inboundChildChannelInitializer: { child, type in
                        guard case .directTCPIP(let request) = type, request.targetHost == destination.host.value,
                              request.targetPort == destination.port else {
                            return child.eventLoop.makeFailedFuture(ChannelError.operationUnsupported)
                        }
                        return forwardFixture(child, destination: destination)
                    })
                try channel.pipeline.syncOperations.addHandlers(server, FixtureCloseOnError())
            }
        }
        .bind(host: "127.0.0.1", port: 0).get()
    do {
        guard let port = listener.localAddress?.port else { throw CheckFailure(description: "keyboard jump fixture is unbound") }
        let profile = try LocalServerProfile(name: "Fixture jump", address: SSHAddress(host: "127.0.0.1", port: String(port)),
                                             username: "fixture", authentication: .password)
        return (listener, SSHConnectionHop(profile: profile, password: "", trustedFingerprint: pin))
    } catch {
        try? await listener.close().get()
        throw error
    }
}

private func forwardFixture(_ ssh: any Channel, destination: SSHAddress) -> EventLoopFuture<Void> {
    ClientBootstrap(group: ssh.eventLoop)
        .channelOption(ChannelOptions.autoRead, value: false)
        .channelInitializer { tcp in
            tcp.eventLoop.makeCompletedFuture { try tcp.pipeline.syncOperations.addHandler(FixtureForwardInbound(ssh: ssh)) }
        }
        .connect(host: destination.host.value, port: Int(destination.port))
        .flatMap { tcp in
            ssh.eventLoop.makeCompletedFuture {
                try ssh.pipeline.syncOperations.addHandler(FixtureForwardOutbound(tcp: tcp))
                ssh.closeFuture.whenComplete { _ in tcp.close(promise: nil) }
                tcp.closeFuture.whenComplete { _ in ssh.close(promise: nil) }
            }.flatMap { tcp.setOption(ChannelOptions.autoRead, value: true) }
        }
}

private final class FixtureForwardInbound: ChannelInboundHandler {
    typealias InboundIn = ByteBuffer
    let ssh: any Channel
    init(ssh: any Channel) { self.ssh = ssh }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        ssh.writeAndFlush(SSHChannelData(type: .channel, data: .byteBuffer(unwrapInboundIn(data))), promise: nil)
    }
}

private final class FixtureForwardOutbound: ChannelInboundHandler {
    typealias InboundIn = SSHChannelData
    let tcp: any Channel
    init(tcp: any Channel) { self.tcp = tcp }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        guard case .byteBuffer(let buffer) = unwrapInboundIn(data).data else { return }
        tcp.writeAndFlush(buffer, promise: nil)
    }
}

private func checkPrivateKeyLogin(_ group: MultiThreadedEventLoopGroup) async throws {
    let folder = FileManager.default.temporaryDirectory.appendingPathComponent("cloudssh-check-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    defer { try? FileManager.default.removeItem(at: folder) }
    let privateFile = folder.appendingPathComponent("identity")
    let ca = folder.appendingPathComponent("ca")
    let publicFile = privateFile.appendingPathExtension("pub")
    try keygen(["-t", "ed25519", "-N", "", "-f", privateFile.path])
    try keygen(["-t", "ed25519", "-N", "", "-f", ca.path])
    try keygen(["-s", ca.path, "-I", "cloudssh-loopback", "-n", NSUserName(), "-V", "-1m:+5m", publicFile.path])
    let certificateData = try Data(contentsOf: folder.appendingPathComponent("identity-cert.pub"))
    let identity = try checkEncryptedOpenSSH(plaintext: privateFile, folder: folder)
    let certified = try identity.withCertificate(certificateData)
    try require(certified.hasCertificate && !certified.removingCertificate().hasCertificate, "OpenSSH user certificate imported and removable")
    let wrongKey = try SSHPrivateKeyIdentity(privateKey: Data(contentsOf: ca))
    try requireError(SSHKeyImportError.certificateDoesNotMatch) { try wrongKey.withCertificate(certificateData) }
    for bits in [256, 384, 521] {
        let file = folder.appendingPathComponent("ec\(bits)")
        try keygen(["-t", "ecdsa", "-b", String(bits), "-N", "", "-f", file.path])
        _ = try SSHPrivateKeyIdentity(privateKey: Data(contentsOf: file))
    }
    let ellipticKey = P256.Signing.PrivateKey()
    let unlockedEC = try checkEncryptedPKCS8(ellipticKey, folder: folder)

    let expected = try NIOSSHPublicKey(openSSHPublicKey: String(contentsOf: publicFile, encoding: .utf8))
    let expectedEC = NIOSSHPrivateKey(p256Key: ellipticKey).publicKey
    let host = NIOSSHPrivateKey(ed25519Key: Curve25519.Signing.PrivateKey())
    let fingerprint = try SSHFingerprint(publicKeyBlob: requireKeyBlob(String(openSSHPublicKey: host.publicKey).split(separator: " ")))
    let counters = FixtureCounters()
    let listener = try await ServerBootstrap(group: group)
        .childChannelInitializer { channel in
            channel.eventLoop.makeCompletedFuture {
                let server = NIOSSHHandler(
                    role: .server(.init(hostKeys: [host], userAuthDelegate: FixtureAuth(counters: counters, allowNone: false,
                                                                                      expectedKey: expected, secondKey: expectedEC))),
                    allocator: channel.allocator,
                    inboundChildChannelInitializer: { child, type in
                        guard type == .session else { return child.eventLoop.makeFailedFuture(ChannelError.operationUnsupported) }
                        return child.eventLoop.makeCompletedFuture { try child.pipeline.syncOperations.addHandler(FixtureShell(counters: counters)) }
                    }
                )
                try channel.pipeline.syncOperations.addHandlers(server, FixtureCloseOnError())
            }
        }
        .bind(host: "127.0.0.1", port: 0).get()
    do {
        guard let port = listener.localAddress?.port else { throw CheckFailure(description: "missing public-key test port") }
        let address = try SSHAddress(host: "127.0.0.1", port: String(port))
        let profile = try LocalServerProfile(name: "Private key", address: address, username: "fixture", authentication: .publicKey)
        let untrusted = try await observe(route: [.init(profile: profile, trustedFingerprint: nil, identity: identity)])
        guard case .closed(.hostKeyRequiresTrust) = untrusted.last else {
            throw CheckFailure(description: "key login must still verify the host")
        }
        try require(counters.auth.isEmpty, "no key offer before first trust")
        let rejected = try await observe(route: [.init(profile: profile, trustedFingerprint: fingerprint, identity: wrongKey)])
        try require(rejected.last == .closed(.authenticationRejected), "public-key selection does not fall back to another auth method")
        let accepted = try await observe(route: [.init(profile: profile, trustedFingerprint: fingerprint, identity: identity)], exchange: true)
        try require(accepted.contains(.shellReady), "selected key signs the SSH challenge")
        try require(counters.auth == [.none, .publicKey, .none, .publicKey], "key login is probed and offered once per attempt")
        let encryptedLogin = try await observe(route: [.init(profile: profile, trustedFingerprint: fingerprint, identity: unlockedEC)], exchange: true)
        try require(encryptedLogin.contains(.shellReady), "unlocked PKCS#8 key performs SSH authentication")
        try await listener.close().get()
    } catch {
        try? await listener.close().get()
        throw error
    }
    if ProcessInfo.processInfo.environment["CLOUDSSH_TEST_OPENSSH"] == "1" {
        try await checkOpenSSHKeys(group, folder: folder, ca: ca, identity: identity, certified: certified,
                                  unlockedEC: unlockedEC, expectedEC: expectedEC)
    }
}

private func checkEncryptedOpenSSH(plaintext: URL, folder: URL) throws -> SSHPrivateKeyIdentity {
    let passphrase = "loopback-file-密码"
    let confirmed = Data(passphrase.utf8)

    func encrypt(_ cipher: String, rounds: String = "1") throws -> Data {
        let copy = folder.appendingPathComponent("\(cipher)-\(rounds)")
        try FileManager.default.copyItem(at: plaintext, to: copy)
        try keygen(["-p", "-P", "", "-N", passphrase, "-a", rounds, "-Z", cipher, "-f", copy.path])
        return try Data(contentsOf: copy)
    }

    let standard = try encrypt("aes256-ctr")
    try requireError(SSHKeyImportError.encryptedKey) { try SSHPrivateKeyIdentity(privateKey: standard) }
    guard case .encrypted(let locked) = try SSHPrivateKeyIdentity.importFile(standard) else {
        throw CheckFailure(description: "OpenSSH bcrypt/AES-CTR did not require local entry")
    }
    try requireError(SSHKeyImportError.passphraseFailed) { try locked.unlock(passphrase: Data("wrong".utf8)) }
    try requireError(SSHKeyImportError.passphraseFailed) { try locked.unlock(passphrase: Data()) }
    try requireError(SSHKeyImportError.unlockLimitExceeded) { try locked.unlock(passphrase: Data(count: 1025)) }
    for cipher in ["aes128-ctr", "aes192-ctr"] {
        let encrypted = try encrypt(cipher)
        guard case .encrypted(let key) = try SSHPrivateKeyIdentity.importFile(encrypted) else {
            throw CheckFailure(description: "OpenSSH \(cipher) was not classified as encrypted")
        }
        _ = try key.unlock(passphrase: confirmed)
    }
    let excessive = try encrypt("aes256-ctr", rounds: "65")
    try requireError(SSHKeyImportError.unlockLimitExceeded) { try SSHPrivateKeyIdentity.importFile(excessive) }
    let unsupported = try encrypt("aes256-cbc")
    try requireError(SSHKeyImportError.encryptedKey) { try SSHPrivateKeyIdentity.importFile(unsupported) }
    return try locked.unlock(passphrase: confirmed)
}

private func checkEncryptedPKCS8(_ key: P256.Signing.PrivateKey, folder: URL) throws -> SSHPrivateKeyIdentity {
    let plaintext = folder.appendingPathComponent("ec-key.pem")
    try key.pemRepresentation.write(to: plaintext, atomically: true, encoding: .utf8)
    let passwordFile = folder.appendingPathComponent("synthetic-passphrase")
    let passphrase = "local-fixture-密码"
    try passphrase.write(to: passwordFile, atomically: true, encoding: .utf8)
    let confirmed = Data(passphrase.utf8)
    let modernPath = ProcessInfo.processInfo.environment["CLOUDSSH_TEST_OPENSSL"]
    let tool = modernPath ?? "/usr/bin/openssl"

    func makeFile(_ name: String, options: [String], passwordSource: String? = nil) throws -> Data {
        let file = folder.appendingPathComponent("\(name).pem")
        let process = Process()
        process.executableURL = URL(fileURLWithPath: tool)
        process.arguments = ["pkcs8", "-topk8", "-in", plaintext.path, "-out", file.path,
                             "-passout", passwordSource ?? "file:\(passwordFile.path)"] + options
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = FileHandle.nullDevice
        try process.run()
        process.waitUntilExit()
        try require(process.terminationStatus == 0, "OpenSSL encrypted PKCS#8 fixture generation")
        return try Data(contentsOf: file)
    }

    let standard = try makeFile("aes256", options: ["-v2", "aes-256-cbc"])
    guard case .encrypted(let encrypted) = try SSHPrivateKeyIdentity.importFile(standard) else {
        throw CheckFailure(description: "PKCS#8 PEM did not require local passphrase entry")
    }
    try requireError(SSHKeyImportError.passphraseFailed) { try encrypted.unlock(passphrase: Data("incorrect".utf8)) }
    try requireError(SSHKeyImportError.unlockLimitExceeded) { try encrypted.unlock(passphrase: Data(count: 1025)) }
    let identity = try encrypted.unlock(passphrase: confirmed)
    let empty = try makeFile("empty-passphrase", options: ["-v2", "aes-256-cbc"], passwordSource: "pass:")
    guard case .encrypted(let noPassphrase) = try SSHPrivateKeyIdentity.importFile(empty) else {
        throw CheckFailure(description: "encrypted key with empty passphrase was not classified")
    }
    _ = try noPassphrase.unlock(passphrase: Data())
    for size in [128, 192] {
        let fixture = try makeFile("aes\(size)", options: ["-v2", "aes-\(size)-cbc"])
        guard case .encrypted(let input) = try SSHPrivateKeyIdentity.importFile(fixture) else {
            throw CheckFailure(description: "AES-\(size)-CBC PKCS#8 not classified")
        }
        _ = try input.unlock(passphrase: confirmed)
    }
    if modernPath != nil {
        for hash in ["SHA1", "SHA256", "SHA384", "SHA512"] {
            let fixture = try makeFile(hash, options: ["-v2", "aes-256-cbc", "-v2prf", "hmacWith\(hash)"])
            guard case .encrypted(let input) = try SSHPrivateKeyIdentity.importFile(fixture) else {
                throw CheckFailure(description: "PBKDF2 \(hash) PKCS#8 not classified")
            }
            _ = try input.unlock(passphrase: confirmed)
        }
        let excessive = try makeFile("iteration-limit", options: ["-v2", "aes-128-cbc", "-iter", "1000001"])
        try requireError(SSHKeyImportError.unlockLimitExceeded) { try SSHPrivateKeyIdentity.importFile(excessive) }
    }
    let malformed = "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMAA=\n-----END ENCRYPTED PRIVATE KEY-----"
    try requireError(SSHKeyImportError.invalidFile) { try SSHPrivateKeyIdentity.importFile(Data(malformed.utf8)) }
    return identity
}

/// Explicit macOS interoperability check. The disposable daemon uses synthetic keys and /bin/cat only.
private func checkOpenSSHKeys(_ group: MultiThreadedEventLoopGroup, folder: URL, ca: URL,
                              identity: SSHPrivateKeyIdentity, certified: SSHPrivateKeyIdentity,
                              unlockedEC: SSHPrivateKeyIdentity, expectedEC: NIOSSHPublicKey) async throws {
    let hostKey = folder.appendingPathComponent("sshd-host")
    try keygen(["-t", "ed25519", "-N", "", "-f", hostKey.path])
    let publicText = try String(contentsOf: hostKey.appendingPathExtension("pub"), encoding: .utf8)
    let fingerprint = try SSHFingerprint(publicKeyBlob: requireKeyBlob(publicText.split(separator: " ")))
    let reserved = try await ServerBootstrap(group: group).bind(host: "127.0.0.1", port: 0).get()
    guard let port = reserved.localAddress?.port else { throw CheckFailure(description: "missing reserved OpenSSH port") }
    try await reserved.close().get()
    let config = folder.appendingPathComponent("sshd_config")
    let authorized = folder.appendingPathComponent("authorized_keys")
    try (String(openSSHPublicKey: expectedEC) + "\n").write(to: authorized, atomically: true, encoding: .utf8)
    try """
        Port \(port)
        ListenAddress 127.0.0.1
        HostKey "\(hostKey.path)"
        PidFile "\(folder.appendingPathComponent("sshd.pid").path)"
        TrustedUserCAKeys "\(ca.appendingPathExtension("pub").path)"
        AuthorizedKeysFile "\(authorized.path)"
        StrictModes no
        PasswordAuthentication no
        KbdInteractiveAuthentication no
        UsePAM no
        DisableForwarding yes
        PermitUserRC no
        ForceCommand /bin/cat

        """.write(to: config, atomically: true, encoding: .utf8)
    let daemon = Process()
    daemon.executableURL = URL(fileURLWithPath: "/usr/sbin/sshd")
    daemon.arguments = ["-D", "-e", "-f", config.path]
    daemon.standardOutput = FileHandle.nullDevice
    daemon.standardError = FileHandle.nullDevice
    try daemon.run()
    defer { if daemon.isRunning { daemon.terminate() } }
    var listening = false
    for _ in 0..<20 where !listening {
        if let probe = try? await ClientBootstrap(group: group).connect(host: "127.0.0.1", port: port).get() {
            try await probe.close().get()
            listening = true
        } else {
            try await Task.sleep(for: .milliseconds(50))
        }
    }
    try require(listening, "isolated OpenSSH server started")
    let address = try SSHAddress(host: "127.0.0.1", port: String(port))
    let profile = try LocalServerProfile(name: "OpenSSH Cert", address: address, username: NSUserName(), authentication: .publicKey)
    let raw = try await observe(route: [.init(profile: profile, trustedFingerprint: fingerprint, identity: identity)])
    try require(raw.last == .closed(.authenticationRejected), "OpenSSH server refused an uncertified key: \(raw)")
    let attached = try await observe(route: [.init(profile: profile, trustedFingerprint: fingerprint, identity: certified)])
    try require(attached.contains(.shellReady), "OpenSSH server accepted the supported user certificate: \(attached)")
    let unlocked = try await observe(route: [.init(profile: profile, trustedFingerprint: fingerprint, identity: unlockedEC)])
    try require(unlocked.contains(.shellReady), "OpenSSH server accepted the locally unlocked PKCS#8 key: \(unlocked)")
    let endpoint = try SSHTunnelEndpoint(host: "fixture-gateway.example.test", access: .init(clientID: "fixture-id", clientSecret: "fixture-secret"))
    let carrier = TunnelCarrierFixture(port: port)
    let carried = try await observe(route: [.init(profile: profile, trustedFingerprint: fingerprint, identity: certified, tunnel: endpoint)],
                                    makeCarrierPeer: { carrier.makePeer($0) })
    try require(carried.contains(.shellReady) && carrier.validRequests == 1, "OpenSSH cert authentication succeeds through the byte carrier")
    if ProcessInfo.processInfo.environment["CLOUDSSH_TEST_SSH_WS_MODULE"] != nil {
        let tls = try await SSHTunnelTLSFixture.start(sshPort: port, in: folder)
        defer { tls.stop() }
        let route = [SSHConnectionHop(profile: profile, trustedFingerprint: fingerprint, identity: certified, tunnel: endpoint)]
        let untrustedTLS = try await observe(route: route, makeCarrierPeer: tls.carrier(trustFixture: false))
        try require(!untrustedTLS.contains(.authenticating), "a self-signed Tunnel is rejected by the default TLS policy")
        let rejectedRedirect = try await observe(route: route, makeCarrierPeer: tls.carrier(redirect: true))
        try require(!rejectedRedirect.contains(.authenticating) && !FileManager.default.fileExists(atPath: tls.redirected.path),
                    "Tunnel never follows a WebSocket redirect with its Access service token")
        let overTLS = try await observe(route: route, makeCarrierPeer: tls.carrier(), readyCheck: checkSSHProbe)
        try require(overTLS.contains(.shellReady), "OpenSSH accepted the user certificate behind a strict TLS WebSocket: \(overTLS)")
        let observed = try await DirectSSHSession.inspectHost(at: address, tunnel: endpoint, makeCarrierPeer: tls.carrier())
        try require(observed.fingerprint == fingerprint && observed.address == address,
                    "host-key inspection reaches OpenSSH over a trusted WSS connection")
        print("Local TLS WebSocket met the OpenSSH carrier, certificate and redirect checks.")
    }
    print("OpenSSH certificate and locally unlocked PKCS#8 interoperability checks passed.")
}

private func keygen(_ arguments: [String]) throws {
    let process = Process()
    process.executableURL = URL(fileURLWithPath: "/usr/bin/ssh-keygen")
    process.arguments = ["-q"] + arguments
    process.standardInput = FileHandle.nullDevice
    process.standardOutput = FileHandle.nullDevice
    try process.run()
    process.waitUntilExit()
    try require(process.terminationStatus == 0, "OpenSSH test fixture generation")
}

private final class FixtureCounters: @unchecked Sendable {
    enum Auth: Equatable { case none, emptyPassword, nonemptyPassword, publicKey, other }
    enum Terminal: Equatable { case pty(SSHTerminalSize?), shell, resize(SSHTerminalSize?), input }
    private let lock = NSLock()
    private var authTrace: [Auth] = []
    private var termTrace: [Terminal] = []
    private var shellRefused = false
    private var shouldPauseNextShell = false
    private var pausedShell: (any Channel)?
    private var pausedBytes = 0

    func pauseNextShell() { lock.withLock { shouldPauseNextShell = true; pausedBytes = 0 } }

    func claimPausedShell(_ channel: any Channel) -> Bool {
        lock.withLock {
            guard shouldPauseNextShell else { return false }
            shouldPauseNextShell = false
            pausedShell = channel
            return true
        }
    }

    func resumePausedShell() async throws {
        guard let channel = lock.withLock({ pausedShell }) else {
            throw CheckFailure(description: "no flow-controlled shell was registered")
        }
        try await channel.setOption(ChannelOptions.autoRead, value: true).get()
        channel.read()
    }

    func logPausedBytes(_ bytes: Int) { lock.withLock { pausedBytes += bytes } }
    func clearPausedShell() { lock.withLock { pausedShell = nil; shouldPauseNextShell = false } }
    var pausedFileBytes: Int { lock.withLock { pausedBytes } }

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
    var expectedKey: NIOSSHPublicKey? = nil
    var secondKey: NIOSSHPublicKey? = nil
    var supportedAuthenticationMethods: NIOSSHAvailableUserAuthenticationMethods { expectedKey == nil ? .password : .publicKey }
    func requestReceived(request: NIOSSHUserAuthenticationRequest, responsePromise: EventLoopPromise<NIOSSHUserAuthenticationOutcome>) {
        guard request.username == "fixture" else { responsePromise.succeed(.failure); return }
        switch request.request {
        case .none:
            counters.log(FixtureCounters.Auth.none)
            responsePromise.succeed(allowNone ? .success : .failure)
        case .password(let credentials):
            counters.log(credentials.password.isEmpty ? .emptyPassword : .nonemptyPassword)
            responsePromise.succeed(!allowNone && credentials.password.isEmpty ? .success : .failure)
        case .publicKey(let credentials):
            counters.log(.publicKey)
            responsePromise.succeed(credentials.publicKey == expectedKey || credentials.publicKey == secondKey ? .success : .failure)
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
    private var flowControlledFileFixture = false
    init(counters: FixtureCounters) { self.counters = counters }

    func channelActive(context: ChannelHandlerContext) {
        // Stop auto-read before NIOSSH can issue the first outstanding read.
        let channel = context.channel
        if counters.claimPausedShell(channel) {
            flowControlledFileFixture = true
            channel.setOption(ChannelOptions.autoRead, value: false).whenFailure { _ in channel.close(promise: nil) }
        }
        context.fireChannelActive()
    }

    func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
        switch event {
        case let request as SSHChannelRequestEvent.ExecRequest where request.command.hasPrefix("cat /etc/os-release"):
            context.triggerUserOutboundEvent(ChannelSuccessEvent(), promise: nil)
            let release = context.channel.allocator.buffer(string: "NAME=\"Ubuntu\"\nID=ubuntu\nVERSION_ID=\"24.04\"\n")
            context.writeAndFlush(wrapOutboundOut(SSHChannelData(type: .channel, data: .byteBuffer(release))), promise: nil)
            context.triggerUserOutboundEvent(SSHChannelRequestEvent.ExitStatus(exitStatus: 0), promise: nil)
            context.close(promise: nil)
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
        } else if flowControlledFileFixture {
            if case .byteBuffer(let data) = message.data { counters.logPausedBytes(data.readableBytes) }
        } else {
            counters.log(.input)
            context.writeAndFlush(wrapOutboundOut(message), promise: nil)
        }
    }
}
