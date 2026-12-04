import CloudSSHDirectSSH
import CloudSSHMobileCore
import Foundation
import NIOCore

func checkKeyboardInteractive() async throws {
    guard let executable = ProcessInfo.processInfo.environment["CLOUDSSH_TEST_SSH_KBD_FIXTURE"] else { return }
    let folder = FileManager.default.temporaryDirectory.appendingPathComponent("cloudssh-keyboard-\(UUID())")
    try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false,
                                            attributes: [.posixPermissions: 0o700])
    defer { try? FileManager.default.removeItem(at: folder) }
    let readyFile = folder.appendingPathComponent("ready")
    let trace = folder.appendingPathComponent("trace")
    let peer = Process()
    peer.executableURL = URL(fileURLWithPath: executable)
    peer.arguments = [readyFile.path, trace.path]
    try peer.run()
    defer { if peer.isRunning { peer.terminate() } }

    var readiness: [Substring] = []
    for _ in 0..<80 where peer.isRunning {
        readiness = (try? String(contentsOf: readyFile, encoding: .utf8))?.split(whereSeparator: \.isWhitespace) ?? []
        if readiness.count == 2 { break }
        try await Task.sleep(for: .milliseconds(25))
    }
    guard readiness.count == 2 else { throw CheckFailure(description: "keyboard-interactive fixture failed to start") }
    let address = try SSHAddress(host: "127.0.0.1", port: String(readiness[0]))
    let fingerprint = try SSHFingerprint(String(readiness[1]))

    let changed = try await keyboardSession(user: "wrong-host", address: address,
                                            fingerprint: SSHFingerprint(publicKeyBlob: Data([1]))) { _, _ in
        throw CheckFailure(description: "SSH displayed a challenge before verifying the peer")
    }
    guard case .closed(.hostKeyChanged) = changed.last else { throw CheckFailure(description: "wrong host key did not block keyboard-interactive") }
    try require(!(try String(contentsOf: trace, encoding: .utf8)).contains("wrong-host"), "no SSH auth probe precedes fingerprint verification")

    var previous: UUID?
    let good = try await keyboardSession(user: "live", address: address, fingerprint: fingerprint, override: true) { session, request in
        try require(request.address == address && request.name == "Fixture", "challenge is scoped to the selected hop")
        switch request.instruction {
        case "First round":
            try require(request.prompts.count == 1 && request.prompts.first?.echo == false, "first round hides the response")
            try require(!request.validResponses([]) && request.validResponses([""]), "an empty answer is distinct from a missing answer")
            try require(!request.validResponses([String(repeating: "å", count: 32_769)]), "response cap counts UTF-8 bytes")
            previous = request.id
            session.respondToAuthentication(id: request.id, responses: [""])
        case "Information with no prompts":
            try require(request.prompts.isEmpty && request.validResponses([]) && request.id != previous, "zero prompts still start a fresh challenge")
            if let previous { session.respondToAuthentication(id: previous, responses: []) }
            try await Task.sleep(for: .milliseconds(100))
            try require(!(try String(contentsOf: trace, encoding: .utf8)).contains("live:information-acknowledged"),
                        "an informational round waits for explicit continuation")
            session.respondToAuthentication(id: request.id, responses: [])
        case "Final round":
            try require(request.prompts.map(\.echo) == [false, true], "mixed echo flags were preserved")
            session.respondToAuthentication(id: request.id, responses: ["fixture-code", ""])
        default: throw CheckFailure(description: "unexpected synthetic keyboard-interactive round")
        }
    }
    try require(good.contains(.shellReady) && good.last == .closed(nil), "keyboard-interactive login reaches the normal SSH shell")

    let cancelled = try await keyboardSession(user: "cancelled", address: address, fingerprint: fingerprint) { session, request in
        session.cancelAuthentication(id: request.id)
        session.respondToAuthentication(id: request.id, responses: [""])
    }
    try require(cancelled.last == .closed(nil) && !cancelled.contains(.shellReady), "cancelling a round ends the SSH attempt")

    for user in ["no-fallback", "too-many-prompts"] {
        let rejected = try await keyboardSession(user: user, address: address, fingerprint: fingerprint) { _, _ in
            throw CheckFailure(description: "unsupported exchange presented a prompt")
        }
        try require(rejected.last == .closed(.authenticationRejected), "keyboard-interactive stops when rejected or malformed")
    }
    var rounds = 0
    let excessive = try await keyboardSession(user: "too-many-rounds", address: address, fingerprint: fingerprint) { session, request in
        rounds += 1
        session.respondToAuthentication(id: request.id, responses: [])
    }
    try require(excessive.last == .closed(.authenticationRejected) && rounds == SSHKeyboardInteractiveChallenge.maximumRounds,
                "the SSH client refuses more rounds than its documented cap")

    let received = try String(contentsOf: trace, encoding: .utf8)
    try require(received.contains("cancelled:first-closed") && received.contains("live:information-acknowledged") &&
                !received.contains(":password") && !received.contains("unexpected-response") && !received.contains("answer-9"),
                "cancel, limits and explicit cloud override sent no unintended responses or password fallback")

    func answerFixture(_ session: DirectSSHSession, _ request: SSHKeyboardInteractiveChallenge) async throws {
        try require(request.address == address, "a forwarded prompt retains the target's identity")
        let responses = switch request.prompts.count {
        case 0: [String]()
        case 1: [""]
        default: ["fixture-code", ""]
        }
        session.respondToAuthentication(id: request.id, responses: responses)
    }
    let (listener, jump) = try await keyboardTestJump(to: address)
    defer { listener.close(promise: nil) }
    let forwarded = try await keyboardSession(user: "forwarded", address: address, fingerprint: fingerprint,
                                               jump: jump, answer: answerFixture)
    try require(forwarded.filter { $0 == .checkingHost }.count == 2 && forwarded.contains(.shellReady),
                "the target accepts keyboard-interactive after a password-authenticated jump")

    let tunnel = try SSHTunnelEndpoint(host: "fixture-gateway.example.test", access: .init(clientID: "fixture-id", clientSecret: "fixture-secret"))
    let carrier = TunnelCarrierFixture(port: Int(address.port))
    let overTunnel = try await keyboardSession(user: "tunnel", address: address, fingerprint: fingerprint, tunnel: tunnel,
                                                makeCarrierPeer: { carrier.makePeer($0) }, answer: answerFixture)
    try require(overTunnel.contains(.shellReady) && carrier.validRequests == 1, "the Tunnel shares the keyboard-interactive engine")
    let interactiveJump = try LocalServerProfile(name: "Interactive inspection jump", address: address, username: "inspection",
                                                 authentication: .keyboardInteractive)
    let keyboardHop = SSHConnectionHop(profile: interactiveJump, trustedFingerprint: fingerprint)
    let syntheticDestination = try SSHAddress(host: "127.0.0.1", port: "1")
    do {
        _ = try await DirectSSHSession.inspectHost(at: syntheticDestination, via: [keyboardHop])
        throw CheckFailure(description: "inspection continued without an interactive jump responder")
    } catch SSHSessionFailure.authenticationRejected {}
    do {
        _ = try await DirectSSHSession.inspectHost(at: syntheticDestination, via: [keyboardHop], answerChallenge: { _ in [] })
        throw CheckFailure(description: "inspection accepted a missing jump prompt response")
    } catch SSHSessionFailure.authenticationRejected {}
    do {
        _ = try await DirectSSHSession.inspectHost(at: syntheticDestination, via: [keyboardHop], answerChallenge: { request in
            try require(request.address == address, "inspection prompts belong to the pinned jump")
            switch request.instruction {
            case "First round": return [""]
            case "Information with no prompts": return []
            case "Final round": return ["fixture-code", ""]
            default: throw CheckFailure(description: "unexpected synthetic inspection prompt")
            }
        })
        throw CheckFailure(description: "inspection bypassed a refused forwarded channel")
    } catch SSHSessionFailure.jumpUnavailable(let refused) {
        // The fixture authenticates, then rejects every forwarded channel.
        try require(refused == syntheticDestination, "inspection reports that the jump refused the final destination")
    }

    let (started, reportStarted) = AsyncStream<Bool>.makeStream(bufferingPolicy: .bufferingNewest(1))
    let (responseCancellation, reportCancelled) = AsyncStream<Bool>.makeStream(bufferingPolicy: .bufferingNewest(1))
    let inspection = Task {
        defer { reportStarted.finish() }
        return try await DirectSSHSession.inspectHost(at: syntheticDestination, via: [keyboardHop], answerChallenge: { _ in
            try await withTaskCancellationHandler {
                reportStarted.yield(true)
                try await Task.sleep(for: .seconds(3))
                throw CheckFailure(description: "the cancelled jump response remained active")
            } onCancel: {
                reportCancelled.yield(true)
            }
        })
    }
    defer { inspection.cancel() }
    var starting = started.makeAsyncIterator()
    let requested = await starting.next()
    try require(requested == true, "inspection must request the saved jump's interactive challenge")
    inspection.cancel()
    do {
        _ = try await inspection.value
        throw CheckFailure(description: "a cancelled inspection returned a fingerprint")
    } catch is CancellationError {}
    let guardTask = Task {
        try? await Task.sleep(for: .seconds(2))
        reportCancelled.finish()
    }
    defer { guardTask.cancel() }
    var cancellation = responseCancellation.makeAsyncIterator()
    let ended = await cancellation.next()
    try require(ended == true, "cancelling inspection must cancel its pending jump response")

    print("SSH keyboard-interactive loopback passed prompt rounds, cancellation, limits, a password jump and Tunnel transport.")
}

private func keyboardSession(user: String, address: SSHAddress, fingerprint: SSHFingerprint, override: Bool = false,
                             jump: SSHConnectionHop? = nil, tunnel: SSHTunnelEndpoint? = nil,
                             makeCarrierPeer: SSHCarrierPeer.Factory? = nil,
                             answer: (DirectSSHSession, SSHKeyboardInteractiveChallenge) async throws -> Void) async throws -> [SSHSessionEvent] {
    let (events, observed) = AsyncStream<SSHSessionEvent>.makeStream(bufferingPolicy: .bufferingNewest(16))
    let observer: DirectSSHSession.Observer = { event in
        observed.yield(event)
        if case .closed = event { observed.finish() }
    }
    let session = makeCarrierPeer.map { DirectSSHSession(makeCarrierPeer: $0, observer: observer) } ?? DirectSSHSession(observer: observer)
    let deadline = Task {
        try? await Task.sleep(for: .seconds(4))
        if !Task.isCancelled { session.disconnect(); observed.finish() }
    }
    defer { deadline.cancel(); session.disconnect() }
    let profile = try LocalServerProfile(name: "Keyboard-interactive fixture", address: address, username: user,
                                         authentication: override ? .password : .keyboardInteractive, jumpServerID: jump?.profile.id)
    let target = SSHConnectionHop(profile: profile, password: override ? "unused fixture password" : nil, trustedFingerprint: fingerprint,
                                  tunnel: tunnel, keyboardInteractive: override)
    session.start(route: jump.map { [$0, target] } ?? [target])
    var seen: [SSHSessionEvent] = []
    for await event in events {
        seen.append(event)
        if case .authenticationChallenge(let request) = event { try await answer(session, request) }
        if event == .shellReady { session.disconnect() }
    }
    return seen
}
