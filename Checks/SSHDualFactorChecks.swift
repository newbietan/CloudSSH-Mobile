import CloudSSHDirectSSH
import CloudSSHMobileCore
import Foundation

func checkSSHDualFactor() async throws {
    guard let executable = ProcessInfo.processInfo.environment["CLOUDSSH_TEST_SSH_KBD_FIXTURE"] else { return }
    let folder = FileManager.default.temporaryDirectory.appendingPathComponent("cloudssh-ssh-dual-\(UUID())")
    try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false,
                                            attributes: [.posixPermissions: 0o700])
    defer { try? FileManager.default.removeItem(at: folder) }
    let key = folder.appendingPathComponent("rsa-key")
    let keygen = Process()
    keygen.executableURL = URL(fileURLWithPath: "/usr/bin/ssh-keygen")
    keygen.arguments = ["-q", "-t", "rsa", "-b", "2048", "-N", "", "-f", key.path]
    try keygen.run()
    keygen.waitUntilExit()
    try require(keygen.terminationStatus == 0, "generate the isolated two-factor identity")
    let identity = try SSHPrivateKeyIdentity(privateKey: Data(contentsOf: key))

    func inspect(_ mode: String, primary: LocalSSHAuthentication = .password, order: SSHAuthenticationPolicy.Order = .serverDirected,
                 password: String = "", success: Bool = true, promptCount: Int = 1, cancel: Bool = false,
                 wrongPin: Bool = false, wire expected: [String]) async throws {
        let fixture = try await DualFactorFixture.start(executable: executable, folder: folder, mode: mode,
                                                         authorized: key.appendingPathExtension("pub"))
        defer { fixture.stop() }
        let profile = try LocalServerProfile(name: "Dual-factor fixture", address: fixture.address, username: "fixture", authentication: primary)
        let requiredPin = wrongPin ? SSHFingerprint(publicKeyBlob: Data([9])) : fixture.pin
        let hop = SSHConnectionHop(profile: profile, password: primary == .password ? password : nil,
                                   trustedFingerprint: requiredPin, identity: primary == .publicKey ? identity : nil,
                                   authenticationPolicy: .credentialAndKeyboardInteractive(order: order))
        let result = try await observeDualFactor(hop, cancel: cancel)
        if wrongPin {
            guard case .closed(.hostKeyChanged(let observed, let expectedPin)) = result.last,
                  observed.fingerprint == fixture.pin, expectedPin == requiredPin, !result.contains(.authenticating) else {
                throw CheckFailure(description: "the wrong pin allowed a dual-factor offer")
            }
        } else if success {
            try require(result.contains(.shellReady) && result.last == .closed(nil), "\(mode) did not reach shell: \(result)")
        } else {
            try require(!result.contains(.shellReady) && result.last == .closed(cancel ? nil : .authenticationRejected),
                        "\(mode) incorrectly advanced after rejection: \(result)")
        }
        let prompts = result.filter { if case .authenticationChallenge = $0 { return true }; return false }
        try require(prompts.count == promptCount, "\(mode) unexpectedly prompted or skipped a factor")
        if wrongPin { try await Task.sleep(for: .milliseconds(50)) }
        var trace = try fixture.readTrace()
        let until = ContinuousClock.now + .milliseconds(600)
        while trace.count < expected.count && ContinuousClock.now < until {
            try await Task.sleep(for: .milliseconds(10))
            trace = try fixture.readTrace()
        }
        try require(trace == expected, "\(mode) emitted an unexpected wire sequence: \(trace)")
    }

    try await inspect("key-kbd", primary: .publicKey, wire: ["none:rejected", "publickey:partial", "keyboard-interactive:accepted"])
    try await inspect("kbd-key", primary: .publicKey, wire: ["none:rejected", "keyboard-interactive:partial", "publickey:accepted"])
    try await inspect("password-kbd", wire: ["none:rejected", "password:partial", "keyboard-interactive:accepted"])
    try await inspect("kbd-password", wire: ["none:rejected", "keyboard-interactive:partial", "password:accepted"])
    try await inspect("both-advertised", order: .keyboardInteractiveFirst, wire: ["none:rejected", "keyboard-interactive:partial", "password:accepted"])
    try await inspect("both-advertised", order: .credentialFirst, wire: ["none:rejected", "password:partial", "keyboard-interactive:accepted"])
    try await inspect("kbd-password", order: .credentialFirst, success: false, promptCount: 0, wire: ["none:rejected"])
    try await inspect("no-primary-fallback", password: "wrong", success: false, promptCount: 0, wire: ["none:rejected", "password:rejected"])
    try await inspect("no-prompt-fallback", order: .keyboardInteractiveFirst, success: false, promptCount: 0,
                      wire: ["none:rejected", "keyboard-interactive:rejected"])
    try await inspect("primary-only", success: false, promptCount: 0, wire: ["none:rejected", "password:accepted"])
    try await inspect("kbd-only", success: false, wire: ["none:rejected", "keyboard-interactive:accepted"])
    try await inspect("probe-partial", success: false, promptCount: 0, wire: ["none:partial"])
    try await inspect("replyless-partial", success: false, promptCount: 0, wire: ["none:rejected", "keyboard-interactive:partial"])
    try await inspect("extra-factor", success: false, wire: ["none:rejected", "password:partial", "keyboard-interactive:partial"])
    try await inspect("kbd-key", primary: .publicKey, success: false, cancel: true, wire: ["none:rejected", "keyboard-interactive:rejected"])
    try await inspect("password-kbd", success: false, promptCount: 0, wrongPin: true, wire: [])
    print("SSH dual-factor loopback passed both orders for RSA and password, explicit choices, partial-success limits and trust.")
}

private func observeDualFactor(_ hop: SSHConnectionHop, cancel: Bool) async throws -> [SSHSessionEvent] {
    let (events, reports) = AsyncStream<SSHSessionEvent>.makeStream(bufferingPolicy: .bufferingNewest(16))
    let session = DirectSSHSession { event in
        reports.yield(event)
        if case .closed = event { reports.finish() }
    }
    let deadline = Task {
        try? await Task.sleep(for: .seconds(5))
        if !Task.isCancelled { session.disconnect(); reports.finish() }
    }
    defer { deadline.cancel(); session.disconnect() }
    session.start(route: [hop])
    var result: [SSHSessionEvent] = []
    for await event in events {
        result.append(event)
        switch event {
        case .authenticationChallenge(let challenge):
            try require(challenge.address == hop.profile.address && challenge.prompts.map(\.echo) == [false],
                        "two-factor prompt must belong to the verified target")
            if cancel { session.cancelAuthentication(id: challenge.id) }
            session.respondToAuthentication(id: challenge.id, responses: ["factor-two"])
        case .shellReady: session.disconnect()
        default: break
        }
    }
    return result
}

private struct DualFactorFixture {
    let address: SSHAddress
    let pin: SSHFingerprint
    let trace: URL
    private let process: Process

    static func start(executable: String, folder: URL, mode: String, authorized: URL) async throws -> Self {
        let instance = UUID()
        let ready = folder.appendingPathComponent("ready-\(instance)")
        let trace = folder.appendingPathComponent("trace-\(instance)")
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = [ready.path, trace.path, mode, authorized.path]
        try process.run()
        for _ in 0..<80 where process.isRunning {
            let fields = (try? String(contentsOf: ready, encoding: .utf8))?.split(whereSeparator: \.isWhitespace) ?? []
            if fields.count == 2, let address = try? SSHAddress(host: "127.0.0.1", port: String(fields[0])),
               let pin = try? SSHFingerprint(String(fields[1])) {
                return Self(address: address, pin: pin, trace: trace, process: process)
            }
            try await Task.sleep(for: .milliseconds(25))
        }
        if process.isRunning { process.terminate() }
        throw CheckFailure(description: "isolated dual-factor fixture did not start: \(mode)")
    }

    func stop() { if process.isRunning { process.terminate() } }

    func readTrace() throws -> [String] {
        try String(contentsOf: trace, encoding: .utf8).split(whereSeparator: \.isNewline).map(String.init)
    }
}
