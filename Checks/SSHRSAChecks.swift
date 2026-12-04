import CloudSSHDirectSSH
import CloudSSHMobileCore
import Foundation
import NIOPosix

func checkRSAOpenSSH() async throws {
    guard ProcessInfo.processInfo.environment["CLOUDSSH_TEST_OPENSSH"] == "1" else { return }
    let folder = FileManager.default.temporaryDirectory.appendingPathComponent("cloudssh-rsa-\(UUID())")
    try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    defer { try? FileManager.default.removeItem(at: folder) }

    let host = folder.appendingPathComponent("host")
    let plain = folder.appendingPathComponent("identity")
    let ca = folder.appendingPathComponent("ca")
    for path in [host, plain, ca] { try rsaExec("/usr/bin/ssh-keygen", ["-q", "-t", "rsa", "-b", "2048", "-N", "", "-f", path.path]) }
    let fingerprintText = try rsaExec("/usr/bin/ssh-keygen", ["-l", "-E", "sha256", "-f", host.appendingPathExtension("pub").path])
    let fields = fingerprintText.split(whereSeparator: \.isWhitespace)
    guard fields.count >= 2 else { throw CheckFailure(description: "OpenSSH did not describe its RSA host key") }
    let pin = try SSHFingerprint(String(fields[1]))
    let publicFile = plain.appendingPathExtension("pub")
    let authorized = folder.appendingPathComponent("authorized_keys")
    try FileManager.default.copyItem(at: publicFile, to: authorized)
    let original = try SSHPrivateKeyIdentity(privateKey: Data(contentsOf: plain))

    let pkcs1 = folder.appendingPathComponent("pkcs1")
    try FileManager.default.copyItem(at: plain, to: pkcs1)
    try rsaExec("/usr/bin/ssh-keygen", ["-q", "-p", "-m", "PEM", "-P", "", "-N", "", "-f", pkcs1.path])
    let pkcs1Identity = try SSHPrivateKeyIdentity(privateKey: Data(contentsOf: pkcs1))
    let pkcs8 = folder.appendingPathComponent("pkcs8")
    try rsaExec("/usr/bin/openssl", ["pkcs8", "-topk8", "-nocrypt", "-in", pkcs1.path, "-out", pkcs8.path])
    let pkcs8Identity = try SSHPrivateKeyIdentity(privateKey: Data(contentsOf: pkcs8))

    let passphrase = "synthetic-rsa-passphrase"
    let encryptedSSHF = folder.appendingPathComponent("openssh-encrypted")
    try FileManager.default.copyItem(at: plain, to: encryptedSSHF)
    try rsaExec("/usr/bin/ssh-keygen", ["-q", "-p", "-a", "2", "-P", "", "-N", passphrase, "-f", encryptedSSHF.path])
    let encryptedPKCS8 = folder.appendingPathComponent("pkcs8-encrypted")
    try rsaExec("/usr/bin/openssl", ["pkcs8", "-topk8", "-v2", "aes-256-cbc", "-in", pkcs1.path,
                                    "-out", encryptedPKCS8.path, "-passout", "pass:\(passphrase)"])
    let unlocked = try [encryptedSSHF, encryptedPKCS8].map { path in
        guard case .encrypted(let identity) = try SSHPrivateKeyIdentity.importFile(Data(contentsOf: path)) else {
            throw CheckFailure(description: "encrypted RSA import must request local unlock")
        }
        try requireError(SSHKeyImportError.passphraseFailed) { try identity.unlock(passphrase: Data("different".utf8)) }
        return try identity.unlock(passphrase: Data(passphrase.utf8))
    }

    try rsaExec("/usr/bin/ssh-keygen", ["-q", "-s", ca.path, "-n", NSUserName(), "-I", "cloudssh-rsa-fixture", "-V", "-1m:+5m", publicFile.path])
    let certificate = try Data(contentsOf: folder.appendingPathComponent("identity-cert.pub"))
    let certified = try original.withCertificate(certificate)
    let other = try SSHPrivateKeyIdentity(privateKey: Data(contentsOf: host))
    try requireError(SSHKeyImportError.certificateDoesNotMatch) { try other.withCertificate(certificate) }

    try await withRSADaemon(folder: folder, host: host, ca: ca, authorized: authorized,
                            hostAlgorithm: "rsa-sha2-256", userAlgorithm: "rsa-sha2-256") { address in
        let otherPin = SSHFingerprint(publicKeyBlob: Data([8]))
        let untrusted = try await observeRSA(address: address, pin: otherPin, identity: original)
        guard case .closed(.hostKeyChanged(let observed, let expected)) = untrusted.last else {
            throw CheckFailure(description: "RSA SSH host key mismatch must stop before authentication")
        }
        try require(observed.fingerprint == pin && observed.algorithm == "ssh-rsa" && expected == otherPin &&
                    !untrusted.contains(.authenticating), "RSA pin uses the original SSH public key blob")
        for identity in [original, pkcs1Identity, pkcs8Identity] + unlocked {
            let events = try await observeRSA(address: address, pin: pin, identity: identity)
            try require(events.contains(.shellReady), "OpenSSH accepted RSA-SHA2-256 after the SHA-512 probe was rejected: \(events)")
        }
    }
    try await withRSADaemon(folder: folder, host: host, ca: ca, authorized: authorized,
                            hostAlgorithm: "rsa-sha2-512", userAlgorithm: "rsa-sha2-512") { address in
        let events = try await observeRSA(address: address, pin: pin, identity: original)
        try require(events.contains(.shellReady), "OpenSSH accepted a raw RSA-SHA2-512 identity")
    }
    try await withRSADaemon(folder: folder, host: host, ca: ca, authorized: authorized,
                            hostAlgorithm: "rsa-sha2-512", userAlgorithm: "rsa-sha2-512-cert-v01@openssh.com") { address in
        let events = try await observeRSA(address: address, pin: pin, identity: certified)
        try require(events.contains(.shellReady), "OpenSSH accepted an RSA user certificate with the SHA-2 method: \(events)")
    }
    try await withRSADaemon(folder: folder, host: host, ca: ca, authorized: authorized,
                            hostAlgorithm: "rsa-sha2-512", userAlgorithm: "ssh-rsa") { address in
        let events = try await observeRSA(address: address, pin: pin, identity: original)
        try require(events.last == .closed(.authenticationRejected), "RSA user authentication must not downgrade to SHA-1")
    }
    try await withRSADaemon(folder: folder, host: host, ca: ca, authorized: authorized,
                            hostAlgorithm: "ssh-rsa", userAlgorithm: "rsa-sha2-512") { address in
        let events = try await observeRSA(address: address, pin: pin, identity: original)
        try require(events.last == .closed(.handshakeFailed) && !events.contains(.authenticating), "RSA host key exchange requires SHA-2")
    }
    let factorLog = folder.appendingPathComponent("openssh-factors.log")
    try await withRSADaemon(folder: folder, host: host, ca: ca, authorized: authorized,
                            hostAlgorithm: "rsa-sha2-512", userAlgorithm: "rsa-sha2-512", authenticationLog: factorLog) { address in
        let single = try await observeRSA(address: address, pin: pin, identity: original)
        try require(single.last == .closed(.authenticationRejected), "single-factor mode stops after OpenSSH partial success")
        let firstTrace = try String(contentsOf: factorLog, encoding: .utf8)
        try require(firstTrace.contains("Partial publickey") && !firstTrace.contains("try method keyboard-interactive"),
                    "single-factor mode never offered the additional factor")
        let dual = try await observeRSA(address: address, pin: pin, identity: original,
                                       policy: .credentialAndKeyboardInteractive(order: .credentialFirst))
        try require(dual.last == .closed(.authenticationRejected), "stock fixture without PAM cannot complete interactive authentication")
        let secondTrace = try String(contentsOf: factorLog, encoding: .utf8)
        try require(secondTrace.contains("try method keyboard-interactive"), "the confirmed OpenSSH key advanced to the keyboard factor")
    }
    print("OpenSSH RSA-SHA2-256/512 host, user, certificate, key format and downgrade checks passed.")
    print("OpenSSH partial success advanced only in explicit dual-factor mode.")
    if let executable = ProcessInfo.processInfo.environment["CLOUDSSH_TEST_SSH_KBD_FIXTURE"] {
        try await checkGoRSA(executable: executable, folder: folder, authorized: authorized, identity: original)
    }
    try await checkEphemeralCertificate(folder: folder, host: host, pin: pin, authorized: authorized)
    try await checkOpenSSHHostCertificates(folder: folder, rsaHost: host, trustedUserCA: ca, authorized: authorized, identity: original)
}

private func checkEphemeralCertificate(folder: URL, host: URL, pin: SSHFingerprint, authorized: URL) async throws {
    let ephemeral = SSHEphemeralCertificateKey()
    let different = SSHEphemeralCertificateKey()
    let fields = ephemeral.publicKeyOpenSSH.split(separator: " ")
    try require(fields.count == 2 && fields.first == "ecdsa-sha2-nistp256" &&
                ephemeral.publicKeyOpenSSH != different.publicKeyOpenSSH && Mirror(reflecting: ephemeral).children.isEmpty,
                "the signing request contains only a fresh canonical public key")

    let ca = folder.appendingPathComponent("fixture-access-ca")
    let client = folder.appendingPathComponent("ephemeral.pub")
    let certificate = folder.appendingPathComponent("ephemeral-cert.pub")
    let principal = "fixture-access-identity"
    let allowedPrincipals = folder.appendingPathComponent("allowed-access-principals")
    try ephemeral.publicKeyOpenSSH.write(to: client, atomically: true, encoding: .utf8)
    try (principal + "\n").write(to: allowedPrincipals, atomically: true, encoding: .utf8)
    try rsaExec("/usr/bin/ssh-keygen", ["-q", "-t", "ecdsa", "-b", "256", "-N", "", "-f", ca.path])

    func issue(_ window: String, flags: [String]) throws -> String {
        try rsaExec("/usr/bin/ssh-keygen", ["-q", "-s", ca.path, "-I", "fixture-access", "-V", window] + flags + [client.path])
        return try String(contentsOf: certificate, encoding: .utf8)
    }

    let shortLived = try issue("-1m:+2m", flags: ["-n", principal])
    let identity = try ephemeral.identity(certificate: shortLived)
    try require(identity.hasCertificate && Mirror(reflecting: identity).children.isEmpty,
                "the resulting signed identity retains only opaque credential storage")
    try requireError(SSHKeyImportError.certificateDoesNotMatch) { try different.identity(certificate: shortLived) }
    for window in ["-5m:-1m", "+1m:+2m", "-1m:+2h", "always:forever"] {
        let invalid = try issue(window, flags: ["-n", principal])
        try requireError(SSHKeyImportError.invalidCertificate) { try ephemeral.identity(certificate: invalid) }
    }
    let noPrincipal = try issue("-1m:+2m", flags: [])
    try requireError(SSHKeyImportError.invalidCertificate) { try ephemeral.identity(certificate: noPrincipal) }
    let hostCertificate = try issue("-1m:+2m", flags: ["-h", "-n", "host.example.test"])
    try requireError(SSHKeyImportError.invalidCertificate) { try ephemeral.identity(certificate: hostCertificate) }
    let certifiedFields = shortLived.split(separator: " ")
    guard var blob = Data(base64Encoded: String(certifiedFields[1])) else {
        throw CheckFailure(description: "fixture certificate contains invalid base64")
    }
    let certificateType = String(certifiedFields[0])
    let trailing = blob + Data([0])
    try requireError(SSHKeyImportError.invalidCertificate) {
        try ephemeral.identity(certificate: certificateType + " " + trailing.base64EncodedString())
    }
    blob[blob.index(before: blob.endIndex)] ^= 1
    try requireError(SSHKeyImportError.invalidCertificate) {
        try ephemeral.identity(certificate: certificateType + " " + blob.base64EncodedString())
    }

    try await withRSADaemon(folder: folder, host: host, ca: ca, authorized: authorized, hostAlgorithm: "rsa-sha2-512",
                            userAlgorithm: "ecdsa-sha2-nistp256-cert-v01@openssh.com",
                            authorizedPrincipals: allowedPrincipals) { address in
        let raw = try await observeRSA(address: address, pin: pin, identity: identity.removingCertificate())
        try require(raw.last == .closed(.authenticationRejected), "OpenSSH protects the CA-only target from a bare public key")
        let certified = try await observeRSA(address: address, pin: pin, identity: identity)
        try require(certified.contains(.shellReady), "OpenSSH trusts the P-256 Access issuer and maps the certificate principal")
    }
    print("Ephemeral P-256 SSH certificate passed OpenSSH issuer, principal mapping, and negative checks.")
}

private func checkOpenSSHHostCertificates(folder: URL, rsaHost: URL, trustedUserCA: URL,
                                          authorized: URL, identity: SSHPrivateKeyIdentity) async throws {
    let edHost = folder.appendingPathComponent("cert-host-ed25519")
    let ecHost = folder.appendingPathComponent("cert-host-ecdsa")
    let newCA = folder.appendingPathComponent("second-certificate-ca")
    try rsaExec("/usr/bin/ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-f", edHost.path])
    try rsaExec("/usr/bin/ssh-keygen", ["-q", "-t", "ecdsa", "-b", "256", "-N", "", "-f", ecHost.path])
    try rsaExec("/usr/bin/ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-f", newCA.path])
    let edAlgorithm = "ssh-ed25519-cert-v01@openssh.com"
    let rawUserAlgorithm = "rsa-sha2-512"

    func issue(host: URL, ca: URL, serial: String, lifetime: String = "-1m:+4m",
               options: [String] = []) throws -> URL {
        let publicKey = host.appendingPathExtension("pub")
        try rsaExec("/usr/bin/ssh-keygen", ["-q", "-h", "-s", ca.path, "-I", "cloudssh-host-test", "-z", serial,
                    "-n", "separate-principal.example.test", "-V", lifetime] + options + [publicKey.path])
        return host.deletingLastPathComponent().appendingPathComponent(host.lastPathComponent + "-cert.pub")
    }

    func pin(_ host: URL) throws -> SSHFingerprint {
        let printed = try rsaExec("/usr/bin/ssh-keygen", ["-l", "-E", "sha256", "-f", host.appendingPathExtension("pub").path])
        guard let fingerprint = printed.split(whereSeparator: \.isWhitespace).dropFirst().first else {
            throw CheckFailure(description: "could not fingerprint the fixture's raw host key")
        }
        return try SSHFingerprint(String(fingerprint))
    }

    for (host, algorithm) in [(edHost, edAlgorithm), (ecHost, "ecdsa-sha2-nistp256-cert-v01@openssh.com"),
                              (rsaHost, "rsa-sha2-256-cert-v01@openssh.com"), (rsaHost, "rsa-sha2-512-cert-v01@openssh.com")] {
        let cert = try issue(host: host, ca: trustedUserCA, serial: "1", options: ["-O", "extension:fixture@example.test=opaque"])
        let raw = try pin(host)
        try await withRSADaemon(folder: folder, host: host, ca: trustedUserCA, authorized: authorized,
                                hostAlgorithm: algorithm, userAlgorithm: rawUserAlgorithm, hostCertificate: cert) { address in
            let observed = try await DirectSSHSession.inspectHost(at: address)
            try require(observed.fingerprint == raw && !observed.algorithm.contains("cert-v01"), "TOFU pins the unwrapped SSH public key")
            let events = try await observeRSA(address: address, pin: raw, identity: identity)
            try require(events.contains(.shellReady), "OpenSSH accepted an SSH session over \(algorithm): \(events)")
        }
    }

    let oldPin = try pin(edHost)
    let renewed = try issue(host: edHost, ca: newCA, serial: "2")
    try await withRSADaemon(folder: folder, host: edHost, ca: trustedUserCA, authorized: authorized,
                            hostAlgorithm: edAlgorithm, userAlgorithm: rawUserAlgorithm, hostCertificate: renewed) { address in
        let confirmed = try await observeRSA(address: address, pin: oldPin, identity: identity)
        try require(confirmed.contains(.shellReady), "certificate renewal and CA rotation retain the raw pinned key")
        let wrong = try await observeRSA(address: address, pin: SSHFingerprint(publicKeyBlob: Data([1])), identity: identity)
        guard case .closed(.hostKeyChanged(let observed, _)) = wrong.last else {
            throw CheckFailure(description: "host certificate did not enforce the expected raw-key pin")
        }
        try require(observed.fingerprint == oldPin && !wrong.contains(.authenticating), "a valid embedded CA cannot replace the host pin")
    }

    let rejected: [(String, [String])] = [
        ("-4m:-2m", []),
        ("+2m:+4m", []),
        ("-1m:+4m", ["-O", "critical:unknown@example.test=deny"]),
        ("-1m:+4m", ["-t", "ssh-rsa"]),
    ]
    for (index, test) in rejected.enumerated() {
        let cert = try issue(host: edHost, ca: trustedUserCA, serial: String(3 + index), lifetime: test.0, options: test.1)
        try await withRSADaemon(folder: folder, host: edHost, ca: trustedUserCA, authorized: authorized,
                                hostAlgorithm: edAlgorithm, userAlgorithm: rawUserAlgorithm, hostCertificate: cert) { address in
            let events = try await observeRSA(address: address, pin: oldPin, identity: identity)
            try require(events.last == .closed(.handshakeFailed) && !events.contains(.authenticating),
                        "invalid host certificate policy must stop key exchange (fixture \(index)): \(events)")
        }
    }
    if let executable = ProcessInfo.processInfo.environment["CLOUDSSH_TEST_SSH_KBD_FIXTURE"] {
        try await checkGoHostCertificate(executable: executable, folder: folder)
    }
    print("OpenSSH host certificate interoperability, raw pin renewal, validity and critical-option checks passed.")
}

private func checkGoHostCertificate(executable: String, folder: URL) async throws {
    for valid in [true, false] {
        let ready = folder.appendingPathComponent("go-cert-ready-\(valid)")
        let trace = folder.appendingPathComponent("go-cert-trace-\(valid)")
        let daemon = Process()
        daemon.executableURL = URL(fileURLWithPath: executable)
        daemon.arguments = [ready.path, trace.path, valid ? "host-cert-valid" : "host-cert-bad-ca"]
        try daemon.run()
        defer { if daemon.isRunning { daemon.terminate() } }
        var fields: [Substring] = []
        for _ in 0..<100 where daemon.isRunning {
            fields = (try? String(contentsOf: ready, encoding: .utf8))?.split(whereSeparator: \.isWhitespace) ?? []
            if fields.count == 2 { break }
            try await Task.sleep(for: .milliseconds(25))
        }
        guard fields.count == 2 else { throw CheckFailure(description: "isolated Go host-certificate fixture failed to start") }
        let address = try SSHAddress(host: "127.0.0.1", port: String(fields[0]))
        if valid {
            let observed = try await DirectSSHSession.inspectHost(at: address)
            try require(observed.fingerprint == (try SSHFingerprint(String(fields[1]))),
                        "KEX uses the original reserved and extension bytes of a host certificate")
        } else {
            do {
                _ = try await DirectSSHSession.inspectHost(at: address)
                throw CheckFailure(description: "a valid KEX signature did not cure an invalid embedded CA signature")
            } catch SSHSessionFailure.handshakeFailed {}
        }
        try require((try String(contentsOf: trace, encoding: .utf8)).isEmpty, "host-key inspection does not enter authentication")
    }
}

private func checkGoRSA(executable: String, folder: URL, authorized: URL, identity: SSHPrivateKeyIdentity) async throws {
    let ready = folder.appendingPathComponent("go-rsa-ready")
    let trace = folder.appendingPathComponent("go-rsa-trace")
    let daemon = Process()
    daemon.executableURL = URL(fileURLWithPath: executable)
    daemon.arguments = [ready.path, trace.path, authorized.path]
    try daemon.run()
    defer { if daemon.isRunning { daemon.terminate() } }
    for _ in 0..<100 where daemon.isRunning {
        let fields = (try? String(contentsOf: ready, encoding: .utf8))?.split(whereSeparator: \.isWhitespace) ?? []
        if fields.count == 2 {
            let address = try SSHAddress(host: "127.0.0.1", port: String(fields[0]))
            let pin = try SSHFingerprint(String(fields[1]))
            let events = try await observeRSA(address: address, pin: pin, identity: identity, username: "fixture")
            try require(events.contains(.shellReady), "RSA SHA-2 connects to a Go SSH server that accepts only SHA-256 user signatures")
            print("Go SSH accepted RSA SHA-2 with its SHA-256-only user signature policy.")
            return
        }
        try await Task.sleep(for: .milliseconds(30))
    }
    throw CheckFailure(description: "isolated Go RSA fixture failed to start")
}

private func withRSADaemon(folder: URL, host: URL, ca: URL, authorized: URL, hostAlgorithm: String, userAlgorithm: String,
                           hostCertificate: URL? = nil, authenticationLog: URL? = nil, authorizedPrincipals: URL? = nil,
                           run: (SSHAddress) async throws -> Void) async throws {
    let group = MultiThreadedEventLoopGroup.singleton
    let reservation = try await ServerBootstrap(group: group).bind(host: "127.0.0.1", port: 0).get()
    let reservedPort = reservation.localAddress?.port
    try await reservation.close().get()
    guard let port = reservedPort else { throw CheckFailure(description: "missing isolated RSA test port") }
    let config = folder.appendingPathComponent("sshd-\(port).conf")
    try """
        Port \(port)
        ListenAddress 127.0.0.1
        HostKey "\(host.path)"
        \(hostCertificate.map { "HostCertificate \"\($0.path)\"" } ?? "")
        HostKeyAlgorithms \(hostAlgorithm)
        PubkeyAcceptedAlgorithms \(userAlgorithm)
        TrustedUserCAKeys "\(ca.appendingPathExtension("pub").path)"
        \(authorizedPrincipals.map { "AuthorizedPrincipalsFile \"\($0.path)\"" } ?? "")
        AuthorizedKeysFile "\(authorized.path)"
        StrictModes no
        PasswordAuthentication no
        KbdInteractiveAuthentication \(authenticationLog == nil ? "no" : "yes")
        \(authenticationLog == nil ? "" : "AuthenticationMethods publickey,keyboard-interactive\nLogLevel DEBUG2")
        UsePAM no
        DisableForwarding yes
        PermitUserRC no
        ForceCommand /bin/cat

        """.write(to: config, atomically: true, encoding: .utf8)
    let daemon = Process()
    daemon.executableURL = URL(fileURLWithPath: "/usr/sbin/sshd")
    daemon.arguments = ["-D", "-e", "-f", config.path]
    daemon.standardOutput = FileHandle.nullDevice
    let logHandle: FileHandle?
    if let authenticationLog {
        try Data().write(to: authenticationLog)
        logHandle = try FileHandle(forWritingTo: authenticationLog)
    } else {
        logHandle = nil
    }
    defer { try? logHandle?.close() }
    daemon.standardError = logHandle ?? FileHandle.nullDevice
    try daemon.run()
    defer { if daemon.isRunning { daemon.terminate() } }
    for _ in 0..<30 where daemon.isRunning {
        if let probe = try? await ClientBootstrap(group: group).connect(host: "127.0.0.1", port: port).get() {
            try await probe.close().get()
            try await run(try SSHAddress(host: "127.0.0.1", port: String(port)))
            return
        }
        try await Task.sleep(for: .milliseconds(35))
    }
    throw CheckFailure(description: "isolated OpenSSH RSA fixture failed to start")
}

private func observeRSA(address: SSHAddress, pin: SSHFingerprint, identity: SSHPrivateKeyIdentity,
                        username: String = NSUserName(), policy: SSHAuthenticationPolicy = .single) async throws -> [SSHSessionEvent] {
    let (events, observed) = AsyncStream<SSHSessionEvent>.makeStream(bufferingPolicy: .bufferingNewest(16))
    let session = DirectSSHSession { event in
        observed.yield(event)
        if case .closed = event { observed.finish() }
    }
    let timeout = Task {
        try? await Task.sleep(for: .seconds(5))
        if !Task.isCancelled { session.disconnect(); observed.finish() }
    }
    defer { timeout.cancel(); session.disconnect() }
    let profile = try LocalServerProfile(name: "RSA fixture", address: address, username: username, authentication: .publicKey)
    session.start(route: [.init(profile: profile, trustedFingerprint: pin, identity: identity, authenticationPolicy: policy)])
    var result: [SSHSessionEvent] = []
    for await event in events {
        result.append(event)
        if event == .shellReady { session.disconnect() }
    }
    return result
}

@discardableResult
private func rsaExec(_ executable: String, _ arguments: [String]) throws -> String {
    let process = Process()
    process.executableURL = URL(fileURLWithPath: executable)
    process.arguments = arguments
    process.standardInput = FileHandle.nullDevice
    let output = Pipe()
    process.standardOutput = output
    try process.run()
    let bytes = output.fileHandleForReading.readDataToEndOfFile()
    process.waitUntilExit()
    try require(process.terminationStatus == 0, "RSA fixture command failed")
    return String(decoding: bytes, as: UTF8.self)
}
