import CloudSSHDirectSSH
import Foundation
import Security

struct SSHTunnelTLSFixture {
    let port: Int
    let certificate: Data
    let redirected: URL
    private let process: Process

    static func start(sshPort: Int, in folder: URL) async throws -> Self {
        let config = folder.appendingPathComponent("wss-tls.cnf")
        try """
        [req]
        distinguished_name=subject
        prompt=no
        x509_extensions=server
        [subject]
        CN=127.0.0.1
        [server]
        basicConstraints=critical,CA:TRUE
        keyUsage=critical,keyCertSign,digitalSignature,keyEncipherment
        extendedKeyUsage=serverAuth
        subjectAltName=IP:127.0.0.1
        """.write(to: config, atomically: true, encoding: .utf8)
        let key = folder.appendingPathComponent("wss-tls.key")
        let pem = folder.appendingPathComponent("wss-tls.pem")
        let der = folder.appendingPathComponent("wss-tls.der")
        try openssl("req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-config", config.path,
                    "-keyout", key.path, "-out", pem.path)
        try openssl("x509", "-in", pem.path, "-outform", "DER", "-out", der.path)
        let ready = folder.appendingPathComponent("wss-fixture-port")
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/env")
        process.arguments = ["node", "Tools/SSHTunnelInterop/fixture.cjs", String(sshPort), key.path, pem.path, ready.path]
        try process.run()
        for _ in 0..<60 where process.isRunning {
            if let value = try? String(contentsOf: ready, encoding: .utf8), let port = Int(value) {
                return Self(port: port, certificate: try Data(contentsOf: der),
                            redirected: URL(fileURLWithPath: ready.path + "-redirected"), process: process)
            }
            try await Task.sleep(for: .milliseconds(50))
        }
        if process.isRunning { process.terminate() }
        throw CheckFailure(description: "local TLS carrier fixture did not start")
    }

    func stop() { if process.isRunning { process.terminate() } }

    func carrier(redirect: Bool = false, trustFixture: Bool = true) -> SSHCarrierPeer.Factory {
        let port = port
        let certificate = certificate
        return { initial in
            var request = initial
            request.url = URL(string: "wss://127.0.0.1:\(port)/" + (redirect ? "redirect" : ""))
            return SSHCarrierPeer.webSocket(request, authenticateFixture: { challenge in
                guard trustFixture, challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
                      let trust = challenge.protectionSpace.serverTrust, challenge.protectionSpace.host == "127.0.0.1",
                      let anchor = SecCertificateCreateWithData(nil, certificate as CFData),
                      SecTrustSetAnchorCertificates(trust, [anchor] as CFArray) == errSecSuccess,
                      SecTrustSetAnchorCertificatesOnly(trust, true) == errSecSuccess,
                      SecTrustEvaluateWithError(trust, nil) else { return nil }
                return URLCredential(trust: trust)
            })
        }
    }

    private static func openssl(_ args: String...) throws {
        let command = Process()
        command.executableURL = URL(fileURLWithPath: "/usr/bin/openssl")
        command.arguments = args
        command.standardOutput = FileHandle.nullDevice
        command.standardError = FileHandle.nullDevice
        try command.run()
        command.waitUntilExit()
        try require(command.terminationStatus == 0, "local TLS certificate generation")
    }
}
