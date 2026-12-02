import CryptoKit
import Foundation

public struct MobileSSHEnvelope: Decodable, Sendable {
    let version: Int
    let senderKey: String
    let iv: String
    let ciphertext: String
}

public struct MobileSSHCredential: Sendable, CustomStringConvertible {
    public let profile: LocalServerProfile
    public let password: String?
    public let fingerprint: SSHFingerprint
    public var description: String { "MobileSSHCredential(<redacted>)" }
}

private struct ConnectionKey {
    let key: P256.KeyAgreement.PrivateKey
    init() { key = P256.KeyAgreement.PrivateKey() }
    init(raw: Data) throws { key = try P256.KeyAgreement.PrivateKey(rawRepresentation: raw) }
    var publicKey: String { MobileBase64.encode(key.publicKey.x963Representation) }

    func decode<T: Decodable>(_ type: T.Type, _ box: MobileSSHEnvelope, nonce: String, context: [String], limit: Int) throws -> T {
        guard box.version == 1, box.ciphertext.utf8.count <= ((limit + 16) * 4 + 2) / 3,
              let encrypted = MobileBase64.decode(box.ciphertext, length: box.ciphertext.utf8.count * 3 / 4),
              encrypted.count > 16, let iv = MobileBase64.decode(box.iv, length: 12),
              let salt = MobileBase64.decode(nonce, length: 32), let point = MobileBase64.decode(box.senderKey, length: 65),
              let sender = try? P256.KeyAgreement.PublicKey(x963Representation: point) else { throw MobileCloudError.invalidResponse }
        let aad = Data((context + [publicKey, box.senderKey]).joined(separator: "\n").utf8)
        let secret = try key.sharedSecretFromKeyAgreement(with: sender)
        let symmetric = secret.hkdfDerivedSymmetricKey(using: SHA256.self, salt: salt, sharedInfo: aad, outputByteCount: 32)
        let sealed = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: iv), ciphertext: encrypted.dropLast(16), tag: encrypted.suffix(16))
        var plaintext = try AES.GCM.open(sealed, using: symmetric, authenticating: aad)
        defer { plaintext.resetBytes(in: 0..<plaintext.count) }
        return try JSONDecoder().decode(type, from: plaintext)
    }
}

/// One ephemeral receiving key per user-initiated connection.
public struct MobileSSHRecipient {
    private let key: ConnectionKey
    public init() { key = ConnectionKey() }
    package init(rawRepresentation: Data) throws { key = try ConnectionKey(raw: rawRepresentation) }
    public var publicKey: String { key.publicKey }

    public func open(
        _ box: MobileSSHEnvelope, accountId: String, server: CloudServer,
        challenge: MobileDeviceChallenge, nowMS: Int64
    ) throws -> MobileSSHCredential {
        guard challenge.operation == .sshConnect, challenge.isLive(nowMS: nowMS),
              MobileBase64.decode(accountId, length: 16) != nil else { throw MobileCloudError.invalidResponse }
        do {
            let wire = try key.decode(Login.self, box, nonce: challenge.nonce, context: [
                "cloudssh-mobile-ssh-v1", challenge.instance.value, accountId, challenge.deviceID, String(server.id),
                server.revision, challenge.nonce, String(challenge.expiresAtMS),
            ], limit: 24 * 1024)
            guard wire.host == server.host, wire.port == server.port,
                  wire.authMethod.rawValue == server.authMethod,
                  wire.authMethod == .password ? wire.password != nil : wire.password == nil else {
                throw MobileCloudError.invalidResponse
            }
            let address = try SSHAddress(host: wire.host, port: String(wire.port))
            let profile = try LocalServerProfile(name: server.name, address: address, username: wire.username, authentication: wire.authMethod)
            return MobileSSHCredential(profile: profile, password: wire.password, fingerprint: try SSHFingerprint(wire.expectedFingerprint))
        } catch { throw MobileCloudError.invalidResponse }
    }

    private struct Login: Decodable {
        let host, username, expectedFingerprint: String
        let port: Int
        let authMethod: LocalSSHAuthentication
        let password: String?
    }
}

/// Kept separate from desktop tickets and SSH grants. A native RDP consumer must compare
/// expectedFingerprint to the TLS leaf before using the Windows credentials in CredSSP.
public struct MobileRDPCredentials: Decodable, Sendable, CustomStringConvertible {
    public struct Login: Decodable, Sendable, CustomStringConvertible {
        public let username, domain, password: String
        public var description: String { "MobileRDPLogin(<redacted>)" }
    }
    public let host: String
    public let port: Int
    public let expectedFingerprint: String
    public let login: Login
    public var description: String { "MobileRDPCredentials(<redacted>)" }
}

public struct MobileRDPRecipient {
    private let key: ConnectionKey
    public init() { key = ConnectionKey() }
    package init(rawRepresentation: Data) throws { key = try ConnectionKey(raw: rawRepresentation) }
    public var publicKey: String { key.publicKey }

    public func open(_ envelope: MobileRDPEnvelope, session: MobileDeviceSession,
                     server: CloudWindowsServer, nowMS: Int64) throws -> MobileRDPCredentials {
        try open(envelope, instance: session.instance, account: session.accountID, device: session.deviceID, server: server, nowMS: nowMS)
    }

    package func open(_ envelope: MobileRDPEnvelope, instance: CloudSSHInstanceOrigin, account: String, device: String,
                      server: CloudWindowsServer, nowMS: Int64) throws -> MobileRDPCredentials {
        guard server.route == .direct, nowMS >= 0, nowMS < envelope.expiresAtMS,
              envelope.expiresAtMS <= MobileDeviceChallenge.maximumSafeMilliseconds, envelope.expiresAtMS - nowMS <= 60_000,
              let pin = server.fingerprint, pin.utf8.count == 64, pin.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }) else {
            throw MobileCloudError.invalidResponse
        }
        do {
            let result = try key.decode(MobileRDPCredentials.self, envelope.box, nonce: envelope.nonce, context: [
                "cloudssh-mobile-rdp-v1", instance.value, account, device, server.id, String(server.revision),
                envelope.nonce, String(envelope.expiresAtMS),
            ], limit: 8 * 1024)
            guard result.host == server.host, result.port == server.port, result.expectedFingerprint == pin,
                  !result.login.username.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
                  result.login.username.utf16.count <= 128, result.login.domain.utf16.count <= 128,
                  (1...1024).contains(result.login.password.utf8.count),
                  [result.login.username, result.login.domain, result.login.password].allSatisfy({ !$0.utf8.contains(where: { $0 == 0 || $0 == 10 || $0 == 13 }) }) else {
                throw MobileCloudError.invalidResponse
            }
            return result
        } catch { throw MobileCloudError.invalidResponse }
    }
}
