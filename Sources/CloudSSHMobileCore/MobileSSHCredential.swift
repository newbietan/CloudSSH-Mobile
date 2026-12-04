import CryptoKit
import Foundation

public struct MobileSSHEnvelope: Decodable, Sendable {
    let version: Int
    let senderKey: String
    let iv: String
    let ciphertext: String
}

public struct MobileSSHCredential: Sendable, CustomStringConvertible {
    public struct Hop: Sendable, CustomStringConvertible {
        public let serverID: Int?
        public let profile: LocalServerProfile
        public let password: String?
        public let fingerprint: SSHFingerprint
        public let privateKey: String?
        public let certificate: String?
        public let tunnel: SSHTunnelEndpoint?
        public var description: String { "MobileSSHCredential.Hop(<redacted>)" }
    }

    public let jumpHosts: [Hop]
    public let target: Hop
    public var route: [Hop] { jumpHosts + [target] }
    public var profile: LocalServerProfile { target.profile }
    public var password: String? { target.password }
    public var fingerprint: SSHFingerprint { target.fingerprint }
    public var description: String { "MobileSSHCredential(<redacted>)" }
}

public struct MobileSSHHostProbe: Sendable, CustomStringConvertible {
    public let address: SSHAddress
    public let expectedFingerprint: SSHFingerprint?
    public let preceding: [MobileSSHCredential.Hop]
    public let tunnel: SSHTunnelEndpoint?
    public var description: String { "MobileSSHHostProbe(<redacted>)" }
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
    private static let routePlaintextLimit = 160 * 1024
    static let routeResponseLimit = (routePlaintextLimit + 16) * 4 / 3 + 1024
    private let key: ConnectionKey
    public init() { key = ConnectionKey() }
    package init(rawRepresentation: Data) throws { key = try ConnectionKey(raw: rawRepresentation) }
    public var publicKey: String { key.publicKey }

    public func openSSHCA(_ envelope: MobileSSHCAEnvelope, session: MobileDeviceSession, server: CloudServer,
                          nowMS: Int64) throws -> MobileSSHCredential {
        try openSSHCA(envelope, instance: session.instance, account: session.accountID, device: session.deviceID,
                      server: server, nowMS: nowMS)
    }

    package func openSSHCA(_ envelope: MobileSSHCAEnvelope, instance: CloudSSHInstanceOrigin, account: String,
                           device: String, server: CloudServer, nowMS: Int64) throws -> MobileSSHCredential {
        guard server.sshCaStatus == .ready, server.connectionStatus == .ready,
              MobileBase64.decode(account, length: 16) != nil, MobileBase64.decode(device, length: 16) != nil,
              nowMS >= 0, nowMS < envelope.expiresAtMS, envelope.expiresAtMS <= MobileDeviceChallenge.maximumSafeMilliseconds,
              envelope.expiresAtMS - nowMS <= 45_000 else { throw MobileCloudError.invalidResponse }
        do {
            let context = ["cloudssh-mobile-ssh-ca-v1", instance.value, account, device,
                           String(server.id), server.revision, envelope.nonce, String(envelope.expiresAtMS)]
            let signed = try key.decode(SignedRoute.self, envelope.box, nonce: envelope.nonce, context: context,
                                        limit: Self.routePlaintextLimit)
            let ids = signed.preceding.compactMap(\.id) + [signed.target.id]
            guard signed.target.id == server.id, signed.target.host == server.host, signed.target.port == server.port,
                  ids.count == signed.preceding.count + 1, Set(ids).count == ids.count,
                  ids.allSatisfy({ (1...9_007_199_254_740_991).contains($0) }),
                  signed.preceding.last?.id == server.jumpServerID,
                  signed.tunnel?.host == server.tunnelHost,
                  signed.tunnel == nil || signed.preceding.isEmpty else { throw MobileCloudError.invalidResponse }
            let jumps = try makeJumps(signed.preceding)
            let target = try signed.target.hop(name: server.name, jump: jumps.last?.profile.id, tunnel: signed.tunnel)
            return MobileSSHCredential(jumpHosts: jumps, target: target)
        } catch { throw MobileCloudError.invalidResponse }
    }

    public func openHostProbe(_ envelope: MobileSSHHostProbeEnvelope, session: MobileDeviceSession, server: CloudServer,
                              nowMS: Int64) throws -> MobileSSHHostProbe {
        try openHostProbe(envelope, instance: session.instance, account: session.accountID, device: session.deviceID,
                          server: server, nowMS: nowMS)
    }

    package func openHostProbe(_ envelope: MobileSSHHostProbeEnvelope, instance: CloudSSHInstanceOrigin, account: String,
                               device: String, server: CloudServer, nowMS: Int64) throws -> MobileSSHHostProbe {
        guard server.canInspectSavedHost, MobileBase64.decode(account, length: 16) != nil,
              MobileBase64.decode(device, length: 16) != nil,
              nowMS >= 0, nowMS < envelope.expiresAtMS,
              envelope.expiresAtMS <= MobileDeviceChallenge.maximumSafeMilliseconds,
              envelope.expiresAtMS - nowMS <= 45_000 else { throw MobileCloudError.invalidResponse }
        do {
            let context = ["cloudssh-mobile-ssh-host-probe-v1", instance.value, account, device,
                           String(server.id), server.revision, envelope.nonce, String(envelope.expiresAtMS)]
            let probe = try key.decode(HostProbe.self, envelope.box, nonce: envelope.nonce, context: context,
                                       limit: Self.routePlaintextLimit)
            let ids = probe.preceding.compactMap(\.id) + [probe.target.id]
            let observesTarget = probe.target.id == server.id
            guard probe.preceding.count <= LocalServerProfile.maximumJumpHosts,
                  ids.count == probe.preceding.count + 1, Set(ids).count == ids.count,
                  ids.allSatisfy({ (1...9_007_199_254_740_991).contains($0) }),
                  probe.preceding.allSatisfy({ $0.id != server.id }),
                  observesTarget || (server.connectionStatus == .hostUnverified && server.jumpServerID != nil),
                  !observesTarget || (probe.target.host == server.host && probe.target.port == server.port),
                  (probe.target.expectedFingerprint != nil) == (server.connectionStatus == .ready),
                  probe.tunnel?.host == server.tunnelHost,
                  probe.tunnel == nil || (observesTarget && probe.preceding.isEmpty),
                  (server.jumpServerID != nil || probe.preceding.isEmpty),
                  observesTarget || !probe.preceding.contains(where: { $0.id == server.jumpServerID }),
                  !observesTarget || probe.preceding.last?.id == server.jumpServerID else { throw MobileCloudError.invalidResponse }
            return try .init(address: SSHAddress(host: probe.target.host, port: String(probe.target.port)),
                             expectedFingerprint: probe.target.expectedFingerprint.map(SSHFingerprint.init),
                             preceding: makeJumps(probe.preceding), tunnel: probe.tunnel)
        } catch { throw MobileCloudError.invalidResponse }
    }

    public func open(
        _ box: MobileSSHEnvelope, accountId: String, server: CloudServer,
        challenge: MobileDeviceChallenge, nowMS: Int64
    ) throws -> MobileSSHCredential {
        guard challenge.operation == .sshConnect, challenge.isLive(nowMS: nowMS),
              MobileBase64.decode(accountId, length: 16) != nil else { throw MobileCloudError.invalidResponse }
        let context = [challenge.instance.value, accountId, challenge.deviceID, String(server.id),
                       server.revision, challenge.nonce, String(challenge.expiresAtMS)]
        do {
            if server.tunnelStatus != nil {
                guard server.connectionStatus == .ready, let host = server.tunnelHost else { throw MobileCloudError.invalidResponse }
                let tunnel = try key.decode(Tunnel.self, box, nonce: challenge.nonce,
                    context: ["cloudssh-mobile-ssh-tunnel-v3"] + context + [host], limit: Self.routePlaintextLimit)
                guard tunnel.login.id == server.id, tunnel.login.matches(server), tunnel.tunnel.host == host else {
                    throw MobileCloudError.invalidResponse
                }
                return MobileSSHCredential(jumpHosts: [], target: try tunnel.login.hop(name: server.name, jump: nil, tunnel: tunnel.tunnel))
            }
            if let routeStatus = server.routeStatus {
                guard routeStatus == .ready else { throw MobileCloudError.invalidResponse }
                let box = try key.decode(Route.self, box, nonce: challenge.nonce, context: ["cloudssh-mobile-ssh-route-v2"] + context,
                                         limit: Self.routePlaintextLimit)
                return try route(box.route, for: server)
            }
            let wire = try key.decode(Login.self, box, nonce: challenge.nonce, context: ["cloudssh-mobile-ssh-v1"] + context,
                                      limit: 24 * 1024)
            guard wire.matches(server), wire.id == nil, wire.authMethod != .publicKey else { throw MobileCloudError.invalidResponse }
            return MobileSSHCredential(jumpHosts: [], target: try wire.hop(name: server.name, jump: nil))
        } catch { throw MobileCloudError.invalidResponse }
    }

    private func route(_ logins: [Login], for server: CloudServer) throws -> MobileSSHCredential {
        let ids = logins.compactMap(\.id)
        guard let target = logins.last, target.id == server.id, target.matches(server),
              (1...LocalServerProfile.maximumJumpHosts + 1).contains(logins.count),
              logins.count > 1 || target.authMethod == .publicKey,
              ids.count == logins.count, Set(ids).count == ids.count,
              ids.allSatisfy({ $0 > 0 && $0 <= 9_007_199_254_740_991 }) else {
            throw MobileCloudError.invalidResponse
        }
        let jumps = try makeJumps(logins.dropLast())
        return MobileSSHCredential(jumpHosts: jumps, target: try target.hop(name: server.name, jump: jumps.last?.profile.id))
    }

    private func makeJumps(_ logins: some Sequence<Login>) throws -> [MobileSSHCredential.Hop] {
        var hops: [MobileSSHCredential.Hop] = []
        for login in logins {
            hops.append(try login.hop(name: String(login.host.prefix(120)), jump: hops.last?.profile.id))
        }
        return hops
    }

    private struct SignedRoute: Decodable {
        let preceding: [Login]
        let target: Target
        let tunnel: SSHTunnelEndpoint?

        init(from decoder: any Decoder) throws {
            let fields = try strictFields(decoder, permitting: ["route", "tunnel"])
            var route = try fields.nestedUnkeyedContainer(forKey: Field("route"))
            guard let count = route.count, (1...LocalServerProfile.maximumJumpHosts + 1).contains(count) else {
                throw MobileCloudError.invalidResponse
            }
            var preceding: [Login] = []
            for _ in 1..<count {
                preceding.append(try route.decode(PrecedingLogin.self).login)
            }
            self.preceding = preceding
            target = try route.decode(Target.self)
            tunnel = try fields.decodeIfPresent(TunnelCarrier.self, forKey: Field("tunnel"))?.endpoint
        }

        struct Target: Decodable {
            let id: Int
            let host, username, expectedFingerprint: String
            let port: Int
            let certificate: String

            init(from decoder: any Decoder) throws {
                let fields = try strictFields(decoder,
                    permitting: ["id", "host", "port", "username", "authMethod", "expectedFingerprint", "certificate"])
                guard try fields.decode(String.self, forKey: Field("authMethod")) == "cloudflare-ca" else {
                    throw MobileCloudError.invalidResponse
                }
                id = try fields.decode(Int.self, forKey: Field("id"))
                host = try fields.decode(String.self, forKey: Field("host"))
                port = try fields.decode(Int.self, forKey: Field("port"))
                username = try fields.decode(String.self, forKey: Field("username"))
                expectedFingerprint = try fields.decode(String.self, forKey: Field("expectedFingerprint"))
                certificate = try fields.decode(String.self, forKey: Field("certificate"))
                guard (1...32 * 1024).contains(certificate.utf8.count) else { throw MobileCloudError.invalidResponse }
            }

            func hop(name: String, jump: UUID?, tunnel: SSHTunnelEndpoint?) throws -> MobileSSHCredential.Hop {
                let address = try SSHAddress(host: host, port: String(port))
                let profile = try LocalServerProfile(name: name, address: address, username: username, authentication: .publicKey,
                                                     jumpServerID: jump)
                return .init(serverID: id, profile: profile, password: nil, fingerprint: try SSHFingerprint(expectedFingerprint),
                             privateKey: nil, certificate: certificate, tunnel: tunnel)
            }
        }
    }

    private struct HostProbe: Decodable {
        let target: Target
        let preceding: [Login]
        let tunnel: SSHTunnelEndpoint?

        init(from decoder: any Decoder) throws {
            let fields = try strictFields(decoder, permitting: ["target", "preceding", "tunnel"])
            target = try fields.decode(Target.self, forKey: Field("target"))
            preceding = try fields.decode([PrecedingLogin].self, forKey: Field("preceding")).map(\.login)
            tunnel = try fields.decodeIfPresent(TunnelCarrier.self, forKey: Field("tunnel"))?.endpoint
        }

        struct Target: Decodable {
            let id: Int
            let host: String
            let port: Int
            let expectedFingerprint: String?

            init(from decoder: any Decoder) throws {
                let fields = try strictFields(decoder, permitting: ["id", "host", "port", "expectedFingerprint"])
                id = try fields.decode(Int.self, forKey: Field("id"))
                host = try fields.decode(String.self, forKey: Field("host"))
                port = try fields.decode(Int.self, forKey: Field("port"))
                expectedFingerprint = try fields.decode(String?.self, forKey: Field("expectedFingerprint"))
            }
        }

    }

    private struct PrecedingLogin: Decodable {
        let login: Login

        init(from decoder: any Decoder) throws {
            _ = try strictFields(decoder, permitting: ["id", "host", "port", "username", "authMethod", "expectedFingerprint",
                                                       "password", "privateKey", "certificate"])
            login = try Login(from: decoder)
        }
    }

    private struct TunnelCarrier: Decodable {
        let endpoint: SSHTunnelEndpoint

        init(from decoder: any Decoder) throws {
            let fields = try strictFields(decoder, permitting: ["host", "access"])
            if fields.contains(Field("access")) {
                let access = try fields.superDecoder(forKey: Field("access"))
                _ = try strictFields(access, permitting: ["clientId", "clientSecret"])
            }
            endpoint = try SSHTunnelEndpoint(from: decoder)
        }
    }

    private static func strictFields(_ decoder: any Decoder, permitting names: [String]) throws -> KeyedDecodingContainer<Field> {
        let fields = try decoder.container(keyedBy: Field.self)
        guard fields.allKeys.allSatisfy({ names.contains($0.stringValue) }) else { throw MobileCloudError.invalidResponse }
        return fields
    }

    private struct Field: CodingKey {
        let stringValue: String
        var intValue: Int? { nil }
        init(_ value: String) { stringValue = value }
        init(stringValue: String) { self.init(stringValue) }
        init?(intValue: Int) { return nil }
    }

    private struct Route: Decodable { let route: [Login] }
    private struct Tunnel: Decodable {
        let login: Login
        let tunnel: SSHTunnelEndpoint
    }

    private struct Login: Decodable {
        let id: Int?
        let host, username, expectedFingerprint: String
        let port: Int
        let authMethod: LocalSSHAuthentication
        let password: String?
        let privateKey: String?
        let certificate: String?

        func matches(_ server: CloudServer) -> Bool {
            host == server.host && port == server.port && authMethod.rawValue == server.authMethod
        }

        func hop(name: String, jump: UUID?, tunnel: SSHTunnelEndpoint? = nil) throws -> MobileSSHCredential.Hop {
            switch authMethod {
            case .keyboardInteractive:
                throw MobileCloudError.invalidResponse
            case .none:
                guard password == nil, privateKey == nil, certificate == nil else { throw MobileCloudError.invalidResponse }
            case .password:
                guard let password, password.utf8.count <= 16 * 1024, privateKey == nil, certificate == nil else {
                    throw MobileCloudError.invalidResponse
                }
            case .publicKey:
                guard password == nil, let privateKey, (1...32 * 1024).contains(privateKey.utf8.count),
                      certificate.map({ (1...32 * 1024).contains($0.utf8.count) }) ?? true else {
                    throw MobileCloudError.invalidResponse
                }
            }
            let profile = try LocalServerProfile(name: name, address: SSHAddress(host: host, port: String(port)),
                                                 username: username, authentication: authMethod, jumpServerID: jump)
            return .init(serverID: id, profile: profile, password: password, fingerprint: try SSHFingerprint(expectedFingerprint),
                         privateKey: privateKey, certificate: certificate, tunnel: tunnel)
        }
    }
}

/// Kept separate from desktop tickets and SSH grants. A native RDP consumer must compare
/// expectedFingerprint to the TLS leaf before using the Windows credentials in CredSSP.
public struct MobileRDPCredentials: Decodable, Sendable, CustomStringConvertible {
    public struct Login: Decodable, Sendable, CustomStringConvertible {
        public let username, domain, password: String
        public var description: String { "MobileRDPLogin(<redacted>)" }

        var isValid: Bool {
            !username.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && username.utf16.count <= 128 &&
            domain.utf16.count <= 128 && (1...1024).contains(password.utf8.count) &&
            [username, domain, password].allSatisfy { value in !value.utf8.contains { $0 == 0 || $0 == 10 || $0 == 13 } }
        }
    }
    public struct TunnelAccess: Decodable, Sendable, CustomStringConvertible {
        public let clientID, clientSecret: String
        public var description: String { "MobileRDPTunnelAccess(<redacted>)" }

        private enum CodingKeys: String, CodingKey { case clientID = "clientId", clientSecret }

        var isValid: Bool {
            (1...256).contains(clientID.utf8.count) && (1...512).contains(clientSecret.utf8.count) &&
            [clientID, clientSecret].allSatisfy { value in value.utf8.allSatisfy { (33...126).contains($0) } }
        }
    }
    public let route: CloudWindowsServer.Route
    public let host: String
    public let port: Int?
    public let expectedFingerprint: String
    public let login: Login
    public let tunnelAccess: TunnelAccess?
    public var description: String { "MobileRDPCredentials(<redacted>)" }

    private enum CodingKeys: CodingKey { case route, host, port, expectedFingerprint, login, tunnelAccess }

    public init(from decoder: any Decoder) throws {
        let fields = try decoder.container(keyedBy: CodingKeys.self)
        route = try fields.decodeIfPresent(CloudWindowsServer.Route.self, forKey: .route) ?? .direct
        host = try fields.decode(String.self, forKey: .host)
        port = try fields.decodeIfPresent(Int.self, forKey: .port)
        expectedFingerprint = try fields.decode(String.self, forKey: .expectedFingerprint)
        login = try fields.decode(Login.self, forKey: .login)
        tunnelAccess = try fields.decodeIfPresent(TunnelAccess.self, forKey: .tunnelAccess)
    }
}

public struct MobileRDPRecipient {
    private static let tunnelPlaintextLimit = 12 * 1024
    static let tunnelResponseLimit = (tunnelPlaintextLimit + 16) * 4 / 3 + 1024
    private let key: ConnectionKey
    public init() { key = ConnectionKey() }
    package init(rawRepresentation: Data) throws { key = try ConnectionKey(raw: rawRepresentation) }
    public var publicKey: String { key.publicKey }

    public func openTunnelProbe(_ envelope: MobileRDPTunnelProbeEnvelope, session: MobileDeviceSession,
                                server: CloudWindowsServer, nowMS: Int64) throws -> MobileRDPTunnelProbeTarget {
        try openTunnelProbe(envelope, instance: session.instance, account: session.accountID, device: session.deviceID,
                            server: server, nowMS: nowMS)
    }

    package func openTunnelProbe(_ envelope: MobileRDPTunnelProbeEnvelope, instance: CloudSSHInstanceOrigin,
                                 account: String, device: String, server: CloudWindowsServer,
                                 nowMS: Int64) throws -> MobileRDPTunnelProbeTarget {
        guard server.supportsNativeTunnel, MobileWindowsProfileContract.validServer(server), let hasAccess = server.hasAccessToken,
              MobileBase64.decode(account, length: 16) != nil, MobileBase64.decode(device, length: 16) != nil,
              nowMS >= 0, nowMS < envelope.expiresAtMS, envelope.expiresAtMS <= MobileDeviceChallenge.maximumSafeMilliseconds,
              envelope.expiresAtMS - nowMS <= 45_000 else { throw MobileCloudError.invalidResponse }
        do {
            let context = ["cloudssh-mobile-rdp-tunnel-probe-v1", instance.value, account, device, server.id, String(server.revision),
                           "tunnel", server.host, envelope.nonce, String(envelope.expiresAtMS)]
            let target = try key.decode(MobileRDPTunnelProbeTarget.self, envelope.box, nonce: envelope.nonce, context: context,
                                        limit: MobileRDPTunnelProbeEnvelope.plaintextLimit)
            guard target.host == server.host, hasAccess == (target.tunnelAccess != nil),
                  target.tunnelAccess?.isValid ?? true else { throw MobileCloudError.invalidResponse }
            return target
        } catch { throw MobileCloudError.invalidResponse }
    }

    public func open(_ envelope: MobileRDPEnvelope, session: MobileDeviceSession,
                     server: CloudWindowsServer, nowMS: Int64) throws -> MobileRDPCredentials {
        try open(envelope, instance: session.instance, account: session.accountID, device: session.deviceID, server: server, nowMS: nowMS)
    }

    package func open(_ envelope: MobileRDPEnvelope, instance: CloudSSHInstanceOrigin, account: String, device: String,
                      server: CloudWindowsServer, nowMS: Int64) throws -> MobileRDPCredentials {
        guard server.supportsNativeConnection, server.hasLogin, UUID(uuidString: server.id) != nil,
              (1...9_007_199_254_740_991).contains(server.revision),
              MobileBase64.decode(account, length: 16) != nil, MobileBase64.decode(device, length: 16) != nil,
              nowMS >= 0, nowMS < envelope.expiresAtMS,
              envelope.expiresAtMS <= MobileDeviceChallenge.maximumSafeMilliseconds, envelope.expiresAtMS - nowMS <= 60_000,
              let pin = server.verifiedFingerprint else {
            throw MobileCloudError.invalidResponse
        }
        do {
            let target = [instance.value, account, device, server.id, String(server.revision)]
            let expiry = [envelope.nonce, String(envelope.expiresAtMS)]
            let tunnel = server.route == .tunnel
            let context = tunnel
                ? ["cloudssh-mobile-rdp-tunnel-v2"] + target + ["tunnel", server.host, pin] + expiry
                : ["cloudssh-mobile-rdp-v1"] + target + expiry
            let result = try key.decode(MobileRDPCredentials.self, envelope.box, nonce: envelope.nonce, context: context,
                                        limit: tunnel ? Self.tunnelPlaintextLimit : 8 * 1024)
            guard result.route == server.route, result.host == server.host, result.expectedFingerprint == pin, result.login.isValid else {
                throw MobileCloudError.invalidResponse
            }
            if tunnel {
                guard result.port == nil, let hasAccessToken = server.hasAccessToken,
                      hasAccessToken == (result.tunnelAccess != nil), result.tunnelAccess?.isValid ?? true else {
                    throw MobileCloudError.invalidResponse
                }
            } else {
                guard let port = result.port, port == server.port, (1...65535).contains(port), result.tunnelAccess == nil else {
                    throw MobileCloudError.invalidResponse
                }
            }
            return result
        } catch { throw MobileCloudError.invalidResponse }
    }

    public func openPeer(_ envelope: MobileRDPPeerEnvelope, session: MobileDeviceSession,
                         server: CloudWindowsServer, nowMS: Int64) throws -> MobileRDPPeerCredentials {
        try openPeer(envelope, instance: session.instance, account: session.accountID, device: session.deviceID,
                     server: server, nowMS: nowMS)
    }

    package func openPeer(_ envelope: MobileRDPPeerEnvelope, instance: CloudSSHInstanceOrigin, account: String, device: String,
                          server: CloudWindowsServer, nowMS: Int64) throws -> MobileRDPPeerCredentials {
        guard server.supportsNativeConnector, server.hasLogin, UUID(uuidString: server.id) != nil,
              server.id == server.id.lowercased(), (1...9_007_199_254_740_991).contains(server.revision),
              let pin = server.verifiedFingerprint, envelope.revision == server.revision,
              MobileBase64.decode(account, length: 16) != nil, MobileBase64.decode(device, length: 16) != nil,
              envelope.ticket.utf8.count == 64,
              envelope.ticket.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }),
              nowMS >= 0, nowMS < envelope.expiresAtMS,
              envelope.expiresAtMS <= MobileDeviceChallenge.maximumSafeMilliseconds, envelope.expiresAtMS - nowMS <= 45_000 else {
            throw MobileCloudError.invalidResponse
        }
        do {
            let context = ["cloudssh-mobile-rdp-peer-v1", instance.value, account, device, server.id, String(server.revision),
                           "connector", pin, envelope.ticket, envelope.nonce, String(envelope.expiresAtMS)]
            let contents = try key.decode(PeerLogin.self, envelope.box, nonce: envelope.nonce, context: context,
                                          limit: MobileRDPPeerEnvelope.plaintextLimit)
            guard contents.route == .connector, contents.expectedFingerprint == pin, contents.login.isValid else {
                throw MobileCloudError.invalidResponse
            }
            return MobileRDPPeerCredentials(ticket: envelope.ticket, expectedFingerprint: pin, login: contents.login)
        } catch { throw MobileCloudError.invalidResponse }
    }

    private struct PeerLogin: Decodable {
        let route: CloudWindowsServer.Route
        let expectedFingerprint: String
        let login: MobileRDPCredentials.Login
    }
}
