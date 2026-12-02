import Foundation

public enum MobileCloudError: Error, Equatable, Sendable {
    case unavailable, unauthorized, invalidResponse, network, rejected, rateLimited, pairingClosed, invalidProof
    case hostUnverified, unsupportedServer, serverChanged, busy
}

public struct CloudServer: Decodable, Identifiable, Equatable, Sendable {
    public enum Status: String, Decodable, Sendable { case ready, hostUnverified = "host_unverified", unsupported }
    public let id: Int
    public let name: String
    public let host: String
    public let port: Int
    public let authMethod: String
    public let tags: [String]
    public let os: String?
    public let status: Status
    public let revision: String
    public let editRevision: String
}

public struct CloudWindowsServer: Decodable, Identifiable, Sendable {
    public enum Route: String, Decodable, Sendable { case direct, tunnel, connector }
    public let id, name, host: String
    public let route: Route
    public let port: Int?
    public let revision: Int
    public let fingerprint: String?
    public let tags: [String]
    public let hasLogin: Bool
}

public struct CloudCommandSnippet: Decodable, Identifiable, Sendable {
    public let id: Int
    public let name, command: String
    public let category: String?
}

public struct MobileRDPEnvelope: Decodable, Sendable {
    let nonce: String
    let expiresAtMS: Int64
    let box: MobileSSHEnvelope
}

public struct MobileCloudAccount: Decodable, Sendable {
    public let accountId: String
    public let deviceId: String
    public let username: String
}

public struct CloudServerPage: Decodable, Sendable {
    public let servers: [CloudServer]
    public let nextCursor: Int?
}

public struct MobilePairingClaim: Decodable, Sendable, CustomStringConvertible {
    public let id: String
    public let confirmation: String
    public let expiresAtMS: Int64
    public var description: String { "MobilePairingClaim(<redacted>)" }
}

public struct CloudMobileAPI: Sendable {
    public let instance: CloudSSHInstanceOrigin
    public init(instance: CloudSSHInstanceOrigin) { self.instance = instance }

    public func claim(_ invite: MobilePairingInvite, signer: MobileDeviceSigner, name: String) async throws -> MobilePairingClaim {
        guard instance == invite.instance, !name.isEmpty, name.utf16.count <= 48 else { throw MobileCloudError.invalidResponse }
        let proof = try signer.sign(invite.signingInput(publicKey: signer.publicKey, deviceName: name))
        let claim: MobilePairingClaim = try await post("pair/claim", ClaimBody(code: invite.code, name: name, publicKey: signer.publicKey, proof: proof))
        let now = Int64(Date().timeIntervalSince1970 * 1000)
        guard MobileBase64.decode(claim.id, length: 16) != nil, claim.confirmation.utf8.count == 6,
              claim.confirmation.utf8.allSatisfy({ (48...57).contains($0) }),
              claim.expiresAtMS > now - 15_000, claim.expiresAtMS <= now + 200_000 else { throw MobileCloudError.invalidResponse }
        return claim
    }

    /// A pending phone can ask only for status or cancel itself; it has no account rights.
    public func approvedAccount(device: MobileDeviceIdentity) async throws -> String? {
        let answer: PairStatus = try await request("pair/status", method: "GET", device: device, body: nil, limit: 4096)
        if answer.state == "pending", answer.accountId == nil { return nil }
        guard answer.state == "approved", let account = answer.accountId,
              MobileBase64.decode(account, length: 16) != nil else { throw MobileCloudError.invalidResponse }
        return account
    }

    public func unbind(device: MobileDeviceIdentity) async throws {
        let _: Empty = try await request("device", method: "DELETE", device: device, body: nil, limit: 4096)
    }

    public func account(device: MobileDeviceIdentity) async throws -> MobileCloudAccount {
        try await request("me", method: "GET", device: device, body: nil, limit: 4096)
    }

    public func directory(device: MobileDeviceIdentity, after: Int? = nil) async throws -> CloudServerPage {
        if let after, after <= 0 { throw MobileCloudError.invalidResponse }
        let page: CloudServerPage = try await request("servers" + (after.map { "?after=\($0)" } ?? ""), method: "GET",
                                                       device: device, body: nil, limit: 128 * 1024)
        guard page.servers.count <= 40, Set(page.servers.map(\.id)).count == page.servers.count,
              page.servers.allSatisfy({ row in row.id > 0 && row.id < (after ?? Int.max) && (1...65535).contains(row.port) &&
                  MobileBase64.decode(row.revision, length: 32) != nil && MobileBase64.decode(row.editRevision, length: 32) != nil }),
              page.nextCursor.map({ $0 == page.servers.last?.id && page.servers.count == 40 }) ?? true else {
            throw MobileCloudError.invalidResponse
        }
        return page
    }

    public func editServer(device: MobileDeviceIdentity, server: CloudServer, name: String, tags: [String]) async throws {
        let body = try JSONEncoder().encode(EditBody(editRevision: server.editRevision, name: name, tags: tags))
        let _: Empty = try await request("servers/\(server.id)", method: "PUT", device: device, body: body, limit: 4096)
    }

    public func windowsDirectory(device: MobileDeviceIdentity) async throws -> [CloudWindowsServer] {
        let payload: WindowsDirectory = try await request("data/rdp", method: "GET", device: device, body: nil, limit: 128 * 1024)
        guard payload.profiles.count <= 32, Set(payload.profiles.map(\.id)).count == payload.profiles.count,
              payload.profiles.allSatisfy({ UUID(uuidString: $0.id) != nil && $0.id == $0.id.lowercased() && $0.revision > 0 &&
                  ($0.route == .direct ? $0.port.map { (1...65535).contains($0) } == true : $0.port == nil) }) else {
            throw MobileCloudError.invalidResponse
        }
        return payload.profiles
    }

    public func snippets(device: MobileDeviceIdentity) async throws -> [CloudCommandSnippet] {
        let snippets: [CloudCommandSnippet] = try await request("data/snippets", method: "GET", device: device, body: nil, limit: 2 * 1024 * 1024)
        guard snippets.count <= 100, Set(snippets.map(\.id)).count == snippets.count,
              snippets.allSatisfy({ $0.id > 0 && $0.name.utf16.count <= 50 && $0.command.utf16.count <= 2000 }) else {
            throw MobileCloudError.invalidResponse
        }
        return snippets
    }

    public func rdpConnection(device: MobileDeviceIdentity, server: CloudWindowsServer, recipientKey: String) async throws -> MobileRDPEnvelope {
        guard server.route == .direct, UUID(uuidString: server.id) != nil, server.hasLogin else { throw MobileCloudError.unsupportedServer }
        guard server.fingerprint != nil else { throw MobileCloudError.hostUnverified }
        return try await post("rdp/\(server.id)/connection", WindowsConnectBody(revision: server.revision, recipientKey: recipientKey),
                              device: device, limit: 12 * 1024)
    }

    public func connectionChallenge(device: MobileDeviceIdentity, server: CloudServer, recipientKey: String) async throws -> MobileDeviceChallenge {
        guard server.status == .ready else {
            throw server.status == .hostUnverified ? MobileCloudError.hostUnverified : MobileCloudError.unsupportedServer
        }
        let response: ChallengeReply = try await post("grants/challenge", ConnectBody(serverId: server.id, revision: server.revision,
                                                                                     recipientKey: recipientKey), device: device)
        guard response.deviceId == device.deviceID else { throw MobileCloudError.invalidResponse }
        return try MobileDeviceChallenge(instance: instance, operation: .sshConnect, deviceID: response.deviceId,
                                         nonce: response.nonce, expiresAtMS: response.expiresAtMS)
    }

    public func redeemConnection(device: MobileDeviceIdentity, nonce: String) async throws -> MobileSSHEnvelope {
        try await post("grants/redeem", RedeemBody(nonce: nonce), device: device, limit: 40 * 1024)
    }

    private func post<T: Decodable>(_ path: String, _ body: some Encodable, device: MobileDeviceIdentity? = nil,
                                    limit: Int = 4096) async throws -> T {
        try await request(path, method: "POST", device: device, body: JSONEncoder().encode(body), limit: limit)
    }

    private func request<T: Decodable>(_ path: String, method: String, device: MobileDeviceIdentity?, body: Data?,
                                       limit: Int) async throws -> T {
        let target = "/api/mobile/v1/" + path
        guard let endpoint = URL(string: instance.value + target), (device?.instance ?? instance) == instance else {
            throw MobileCloudError.invalidResponse
        }
        let configuration = URLSessionConfiguration.ephemeral
        configuration.httpShouldSetCookies = false
        configuration.httpCookieStorage = nil
        configuration.urlCredentialStorage = nil
        configuration.urlCache = nil
        configuration.requestCachePolicy = .reloadIgnoringLocalCacheData
        configuration.timeoutIntervalForRequest = 8
        configuration.timeoutIntervalForResource = 12
        let session = URLSession(configuration: configuration, delegate: RejectRedirects(), delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        var request = URLRequest(url: endpoint)
        request.httpMethod = method
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        if let body {
            request.httpBody = body
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        }
        if let device {
            request.setValue(try device.authorization(method: method, target: target, body: body ?? Data()),
                             forHTTPHeaderField: "Authorization")
        }
        do {
            let (bytes, response) = try await session.bytes(for: request)
            guard let http = response as? HTTPURLResponse, http.url == endpoint else { throw MobileCloudError.invalidResponse }
            if (300..<400).contains(http.statusCode) || (http.statusCode == 403 && http.mimeType != "application/json") {
                throw MobileCloudError.unavailable
            }
            guard http.mimeType == "application/json", http.expectedContentLength <= Int64(limit) else { throw MobileCloudError.invalidResponse }
            var data = Data()
            for try await byte in bytes {
                guard data.count < limit else { throw MobileCloudError.invalidResponse }
                data.append(byte)
            }
            if http.statusCode != 200 {
                switch (http.statusCode, (try? JSONDecoder().decode(ErrorReply.self, from: data))?.code) {
                case (401, "device_unbound"): throw MobileCloudError.unauthorized
                case (410, _): throw MobileCloudError.pairingClosed
                case (429, _): throw MobileCloudError.rateLimited
                case (403, "invalid_proof"): throw MobileCloudError.invalidProof
                case (_, "server_changed"), (_, "profile_changed"): throw MobileCloudError.serverChanged
                case (_, "host_unverified"): throw MobileCloudError.hostUnverified
                case (_, "unsupported"): throw MobileCloudError.unsupportedServer
                case (404, "mobile_api_unavailable"): throw MobileCloudError.unavailable
                case (404, _): throw MobileCloudError.serverChanged
                default: throw MobileCloudError.rejected
                }
            }
            guard let result = try? JSONDecoder().decode(T.self, from: data) else { throw MobileCloudError.invalidResponse }
            return result
        } catch let error as MobileCloudError { throw error }
        catch {
            try Task.checkCancellation()
            throw MobileCloudError.network
        }
    }

    private struct ClaimBody: Encodable { let code, name, publicKey, proof: String }
    private struct PairStatus: Decodable { let state: String; let accountId: String? }
    private struct ConnectBody: Encodable { let serverId: Int; let revision, recipientKey: String }
    private struct RedeemBody: Encodable { let nonce: String }
    private struct EditBody: Encodable { let editRevision, name: String; let tags: [String] }
    private struct WindowsDirectory: Decodable { let profiles: [CloudWindowsServer] }
    private struct WindowsConnectBody: Encodable { let revision: Int; let recipientKey: String }
    private struct ErrorReply: Decodable { let code: String }
    private struct Empty: Decodable {}
    private struct ChallengeReply: Decodable { let deviceId, nonce: String; let expiresAtMS: Int64 }
}
