import Foundation

public enum MobileCloudError: Error, Equatable, Sendable {
    case unavailable, unauthorized, invalidResponse, network, rejected, rateLimited, pairingClosed, invalidProof
    case hostUnverified, unsupportedServer, serverChanged, busy, snippetChanged, snippetLimit, themeChanged, themeLimit
    case serverInUse, credentialRequired, mcpConfigurationChanged, mcpNotConfigured
    case memoryChanged, memoryKeyExists, accessRequired, accessUnavailable, sshCertificateUnavailable
    case rdpPeerUnavailable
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
    /// Absent on older Workers and for the original direct password/none path.
    public let routeStatus: Status?
    public let tunnelStatus: Status?
    public let tunnelHost: String?
    public let sshCaStatus: Status?
    public let revision: String
    public let editRevision: String
    public let profileRevision: Int?
    public let profileEditable: Bool?
    public let profileRouteEditable, jumpEligible: Bool?
    public let profileSSHCAEditable: Bool?
    public let jumpServerID: Int?
    public let canVerifyHost: Bool?
    public let hostProbe: Bool?
    public let lastConnectedAtMS: Int64?

    public var lastConnected: Date? { lastConnectedAtMS.flatMap(CloudSSHConnectionHistory.date) }

    public var connectionStatus: Status {
        if let sshCaStatus {
            guard status == .unsupported, (tunnelHost.map(SSHTunnelEndpoint.isValidHost) ?? true),
                  (tunnelHost == nil || jumpServerID == nil) else { return .unsupported }
            return sshCaStatus
        }
        if let tunnelStatus {
            guard status == .unsupported, routeStatus == nil, tunnelHost.map(SSHTunnelEndpoint.isValidHost) == true else { return .unsupported }
            return tunnelStatus
        }
        return routeStatus ?? status
    }
    var grantVersion: Int? { tunnelStatus != nil ? 3 : (routeStatus == nil ? nil : 2) }
    public var canVerifyDirectHost: Bool {
        tunnelStatus == nil && canVerifyHost == true && connectionStatus == .hostUnverified &&
            (1...9_007_199_254_740_991).contains(profileRevision ?? 0)
    }
    public var canInspectSavedHost: Bool { hostProbe == true && connectionStatus != .unsupported }
}

public struct CloudWindowsServer: Decodable, Identifiable, Sendable {
    public enum Route: String, Codable, Sendable { case direct, tunnel, connector }
    public let id, name, host: String
    public let route: Route
    public let port: Int?
    public let revision: Int
    public let fingerprint: String?
    public let tags: [String]
    public let hasLogin: Bool
    public let hasAccessToken: Bool?
    public let nativeTunnel: Bool?
    public let nativeConnector: Bool?
    public let nativeConnectorPreferred: Bool?
    public let nativeCertificateProbe: Bool?
    public let lastConnectedAtMS: Int64?

    public var lastConnected: Date? { lastConnectedAtMS.flatMap(CloudSSHConnectionHistory.date) }

    public var supportsNativeConnection: Bool { route == .direct || supportsNativeTunnel }
    public var supportsNativeConnector: Bool {
        if route == .connector { return nativeConnector == true && host.isEmpty && port == nil }
        return nativeConnectorPreferred == true && supportsNativeConnection
    }

    var supportsNativeTunnel: Bool {
        guard route == .tunnel, nativeTunnel == true, port == nil, host.utf8.count <= 253,
              (try? SSHHost(host).value) == host else { return false }
        let labels = host.split(separator: ".", omittingEmptySubsequences: false)
        guard labels.count > 1, let tld = labels.last, let first = tld.utf8.first else { return false }
        return (97...122).contains(first)
    }

    var verifiedFingerprint: String? {
        guard let fingerprint, fingerprint.utf8.count == 64,
              fingerprint.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }) else { return nil }
        return fingerprint
    }
}

public struct CloudCommandSnippet: Decodable, Identifiable, Sendable {
    public let id: Int
    public let name, command: String
    public let category: String?
    /// Present when the instance supports optimistic concurrency for mobile writes.
    public let revision: Int?

    fileprivate var isValid: Bool {
        (1...9_007_199_254_740_991).contains(id)
            && (1...50).contains(name.unicodeScalars.count)
            && (1...2_000).contains(command.unicodeScalars.count)
            && (category?.unicodeScalars.count ?? 0) <= 30
            && (revision.map { (1...9_007_199_254_740_991).contains($0) } ?? true)
    }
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
    public let profileManagement: Bool?
    public let shareManagement: Bool?
    public let memoryManagement: Bool?
    public let windowsProfileManagement: Bool?
    public let connectionHistory: Bool?
    public let sshDirectorySearch: Bool?
    public let mcpTerminalContext: Bool?
}

public struct CloudServerPage: Decodable, Sendable {
    public let servers: [CloudServer]
    public let nextCursor: Int?
    public let profileRouteEditing: Bool?
    public let profileSSHCAEditing: Bool?
    public let nextRecentCursor: String?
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

    public func claim(_ invite: MobilePairingInvite, signer: MobileDeviceSigner, name: String,
                      access: MobileAccessSession? = nil) async throws -> MobilePairingClaim {
        guard instance == invite.instance, !name.isEmpty, name.utf16.count <= 48,
              invite.usesManagedAccess == (access != nil) else { throw MobileCloudError.invalidResponse }
        let proof = try signer.sign(invite.signingInput(publicKey: signer.publicKey, deviceName: name))
        let claim: MobilePairingClaim = try await post("pair/claim", ClaimBody(code: invite.code, name: name,
            publicKey: signer.publicKey, proof: proof), access: access)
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
        guard page.validDirectoryRows, page.servers.allSatisfy({ $0.id < (after ?? Int.max) }), page.nextRecentCursor == nil,
              page.nextCursor.map({ $0 == page.servers.last?.id && page.servers.count == 40 }) ?? true else {
            throw MobileCloudError.invalidResponse
        }
        return page
    }

    public func editServer(device: MobileDeviceIdentity, server: CloudServer, name: String, tags: [String]) async throws {
        let body = try JSONEncoder().encode(EditBody(editRevision: server.editRevision, name: name, tags: tags))
        let _: Empty = try await request("servers/\(server.id)", method: "PUT", device: device, body: body, limit: 4096)
    }

    public func verifyDirectHost(device: MobileDeviceIdentity, server: CloudServer, fingerprint: SSHFingerprint) async throws -> CloudServer {
        guard server.id > 0, server.canVerifyDirectHost, let profileRevision = server.profileRevision else {
            throw MobileCloudError.unsupportedServer
        }
        let body = try JSONEncoder().encode(TrustBody(profileRevision: profileRevision, fingerprint: fingerprint.value))
        let verified: TrustReply = try await request("servers/\(server.id)/trust", method: "PUT", device: device, body: body, limit: 4096)
        guard MobileBase64.decode(verified.revision, length: 32) != nil else { throw MobileCloudError.invalidResponse }
        return CloudServer(id: server.id, name: server.name, host: server.host, port: server.port,
                           authMethod: server.authMethod, tags: server.tags, os: server.os,
                           status: server.routeStatus == nil ? .ready : .unsupported,
                           routeStatus: server.routeStatus == nil ? nil : .ready, tunnelStatus: nil, tunnelHost: nil, sshCaStatus: nil,
                           revision: verified.revision,
                           editRevision: server.editRevision, profileRevision: profileRevision,
                           profileEditable: server.profileEditable, profileRouteEditable: server.profileRouteEditable,
                           jumpEligible: server.jumpEligible, profileSSHCAEditable: server.profileSSHCAEditable,
                           jumpServerID: server.jumpServerID, canVerifyHost: nil,
                           hostProbe: server.hostProbe, lastConnectedAtMS: server.lastConnectedAtMS)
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
              snippets.allSatisfy(\.isValid) else {
            throw MobileCloudError.invalidResponse
        }
        return snippets
    }

    public func saveSnippet(
        device: MobileDeviceIdentity, previous: CloudCommandSnippet?, name: String, command: String, category: String
    ) async throws -> CloudCommandSnippet {
        let name = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let command = command.trimmingCharacters(in: .whitespacesAndNewlines)
        let category = category.trimmingCharacters(in: .whitespacesAndNewlines)
        guard (1...50).contains(name.unicodeScalars.count), (1...2_000).contains(command.unicodeScalars.count),
              category.unicodeScalars.count <= 30 else { throw LocalProfileError.invalidConfiguration }
        let content = SnippetBody(name: name, command: command, category: category, revision: previous?.revision)
        let body = try JSONEncoder().encode(content)
        let result: CloudCommandSnippet
        if let previous {
            guard previous.isValid, let revision = previous.revision, revision < 9_007_199_254_740_991 else {
                throw MobileCloudError.unavailable
            }
            result = try await request("data/snippets/\(previous.id)", method: "PUT", device: device, body: body, limit: 16 * 1024)
            guard result.id == previous.id, result.revision == revision + 1 else { throw MobileCloudError.invalidResponse }
        } else {
            result = try await request("data/snippets", method: "POST", device: device, body: body, limit: 16 * 1024)
            guard result.revision == 1 else { throw MobileCloudError.invalidResponse }
        }
        guard result.isValid else { throw MobileCloudError.invalidResponse }
        return result
    }

    public func deleteSnippet(device: MobileDeviceIdentity, snippet: CloudCommandSnippet) async throws {
        guard snippet.isValid, let revision = snippet.revision else { throw MobileCloudError.unavailable }
        let body = try JSONEncoder().encode(SnippetRevision(revision: revision))
        let result: SnippetDeletion = try await request("data/snippets/\(snippet.id)", method: "DELETE", device: device,
                                                       body: body, limit: 4 * 1024)
        guard result.success else { throw MobileCloudError.invalidResponse }
    }

    public func rdpConnection(device: MobileDeviceIdentity, server: CloudWindowsServer, recipientKey: String) async throws -> MobileRDPEnvelope {
        guard server.supportsNativeConnection, UUID(uuidString: server.id) != nil, server.hasLogin else {
            throw MobileCloudError.unsupportedServer
        }
        guard server.verifiedFingerprint != nil else { throw MobileCloudError.hostUnverified }
        let route: CloudWindowsServer.Route? = server.route == .tunnel ? .tunnel : nil
        let limit = route == nil ? 12 * 1024 : MobileRDPRecipient.tunnelResponseLimit
        return try await post("rdp/\(server.id)/connection", WindowsConnectBody(revision: server.revision, recipientKey: recipientKey, route: route),
                              device: device, limit: limit)
    }

    public func connectionChallenge(device: MobileDeviceIdentity, server: CloudServer, recipientKey: String) async throws -> MobileDeviceChallenge {
        guard server.connectionStatus == .ready else {
            throw server.connectionStatus == .hostUnverified ? MobileCloudError.hostUnverified : MobileCloudError.unsupportedServer
        }
        let response: ChallengeReply = try await post("grants/challenge", ConnectBody(serverId: server.id, revision: server.revision,
                                                                                     recipientKey: recipientKey,
                                                                                     routeVersion: server.grantVersion), device: device)
        guard response.deviceId == device.deviceID else { throw MobileCloudError.invalidResponse }
        return try MobileDeviceChallenge(instance: instance, operation: .sshConnect, deviceID: response.deviceId,
                                         nonce: response.nonce, expiresAtMS: response.expiresAtMS)
    }

    public func redeemConnection(device: MobileDeviceIdentity, nonce: String, server: CloudServer? = nil) async throws -> MobileSSHEnvelope {
        let limit = server?.grantVersion == nil ? 40 * 1024 : MobileSSHRecipient.routeResponseLimit
        return try await post("grants/redeem", RedeemBody(nonce: nonce), device: device, limit: limit)
    }

    private func post<T: Decodable>(_ path: String, _ body: some Encodable, device: MobileDeviceIdentity? = nil,
                                    limit: Int = 4096, access: MobileAccessSession? = nil) async throws -> T {
        try await request(path, method: "POST", device: device, body: JSONEncoder().encode(body), limit: limit, access: access)
    }

    func request<T: Decodable>(_ path: String, method: String, device: MobileDeviceIdentity?, body: Data?,
                               limit: Int, successStatus: Int = 200, requestTimeout: TimeInterval = 8,
                               access: MobileAccessSession? = nil) async throws -> T {
        let target = "/api/mobile/v1/" + path
        guard let endpoint = URL(string: instance.value + target), (device?.instance ?? instance) == instance,
              access.map({ device == nil && $0.instance == instance }) ?? true else {
            throw MobileCloudError.invalidResponse
        }
        let configuration = URLSessionConfiguration.ephemeral
        configuration.httpShouldSetCookies = false
        configuration.httpCookieStorage = nil
        configuration.urlCredentialStorage = nil
        configuration.urlCache = nil
        configuration.requestCachePolicy = .reloadIgnoringLocalCacheData
        configuration.timeoutIntervalForRequest = requestTimeout
        configuration.timeoutIntervalForResource = requestTimeout + 4
        let session = URLSession(configuration: configuration, delegate: RejectRedirects(), delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        var request = URLRequest(url: endpoint)
        request.httpMethod = method
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        if let body {
            request.httpBody = body
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        }
        let accessSession = device?.access ?? access
        if let device { request = try await device.authenticate(request, target: target, body: body ?? Data()) }
        else if let access { request.setValue("Bearer " + (try await access.bearer()), forHTTPHeaderField: "Authorization") }
        do {
            let (bytes, response) = try await session.bytes(for: request)
            guard let http = response as? HTTPURLResponse, http.url == endpoint else { throw MobileCloudError.invalidResponse }
            if let accessSession, http.statusCode == 401,
               (http.mimeType != "application/json" || http.value(forHTTPHeaderField: "WWW-Authenticate") != nil) {
                await accessSession.reject(request.value(forHTTPHeaderField: "Authorization").map { String($0.dropFirst(7)) })
                throw MobileCloudError.accessRequired
            }
            if (300..<400).contains(http.statusCode) || (http.statusCode == 403 && http.mimeType != "application/json") {
                throw MobileCloudError.unavailable
            }
            guard http.mimeType == "application/json", http.expectedContentLength <= Int64(limit) else { throw MobileCloudError.invalidResponse }
            var data = Data()
            for try await byte in bytes {
                guard data.count < limit else { throw MobileCloudError.invalidResponse }
                data.append(byte)
            }
            if http.statusCode != successStatus {
                switch (http.statusCode, (try? JSONDecoder().decode(ErrorReply.self, from: data))?.code) {
                case (401, "device_unbound"), (403, "device_unbound"): throw MobileCloudError.unauthorized
                case (401, "access_required"): throw MobileCloudError.accessRequired
                case (502, "ssh_ca_unavailable"): throw MobileCloudError.sshCertificateUnavailable
                case (410, _): throw MobileCloudError.pairingClosed
                case (429, _): throw MobileCloudError.rateLimited
                case (403, "invalid_proof"): throw MobileCloudError.invalidProof
                case (_, "server_changed"), (_, "profile_changed"), (_, "shortcuts_changed"): throw MobileCloudError.serverChanged
                case (409, "server_in_use"): throw MobileCloudError.serverInUse
                case (409, "peer_unavailable"): throw MobileCloudError.rdpPeerUnavailable
                case (400, "credential_required"): throw MobileCloudError.credentialRequired
                case (409, "snippet_changed"): throw MobileCloudError.snippetChanged
                case (409, "theme_changed"): throw MobileCloudError.themeChanged
                case (409, "theme_limit"): throw MobileCloudError.themeLimit
                case (409, "mcp_config_changed"): throw MobileCloudError.mcpConfigurationChanged
                case (404, "mcp_not_configured"): throw MobileCloudError.mcpNotConfigured
                case (403, "context_permission_required"): throw MobileCloudError.mcpNotConfigured
                case (409, "memory_revision_conflict"): throw MobileCloudError.memoryChanged
                case (409, "memory_key_exists"): throw MobileCloudError.memoryKeyExists
                case (400, "snippet_limit"): throw MobileCloudError.snippetLimit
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
    private struct ConnectBody: Encodable {
        let serverId: Int
        let revision, recipientKey: String
        let routeVersion: Int?
    }
    private struct TrustReply: Decodable { let revision: String }
    private struct TrustBody: Encodable {
        let profileRevision: Int
        let fingerprint: String
        private enum CodingKeys: CodingKey { case profileRevision, expectedFingerprint, fingerprint }

        func encode(to encoder: any Encoder) throws {
            var fields = encoder.container(keyedBy: CodingKeys.self)
            try fields.encode(profileRevision, forKey: .profileRevision)
            try fields.encodeNil(forKey: .expectedFingerprint)
            try fields.encode(fingerprint, forKey: .fingerprint)
        }
    }
    private struct RedeemBody: Encodable { let nonce: String }
    private struct EditBody: Encodable { let editRevision, name: String; let tags: [String] }
    private struct WindowsDirectory: Decodable { let profiles: [CloudWindowsServer] }
    private struct WindowsConnectBody: Encodable {
        let revision: Int
        let recipientKey: String
        let route: CloudWindowsServer.Route?
    }
    private struct SnippetBody: Encodable { let name, command, category: String; let revision: Int? }
    private struct SnippetRevision: Encodable { let revision: Int }
    private struct SnippetDeletion: Decodable { let success: Bool }
    private struct ErrorReply: Decodable { let code: String }
    private struct Empty: Decodable {}
    private struct ChallengeReply: Decodable { let deviceId, nonce: String; let expiresAtMS: Int64 }
}
