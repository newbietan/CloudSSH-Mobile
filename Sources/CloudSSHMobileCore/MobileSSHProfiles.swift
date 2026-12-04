import Foundation

public enum CloudSSHProfileTransport: String, CaseIterable, Codable, Hashable, Sendable { case direct, jump, tunnel }

public enum CloudSSHTunnelAccessChange: Sendable, CustomStringConvertible {
    case keep, clear, replace(clientID: String, clientSecret: String)
    public var description: String { "CloudSSHTunnelAccessChange(<redacted>)" }
}

public enum CloudSSHProfileRoute: Sendable, CustomStringConvertible {
    case direct
    case jump(serverID: Int)
    case tunnel(host: String, access: CloudSSHTunnelAccessChange)
    public var description: String { "CloudSSHProfileRoute(<redacted>)" }
}

public struct CloudSSHProfileDetails: Decodable, Sendable {
    public let id: Int
    public let name, host, username: String
    public let port: Int
    public let tags: [String]
    public let authMethod: LocalSSHAuthentication
    public let usesCloudflareCA: Bool
    public let profileRevision: Int
    public let transport: CloudSSHProfileTransport?
    public let jumpServerID: Int?
    public let tunnelHost, accessClientID: String?
    public let hasAccessSecret: Bool?

    private enum CodingKeys: CodingKey {
        case id, name, host, username, port, tags, authMethod, profileRevision, transport
        case jumpServerID, tunnelHost, accessClientID, hasAccessSecret
    }

    public init(from decoder: any Decoder) throws {
        let fields = try decoder.container(keyedBy: CodingKeys.self)
        id = try fields.decode(Int.self, forKey: .id)
        name = try fields.decode(String.self, forKey: .name)
        host = try fields.decode(String.self, forKey: .host)
        username = try fields.decode(String.self, forKey: .username)
        port = try fields.decode(Int.self, forKey: .port)
        tags = try fields.decode([String].self, forKey: .tags)
        let method = try fields.decode(String.self, forKey: .authMethod)
        usesCloudflareCA = method == "cloudflare-ca"
        guard let decoded = usesCloudflareCA ? .publicKey : LocalSSHAuthentication(rawValue: method),
              decoded != .keyboardInteractive else { throw MobileCloudError.invalidResponse }
        authMethod = decoded
        profileRevision = try fields.decode(Int.self, forKey: .profileRevision)
        transport = try fields.decodeIfPresent(CloudSSHProfileTransport.self, forKey: .transport)
        jumpServerID = try fields.decodeIfPresent(Int.self, forKey: .jumpServerID)
        tunnelHost = try fields.decodeIfPresent(String.self, forKey: .tunnelHost)
        accessClientID = try fields.decodeIfPresent(String.self, forKey: .accessClientID)
        hasAccessSecret = try fields.decodeIfPresent(Bool.self, forKey: .hasAccessSecret)
        guard !usesCloudflareCA || transport != nil else { throw MobileCloudError.invalidResponse }
    }
}

public struct CloudSSHProfileDraft: Sendable, CustomStringConvertible {
    public let name, username: String
    public let address: SSHAddress
    public let tags: [String]
    public let authentication: LocalSSHAuthentication
    public let usesCloudflareCA: Bool
    public let route: CloudSSHProfileRoute?
    private let credential: String?
    public var description: String { "CloudSSHProfileDraft(<redacted>)" }

    public init(name: String, host: String, port: String, username: String, tags: [String],
                authentication: LocalSSHAuthentication, credential: String?, route: CloudSSHProfileRoute? = nil,
                usesCloudflareCA: Bool = false) throws {
        guard authentication != .keyboardInteractive,
              !usesCloudflareCA || (authentication == .publicKey && credential == nil && route != nil) else {
            throw LocalProfileError.invalidConfiguration
        }
        let resolvedHost: String
        let normalizedRoute: CloudSSHProfileRoute?
        switch route {
        case .tunnel(let gateway, let access):
            let canonical = gateway.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard SSHTunnelEndpoint.isValidHost(canonical) else { throw LocalProfileError.invalidConfiguration }
            if case .replace(let clientID, let clientSecret) = access {
                guard (try? SSHTunnelEndpoint.Access(clientID: clientID, clientSecret: clientSecret)) != nil else {
                    throw LocalProfileError.invalidConfiguration
                }
            }
            resolvedHost = canonical
            normalizedRoute = .tunnel(host: canonical, access: access)
        case .jump(let id):
            guard Self.validServerID(id) else { throw LocalProfileError.invalidConfiguration }
            resolvedHost = host
            normalizedRoute = route
        case .direct, nil:
            resolvedHost = host
            normalizedRoute = route
        }
        let address = try SSHAddress(host: resolvedHost, port: port)
        let profile = try LocalServerProfile(name: name, address: address, username: username, authentication: authentication)
        guard tags.count <= 10, tags.allSatisfy({
            $0.utf16.count <= 24 && $0.unicodeScalars.allSatisfy {
                !CharacterSet.controlCharacters.contains($0) && !CharacterSet.newlines.contains($0)
            }
        }), username.unicodeScalars.count <= 1_024 else {
            throw LocalProfileError.invalidConfiguration
        }
        if let credential {
            switch authentication {
            case .none, .keyboardInteractive: throw LocalProfileError.invalidConfiguration
            case .password:
                guard credential.utf8.count <= 16 * 1024 else { throw LocalProfileError.invalidConfiguration }
            case .publicKey:
                guard credential.utf8.count <= 64 * 1024,
                      !credential.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
                    throw LocalProfileError.invalidConfiguration
                }
            }
        }
        self.name = profile.name
        self.username = profile.username
        self.address = address
        self.tags = tags
        self.authentication = authentication
        self.usesCloudflareCA = usesCloudflareCA
        self.route = normalizedRoute
        self.credential = credential
    }

    fileprivate static func validServerID(_ id: Int) -> Bool { (1...9_007_199_254_740_991).contains(id) }

    package func payload(profileRevision: Int?) throws -> Data {
        if profileRevision == nil {
            if !usesCloudflareCA && authentication != .none && credential == nil { throw MobileCloudError.credentialRequired }
            if case .tunnel(_, .keep) = route { throw MobileCloudError.credentialRequired }
        }
        let encoder = JSONEncoder()
        let encoded = try encoder.encode(Body(draft: self, profileRevision: profileRevision))
        guard encoded.count <= 96 * 1024 else { throw LocalProfileError.invalidConfiguration }
        return encoded
    }

    private struct Body: Encodable {
        let draft: CloudSSHProfileDraft
        let profileRevision: Int?

        private enum CodingKeys: String, CodingKey { case name, host, port, username, tags, authMethod, credential, profileRevision, route }

        func encode(to encoder: Encoder) throws {
            var fields = encoder.container(keyedBy: CodingKeys.self)
            try fields.encode(draft.name, forKey: .name)
            try fields.encode(draft.address.host.value, forKey: .host)
            try fields.encode(draft.address.port, forKey: .port)
            try fields.encode(draft.username, forKey: .username)
            try fields.encode(draft.tags, forKey: .tags)
            try fields.encode(draft.usesCloudflareCA ? "cloudflare-ca" : draft.authentication.rawValue, forKey: .authMethod)
            try fields.encode(draft.credential, forKey: .credential)
            try fields.encodeIfPresent(profileRevision, forKey: .profileRevision)
            try fields.encodeIfPresent(draft.route.map(RouteBody.init), forKey: .route)
        }
    }

    private struct RouteBody: Encodable {
        let route: CloudSSHProfileRoute
        enum CodingKeys: String, CodingKey { case kind, jumpServerID = "jumpServerId", hostname, access }
        enum AccessKeys: String, CodingKey { case action, clientID = "clientId", clientSecret }

        func encode(to encoder: any Encoder) throws {
            var fields = encoder.container(keyedBy: CodingKeys.self)
            switch route {
            case .direct: try fields.encode("direct", forKey: .kind)
            case .jump(let id):
                try fields.encode("jump", forKey: .kind)
                try fields.encode(id, forKey: .jumpServerID)
            case .tunnel(let hostname, let access):
                try fields.encode("tunnel", forKey: .kind)
                try fields.encode(hostname, forKey: .hostname)
                var token = fields.nestedContainer(keyedBy: AccessKeys.self, forKey: .access)
                switch access {
                case .keep: try token.encode("keep", forKey: .action)
                case .clear: try token.encode("clear", forKey: .action)
                case .replace(let clientID, let clientSecret):
                    try token.encode("replace", forKey: .action)
                    try token.encode(clientID, forKey: .clientID)
                    try token.encode(clientSecret, forKey: .clientSecret)
                }
            }
        }
    }
}

extension CloudMobileAPI {
    public func readSSHProfile(device: MobileDeviceIdentity, server: CloudServer) async throws -> CloudSSHProfileDetails {
        let useRoutes = server.profileRouteEditable == true || server.profileSSHCAEditable == true
        guard (useRoutes || server.profileEditable == true), CloudSSHProfileDraft.validServerID(server.id) else {
            throw MobileCloudError.unsupportedServer
        }
        let collection = Self.sshProfileCollection(useRoutes)
        let result: CloudSSHProfileDetails = try await request("\(collection)/\(server.id)", method: "GET", device: device,
                                                               body: nil, limit: 16 * 1024)
        guard result.id == server.id, (1...9_007_199_254_740_991).contains(result.profileRevision),
              (1...65_535).contains(result.port), result.host.utf8.count <= 255, result.name.utf8.count <= 640,
              result.username.utf8.count <= 4_096, result.tags.count <= 10,
              (!result.usesCloudflareCA || server.profileSSHCAEditable == true),
              !useRoutes || Self.validSSHProfileRoute(result) else {
            throw MobileCloudError.invalidResponse
        }
        return result
    }

    @discardableResult
    public func createSSHProfile(device: MobileDeviceIdentity, draft: CloudSSHProfileDraft) async throws -> Int {
        let result: CreateReply = try await request(Self.sshProfileCollection(draft.route != nil), method: "POST", device: device,
                                                      body: draft.payload(profileRevision: nil), limit: 4096)
        guard (1...9_007_199_254_740_991).contains(result.id) else { throw MobileCloudError.invalidResponse }
        return result.id
    }

    public func updateSSHProfile(device: MobileDeviceIdentity, previous: CloudSSHProfileDetails, draft: CloudSSHProfileDraft) async throws {
        let collection = Self.sshProfileCollection(draft.route != nil)
        let _: EmptyReply = try await request("\(collection)/\(previous.id)", method: "PUT", device: device,
            body: draft.payload(profileRevision: previous.profileRevision), limit: 4096)
    }

    public func deleteSSHProfile(device: MobileDeviceIdentity, server: CloudServer) async throws {
        guard let profileRevision = server.profileRevision, (1...9_007_199_254_740_991).contains(profileRevision),
              (1...9_007_199_254_740_991).contains(server.id) else { throw MobileCloudError.unsupportedServer }
        let deleted: DeleteReply = try await request("data/ssh-profiles/\(server.id)", method: "DELETE", device: device,
            body: JSONEncoder().encode(Revision(profileRevision: profileRevision)), limit: 4096)
        guard deleted.success else { throw MobileCloudError.invalidResponse }
    }

    private static func sshProfileCollection(_ routes: Bool) -> String {
        routes ? "data/ssh-profiles-v2" : "data/ssh-profiles"
    }

    private static func validSSHProfileRoute(_ details: CloudSSHProfileDetails) -> Bool {
        switch details.transport {
        case .direct:
            return details.jumpServerID == nil && details.tunnelHost == nil &&
                details.accessClientID == nil && details.hasAccessSecret == nil
        case .jump:
            return details.jumpServerID.map(CloudSSHProfileDraft.validServerID) == true &&
                details.jumpServerID != details.id && details.tunnelHost == nil &&
                details.accessClientID == nil && details.hasAccessSecret == nil
        case .tunnel:
            return details.jumpServerID == nil && details.tunnelHost.map(SSHTunnelEndpoint.isValidHost) == true &&
                details.hasAccessSecret != nil && (details.accessClientID.map {
                    (1...256).contains($0.utf8.count) && $0.utf8.allSatisfy { (33...126).contains($0) }
                } ?? true)
        case nil: return false
        }
    }

    private struct Revision: Encodable { let profileRevision: Int }
    private struct CreateReply: Decodable { let id: Int }
    private struct DeleteReply: Decodable { let success: Bool }
    private struct EmptyReply: Decodable {}
}
