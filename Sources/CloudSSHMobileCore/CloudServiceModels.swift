import Foundation

public struct CloudMCPConfiguration: Decodable, Sendable {
    public struct Grant: Decodable, Identifiable, Sendable {
        public enum Scope: String, Codable, CaseIterable, Sendable { case read, write, exec, context }
        public var id: Int { serverId }
        public let serverId: Int
        public let scopes: [Scope]
    }

    public let configured: Bool
    public let id: UUID?
    public let grants: [Grant]
    public let hasAccessCredentials: Bool
    public let legacy: Bool
    private let management: Bool?
    private let grantEditing: Bool?
    public let settingsRevision: String?
    public var canManage: Bool { management == true }
    public var canEditGrants: Bool { grantEditing == true }

    public func scopes(for serverID: Int) -> Set<Grant.Scope> {
        Set(grants.first { $0.id == serverID }?.scopes ?? [])
    }
}

public struct CloudMCPAccessCredentials: Codable, Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    let clientId: String
    let clientSecret: String

    public init(clientID: String, clientSecret: String) {
        clientId = clientID.trimmingCharacters(in: .whitespacesAndNewlines)
        self.clientSecret = clientSecret.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    public var isValid: Bool {
        (1...512).contains(clientId.utf8.count) && (1...4096).contains(clientSecret.utf8.count) &&
            clientId.utf8.allSatisfy { (33...126).contains($0) } && clientSecret.utf8.allSatisfy { (33...126).contains($0) }
    }
    public var description: String { "CloudMCPAccessCredentials(<redacted>)" }
    public var debugDescription: String { description }
}

public struct CloudMCPClientConfiguration: Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    private let instance: CloudSSHInstanceOrigin
    private let token: String
    private let access: CloudMCPAccessCredentials?

    public var description: String { "CloudMCPClientConfiguration(<redacted>)" }
    public var debugDescription: String { description }

    package init(instance: CloudSSHInstanceOrigin, token: String, access: CloudMCPAccessCredentials? = nil) throws {
        let pattern = #"^mcp_(-1|[1-9][0-9]{0,19}|cf-[0-9a-f]{32}):[0-9a-f]{64}$"#
        guard token.range(of: pattern, options: .regularExpression) == token.startIndex..<token.endIndex,
              token.hasPrefix("mcp_cf-") == (access != nil), access?.isValid != false else {
            throw MobileCloudError.invalidResponse
        }
        self.instance = instance
        self.token = token
        self.access = access
    }

    /// Call only in an explicit copy action. The configuration contains the active account key.
    public func clipboardText() throws -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        var headers = ["Authorization": "Bearer \(token)"]
        if let access {
            headers["CF-Access-Client-Id"] = access.clientId
            headers["CF-Access-Client-Secret"] = access.clientSecret
        }
        let record = ClientRecord(type: "http", url: instance.value + "/mcp", headers: headers)
        return String(decoding: try encoder.encode(ClientConfig(mcpServers: ["cloudssh": record])), as: UTF8.self)
    }

    private struct ClientRecord: Encodable {
        let type, url: String
        let headers: [String: String]
    }
    private struct ClientConfig: Encodable { let mcpServers: [String: ClientRecord] }
}

public struct CloudMCPActivity: Decodable, Identifiable, Sendable {
    public enum Status: String, Decodable, Sendable { case running, success, failed, error, unknown }

    public let id, client, tool: String
    public let serverId: Int
    public let status: Status
    public let failureReason: String?
    public let startedAt: Int64
    public let finishedAt: Int64?
}

public enum CloudSSHShareStatus: String, Decodable, Sendable {
    case unused, claimed, active, closed, revoked, expired
}

public struct CloudSSHShare: Decodable, Identifiable, Sendable {
    public let id: UUID
    public let serverId: Int
    public let status: CloudSSHShareStatus
    public let createdAt, expiresAt: Int64
    public let auditPurgedAt: Int64?
}

public struct CloudShareOptions: Encodable, Sendable {
    public static let linkMinutes = [5, 15, 30, 60]
    public static let sessionMinutes = [15, 30, 60, 120]
    public static let retentionDays = [7, 30, 90, 180, 365]

    public let expiresInMinutes, maxSessionMinutes, auditRetentionDays: Int

    public init(expiresInMinutes: Int = 15, maxSessionMinutes: Int = 30, auditRetentionDays: Int = 90) {
        self.expiresInMinutes = expiresInMinutes
        self.maxSessionMinutes = maxSessionMinutes
        self.auditRetentionDays = auditRetentionDays
    }
}

public struct CreatedCloudShare: Decodable, Identifiable, Sendable, CustomStringConvertible {
    public let id: UUID
    public let url: URL
    public let expiresAt: Int64
    public let maxSessionSeconds: Int
    public var description: String { "CreatedCloudShare(<redacted>)" }
}

public struct CloudShareAuditPage: Decodable, Sendable {
    public struct Summary: Decodable, Sendable {
        public let id: UUID
        public let status: CloudSSHShareStatus
        public let serverName: String
        public let auditBytes: Int
    }

    public struct Event: Decodable, Identifiable, Sendable {
        public struct Details: Decodable, Sendable {
            public let text, operation, path, oldPath, newPath: String?
            public let success, cancelled: Bool?
        }

        public let id: Int
        public let occurredAt: Int64
        public let eventType: String
        public let details: Details
    }

    public struct Removal: Decodable, Sendable {
        public let occurredAt: Int64
        public let eventType: String
    }

    public let share: Summary
    public let events: [Event]
    public let removals: [Removal]
    public let hasMore: Bool
    public let nextAfter: Int

    package func validated(shareID: UUID, after: Int?) throws -> Self {
        let start = after ?? 0
        let ids = events.map(\.id)
        guard share.id == shareID, share.auditBytes >= 0,
              events.count <= 25, ids.allSatisfy({ $0 > start && $0 <= 999_999_999_999_999 }),
              zip(ids, ids.dropFirst()).allSatisfy({ $0 < $1 }),
              events.allSatisfy({ !$0.eventType.isEmpty && $0.eventType.utf16.count <= 64 }),
              nextAfter == (ids.last ?? start), !hasMore || events.count == 25 else {
            throw MobileCloudError.invalidResponse
        }
        return self
    }
}

public extension CloudMobileAPI {
    func mcpConfiguration(device: MobileDeviceIdentity) async throws -> CloudMCPConfiguration {
        let config: CloudMCPConfiguration = try await mcpResource("config", device: device, limit: 32 * 1024)
        return try validateMCPConfiguration(config)
    }

    func mcpActivity(device: MobileDeviceIdentity) async throws -> [CloudMCPActivity] {
        let entries: [CloudMCPActivity] = try await mcpResource("activity", device: device, limit: 128 * 1024)
        guard entries.count <= 100, Set(entries.map(\.id)).count == entries.count,
              entries.allSatisfy({ !$0.id.isEmpty && $0.serverId > 0 && $0.startedAt > 0 }) else {
            throw MobileCloudError.invalidResponse
        }
        return entries
    }

    func mcpClientConfiguration(device: MobileDeviceIdentity, expectedID: UUID) async throws -> CloudMCPClientConfiguration {
        let result: MCPToken = try await mcpAdministration("credentials", device: device, expectedID: expectedID)
        return try CloudMCPClientConfiguration(instance: instance, token: result.token, access: result.access)
    }

    func rotateMCPKey(device: MobileDeviceIdentity, expectedID: UUID) async throws {
        let result: MCPGeneration = try await mcpAdministration("rotate", device: device, expectedID: expectedID)
        guard result.id != expectedID else { throw MobileCloudError.invalidResponse }
    }

    func createMCPConfiguration(device: MobileDeviceIdentity, access: CloudMCPAccessCredentials? = nil) async throws {
        guard (device.access != nil) == (access != nil), access?.isValid != false else { throw MobileCloudError.invalidResponse }
        let config = try await writeMCPConfiguration("config", method: "POST", device: device,
                                                     input: MCPAccessEdit(expectedRevision: nil, access: access))
        guard config.configured else { throw MobileCloudError.invalidResponse }
    }

    func updateMCPAccess(device: MobileDeviceIdentity, expectedRevision: String, access: CloudMCPAccessCredentials) async throws {
        guard device.access != nil, validMCPRevision(expectedRevision), access.isValid else { throw MobileCloudError.invalidResponse }
        let config = try await writeMCPConfiguration("config/access", method: "PUT", device: device,
                                                     input: MCPAccessEdit(expectedRevision: expectedRevision, access: access))
        guard config.configured, config.hasAccessCredentials else { throw MobileCloudError.invalidResponse }
    }

    func updateMCPGrant(device: MobileDeviceIdentity, serverID: Int, expectedID: UUID,
                        expected: Set<CloudMCPConfiguration.Grant.Scope>, scopes: Set<CloudMCPConfiguration.Grant.Scope>) async throws {
        guard (1...9_007_199_254_740_991).contains(serverID) else { throw MobileCloudError.invalidResponse }
        let order = CloudMCPConfiguration.Grant.Scope.allCases
        let edit = MCPGrantEdit(expectedId: expectedID.uuidString.lowercased(), expectedScopes: order.filter { expected.contains($0) },
                                scopes: order.filter { scopes.contains($0) })
        let config = try await writeMCPConfiguration("config/grants/\(serverID)", method: "PUT", device: device, input: edit)
        guard config.id == expectedID, config.scopes(for: serverID) == scopes else { throw MobileCloudError.invalidResponse }
    }

    func shares(device: MobileDeviceIdentity, server: CloudServer) async throws -> [CloudSSHShare] {
        guard server.id > 0 else { throw MobileCloudError.invalidResponse }
        let entries: [CloudSSHShare] = try await request("data/servers/\(server.id)/shares", method: "GET",
                                                        device: device, body: nil, limit: 64 * 1024)
        guard entries.count <= 50, Set(entries.map(\.id)).count == entries.count,
              entries.allSatisfy({ $0.serverId == server.id && $0.createdAt > 0 && $0.expiresAt >= $0.createdAt }) else {
            throw MobileCloudError.invalidResponse
        }
        return entries
    }

    func shareAudit(device: MobileDeviceIdentity, shareID: UUID, after: Int? = nil) async throws -> CloudShareAuditPage {
        if let after, !(1...999_999_999_999_999).contains(after) { throw MobileCloudError.invalidResponse }
        let path = "data/shares/\(shareID.uuidString.lowercased())/audit" + (after.map { "?after=\($0)" } ?? "")
        // One page contains at most twenty-five 64-KiB events on the current Worker.
        let page: CloudShareAuditPage = try await request(path, method: "GET", device: device, body: nil, limit: 2 * 1024 * 1024)
        return try page.validated(shareID: shareID, after: after)
    }

    func createShare(device: MobileDeviceIdentity, server: CloudServer, options: CloudShareOptions) async throws -> CreatedCloudShare {
        guard server.id > 0, CloudShareOptions.linkMinutes.contains(options.expiresInMinutes),
              CloudShareOptions.sessionMinutes.contains(options.maxSessionMinutes),
              CloudShareOptions.retentionDays.contains(options.auditRetentionDays) else { throw MobileCloudError.invalidResponse }
        let body = try JSONEncoder().encode(options)
        let share: CreatedCloudShare = try await request("data/servers/\(server.id)/shares", method: "POST", device: device,
                                                         body: body, limit: 4096, successStatus: 201)
        guard let invite = try? MobileShareInvite(share.url.absoluteString), invite.instance == instance,
              share.expiresAt > Int64(Date.now.timeIntervalSince1970 * 1000),
              share.maxSessionSeconds == options.maxSessionMinutes * 60 else { throw MobileCloudError.invalidResponse }
        return share
    }

    func revokeShare(device: MobileDeviceIdentity, id: UUID) async throws {
        let _: Empty = try await request("data/shares/\(id.uuidString.lowercased())", method: "DELETE",
                                         device: device, body: nil, limit: 4096)
    }

    func purgeShareAudit(device: MobileDeviceIdentity, id: UUID) async throws {
        let _: Empty = try await request("data/shares/\(id.uuidString.lowercased())/audit", method: "DELETE",
                                         device: device, body: nil, limit: 4096)
    }

    private func mcpResource<T: Decodable>(_ resource: String, device: MobileDeviceIdentity, limit: Int) async throws -> T {
        do { return try await request("data/mcp/\(resource)", method: "GET", device: device, body: nil, limit: limit) }
        catch MobileCloudError.serverChanged { throw MobileCloudError.unavailable }
    }

    private func mcpAdministration<T: Decodable>(_ operation: String, device: MobileDeviceIdentity,
                                                 expectedID: UUID) async throws -> T {
        let body = try JSONEncoder().encode(MCPExpectedGeneration(expectedId: expectedID.uuidString.lowercased()))
        return try await request("data/mcp/config/\(operation)", method: "POST", device: device, body: body, limit: 4096)
    }

    private func writeMCPConfiguration(_ resource: String, method: String, device: MobileDeviceIdentity,
                                       input: some Encodable) async throws -> CloudMCPConfiguration {
        try validateMCPConfiguration(await request("data/mcp/" + resource, method: method, device: device,
                                                    body: JSONEncoder().encode(input), limit: 32 * 1024))
    }

    private func validateMCPConfiguration(_ config: CloudMCPConfiguration) throws -> CloudMCPConfiguration {
        guard config.grants.count <= 100, Set(config.grants.map(\.id)).count == config.grants.count,
              config.grants.allSatisfy({ (1...9_007_199_254_740_991).contains($0.serverId) &&
                  !$0.scopes.isEmpty && Set($0.scopes).count == $0.scopes.count }),
              config.configured == (config.id != nil), config.configured || config.grants.isEmpty,
              !config.configured || !config.canEditGrants || config.settingsRevision.map(validMCPRevision) == true else {
            throw MobileCloudError.invalidResponse
        }
        return config
    }

    private func validMCPRevision(_ value: String) -> Bool {
        value.utf8.count == 64 && value.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
    }

    private struct MCPExpectedGeneration: Encodable { let expectedId: String }
    private struct MCPToken: Decodable { let token: String; let access: CloudMCPAccessCredentials? }
    private struct MCPAccessEdit: Encodable { let expectedRevision: String?; let access: CloudMCPAccessCredentials? }
    private struct MCPGrantEdit: Encodable {
        let expectedId: String
        let expectedScopes: [CloudMCPConfiguration.Grant.Scope]
        let scopes: [CloudMCPConfiguration.Grant.Scope]
    }
    private struct MCPGeneration: Decodable { let id: UUID }
    private struct Empty: Decodable {}
}
