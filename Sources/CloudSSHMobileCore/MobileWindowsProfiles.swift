import Foundation

public struct CloudWindowsProfileDetails: Decodable, Sendable {
    public let server: CloudWindowsServer
    public let username, domain: String?
}

public struct CloudWindowsConnectorStatus: Decodable, Sendable {
    public enum State: String, Decodable, Sendable {
        case unbound, waiting, online, offline, otherOrigin = "other_origin"
    }

    public let id: String
    public let revision: Int
    public let state: State
    public let label, fingerprint, origin: String?
    public let expires: Int64?
    fileprivate let version: String?

    public var canRevoke: Bool { version != nil }

    fileprivate var isValid: Bool {
        switch state {
        case .unbound:
            return version == nil && label == nil && fingerprint == nil && origin == nil && expires == nil
        case .waiting:
            return validVersion(prefix: "pending:") && (expires ?? 0) > 0 && label == nil && fingerprint == nil && origin == nil
        case .offline, .online:
            return validVersion(prefix: "bound:") && (1...128).contains(label?.utf16.count ?? 0)
                && fingerprint.map(MobileWindowsProfileContract.validFingerprint) == true && origin == nil && expires == nil
        case .otherOrigin:
            return version == nil && origin.map { (try? CloudSSHInstanceOrigin($0).value) == $0 } == true
                && label == nil && fingerprint == nil && expires == nil
        }
    }

    private func validVersion(prefix: String) -> Bool {
        guard let version, version.hasPrefix(prefix) else { return false }
        return MobileWindowsProfileContract.validID(String(version.dropFirst(prefix.count)))
    }
}

public struct CloudWindowsProfileDraft: Sendable, CustomStringConvertible {
    public enum LoginChange: Sendable, CustomStringConvertible {
        case keep, clear, replace(username: String, domain: String, password: String)
        public var description: String { "CloudWindowsProfileDraft.LoginChange(<redacted>)" }
    }

    public enum AccessChange: Sendable, CustomStringConvertible {
        case keep, clear, replace(clientID: String, clientSecret: String)
        public var description: String { "CloudWindowsProfileDraft.AccessChange(<redacted>)" }
    }

    public let name, host: String
    public let route: CloudWindowsServer.Route
    public let port: Int?
    public let tags: [String]
    private let login: LoginChange
    private let access: AccessChange

    public var description: String { "CloudWindowsProfileDraft(<redacted>)" }

    public init(name: String, route: CloudWindowsServer.Route, host: String, port: Int?, tags: [String],
                login: LoginChange, access: AccessChange) throws {
        let name = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let hostInput = host.trimmingCharacters(in: .whitespacesAndNewlines)
        guard (1...64).contains(name.utf16.count), Self.withoutControls(name),
              tags.count <= 10, tags.allSatisfy({ $0.utf16.count <= 24 && Self.withoutControls($0) }) else {
            throw LocalProfileError.invalidConfiguration
        }
        let endpoint: String
        switch route {
        case .connector:
            guard hostInput.isEmpty, port == nil else { throw LocalProfileError.invalidConfiguration }
            endpoint = ""
        case .direct:
            let address = try Self.directHost(hostInput)
            guard port.map({ (1...65_535).contains($0) }) ?? true else { throw LocalProfileError.invalidConfiguration }
            endpoint = address.value
        case .tunnel:
            let address = try SSHHost(hostInput)
            let labels = address.value.split(separator: ".", omittingEmptySubsequences: false)
            guard port == nil, labels.count >= 2, let suffix = labels.last?.utf8.first,
                  (97...122).contains(suffix) else { throw LocalProfileError.invalidConfiguration }
            endpoint = address.value
        }
        if case .replace(let username, let domain, let password) = login {
            guard MobileWindowsProfileContract.validLoginIdentity(username: username, domain: domain),
                  (1...1024).contains(password.utf8.count), MobileWindowsProfileContract.validLoginText(password) else {
                throw LocalProfileError.invalidConfiguration
            }
        }
        if case .replace(let id, let secret) = access {
            guard route == .tunnel, Self.validAccess(id, limit: 256), Self.validAccess(secret, limit: 512) else {
                throw LocalProfileError.invalidConfiguration
            }
        }
        self.name = name
        self.host = endpoint
        self.route = route
        self.port = port
        self.tags = tags
        self.login = login
        self.access = access
    }

    fileprivate func payload(revision: Int?) throws -> Data {
        if revision == nil {
            guard case .replace = login else { throw MobileCloudError.credentialRequired }
        }
        let encoded = try JSONEncoder().encode(Body(draft: self, revision: revision))
        guard encoded.count <= 12 * 1024 else { throw LocalProfileError.invalidConfiguration }
        return encoded
    }

    private static func withoutControls(_ text: String) -> Bool {
        text.unicodeScalars.allSatisfy { !CharacterSet.controlCharacters.contains($0) && !CharacterSet.newlines.contains($0) }
    }

    private static func directHost(_ host: String) throws -> SSHHost {
        if let address = try? SSHHost(host) { return address }
        guard host.utf8.contains(where: { $0 >= 128 }), host.utf16.count <= 254,
              withoutControls(host), !host.contains(where: { $0.isWhitespace || "/\\?#@%[]:".contains($0) }),
              let ascii = URL(string: "https://" + host)?.host(percentEncoded: false) else { throw LocalProfileError.invalidHost }
        return try SSHHost(ascii)
    }

    private static func validAccess(_ text: String, limit: Int) -> Bool {
        (1...limit).contains(text.utf8.count) && text.utf8.allSatisfy { (33...126).contains($0) }
    }

    private struct Body: Encodable {
        let draft: CloudWindowsProfileDraft
        let revision: Int?
        enum CodingKeys: String, CodingKey { case name, host, route, port, tags, login, accessId, accessSecret, revision }
        struct Login: Encodable { let username, domain, password: String }

        func encode(to encoder: Encoder) throws {
            var fields = encoder.container(keyedBy: CodingKeys.self)
            try fields.encode(draft.name, forKey: .name)
            try fields.encode(draft.host, forKey: .host)
            try fields.encode(draft.route, forKey: .route)
            try fields.encodeIfPresent(draft.port, forKey: .port)
            try fields.encode(draft.tags, forKey: .tags)
            try fields.encodeIfPresent(revision, forKey: .revision)
            switch draft.login {
            case .keep: break
            case .clear: try fields.encodeNil(forKey: .login)
            case .replace(let username, let domain, let password):
                try fields.encode(Login(username: username, domain: domain, password: password), forKey: .login)
            }
            if draft.route == .tunnel {
                switch draft.access {
                case .keep: break
                case .clear:
                    try fields.encode("", forKey: .accessId)
                    try fields.encode("", forKey: .accessSecret)
                case .replace(let id, let secret):
                    try fields.encode(id, forKey: .accessId)
                    try fields.encode(secret, forKey: .accessSecret)
                }
            }
        }
    }
}

extension CloudMobileAPI {
    public func readWindowsProfile(device: MobileDeviceIdentity, server: CloudWindowsServer) async throws -> CloudWindowsProfileDetails {
        let path = try MobileWindowsProfileContract.path(for: server)
        let details: CloudWindowsProfileDetails = try await request(path, method: "GET", device: device, body: nil, limit: 12 * 1024)
        guard MobileWindowsProfileContract.validServer(details.server), details.server.id == server.id else {
            throw MobileCloudError.invalidResponse
        }
        if details.server.hasLogin {
            guard let username = details.username, let domain = details.domain,
                  MobileWindowsProfileContract.validLoginIdentity(username: username, domain: domain) else {
                throw MobileCloudError.invalidResponse
            }
        } else if details.username != nil || details.domain != nil {
            throw MobileCloudError.invalidResponse
        }
        return details
    }

    @discardableResult
    public func createWindowsProfile(device: MobileDeviceIdentity, draft: CloudWindowsProfileDraft) async throws -> CloudWindowsServer {
        let server: CloudWindowsServer = try await request(MobileWindowsProfileContract.collection, method: "POST", device: device,
            body: draft.payload(revision: nil), limit: 4096, successStatus: 201)
        guard MobileWindowsProfileContract.validServer(server), server.revision == 1, server.route == draft.route else {
            throw MobileCloudError.invalidResponse
        }
        return server
    }

    @discardableResult
    public func updateWindowsProfile(device: MobileDeviceIdentity, previous: CloudWindowsProfileDetails,
                                     draft: CloudWindowsProfileDraft) async throws -> CloudWindowsServer {
        let path = try MobileWindowsProfileContract.path(for: previous.server)
        let server: CloudWindowsServer = try await request(path, method: "PUT", device: device,
            body: draft.payload(revision: previous.server.revision), limit: 4096)
        guard MobileWindowsProfileContract.validServer(server), server.id == previous.server.id, server.route == draft.route,
              server.revision == previous.server.revision + 1 else { throw MobileCloudError.invalidResponse }
        return server
    }

    public func deleteWindowsProfile(device: MobileDeviceIdentity, server: CloudWindowsServer) async throws {
        let path = try MobileWindowsProfileContract.path(for: server)
        let reply: WindowsDelete = try await request(path, method: "DELETE", device: device,
            body: JSONEncoder().encode(WindowsVersion(revision: server.revision)), limit: 4096)
        guard reply.success else { throw MobileCloudError.invalidResponse }
    }

    public func readWindowsConnector(device: MobileDeviceIdentity, server: CloudWindowsServer) async throws -> CloudWindowsConnectorStatus {
        let path = try MobileWindowsProfileContract.path(for: server) + "/connector"
        let status: CloudWindowsConnectorStatus = try await request(path, method: "GET", device: device, body: nil, limit: 4096)
        guard status.id == server.id, status.isValid else { throw MobileCloudError.invalidResponse }
        guard status.revision == server.revision else { throw MobileCloudError.serverChanged }
        return status
    }

    public func revokeWindowsConnector(device: MobileDeviceIdentity, server: CloudWindowsServer,
                                       previous: CloudWindowsConnectorStatus) async throws {
        let path = try MobileWindowsProfileContract.path(for: server) + "/connector"
        guard let version = previous.version, previous.isValid, previous.id == server.id,
              previous.revision == server.revision else { throw MobileCloudError.serverChanged }
        let reply: WindowsRevoke = try await request(path, method: "DELETE", device: device,
            body: JSONEncoder().encode(WindowsVersion(revision: server.revision, version: version)), limit: 4096)
        guard reply.ok else { throw MobileCloudError.invalidResponse }
    }

    @discardableResult
    public func setWindowsFingerprint(device: MobileDeviceIdentity, server: CloudWindowsServer,
                                      fingerprint: String) async throws -> CloudWindowsServer {
        let path = try MobileWindowsProfileContract.path(for: server) + "/fingerprint"
        guard MobileWindowsProfileContract.validFingerprint(fingerprint) else { throw LocalProfileError.invalidConfiguration }
        let change = WindowsPin(revision: server.revision, previousFingerprint: server.verifiedFingerprint, fingerprint: fingerprint)
        let result: CloudWindowsServer = try await request(path, method: "PUT", device: device,
            body: JSONEncoder().encode(change), limit: 4096)
        let expected = fingerprint == server.fingerprint ? server.revision : server.revision + 1
        guard MobileWindowsProfileContract.validServer(result), result.id == server.id, result.route == server.route,
              result.host == server.host, result.port == server.port, result.revision == expected, result.fingerprint == fingerprint else {
            throw MobileCloudError.invalidResponse
        }
        return result
    }
}

enum MobileWindowsProfileContract {
    static let collection = "data/windows-profiles"

    static func path(for server: CloudWindowsServer) throws -> String {
        guard validServer(server) else { throw MobileCloudError.unsupportedServer }
        return "\(collection)/\(server.id)"
    }

    static func validServer(_ server: CloudWindowsServer) -> Bool {
        validID(server.id) && (1...9_007_199_254_740_991).contains(server.revision)
            && (1...64).contains(server.name.utf16.count) && server.host.utf8.count <= 254 && server.tags.count <= 10
            && (server.fingerprint.map(validFingerprint) ?? true)
            && (server.route == .direct ? server.port.map { (1...65_535).contains($0) } ?? true : server.port == nil)
    }

    static func validID(_ id: String) -> Bool {
        UUID(uuidString: id)?.uuidString.lowercased() == id
    }

    static func validFingerprint(_ value: String) -> Bool {
        value.utf8.count == 64 && value.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
    }

    static func validLoginIdentity(username: String, domain: String) -> Bool {
        !username.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && username.utf16.count <= 128
            && domain.utf16.count <= 128 && validLoginText(username) && validLoginText(domain)
    }

    static func validLoginText(_ text: String) -> Bool {
        !text.utf8.contains { $0 == 0 || $0 == 10 || $0 == 13 }
    }
}

private struct WindowsVersion: Encodable { let revision: Int; var version: String? = nil }
private struct WindowsDelete: Decodable { let success: Bool }
private struct WindowsRevoke: Decodable { let ok: Bool }

private struct WindowsPin: Encodable {
    let revision: Int
    let previousFingerprint: String?
    let fingerprint: String
    enum CodingKeys: String, CodingKey { case revision, previousFingerprint, fingerprint }

    func encode(to encoder: Encoder) throws {
        var fields = encoder.container(keyedBy: CodingKeys.self)
        try fields.encode(revision, forKey: .revision)
        try fields.encode(previousFingerprint, forKey: .previousFingerprint)
        try fields.encode(fingerprint, forKey: .fingerprint)
    }
}
