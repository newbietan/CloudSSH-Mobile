import CryptoKit
import Foundation

public struct MobileAccessAuthorization: Sendable, CustomStringConvertible {
    public let instance: CloudSSHInstanceOrigin
    fileprivate let grant: MobileAccessGrant
    public var description: String { "MobileAccessAuthorization(<redacted>)" }
}

/// Cloudflare Managed OAuth for one hostname. Registration and token requests never follow redirects.
public struct MobileAccessLogin: Sendable, CustomStringConvertible {
    public static let callbackScheme = "org.cloudssh.mobile.development"
    public static let callback = "\(callbackScheme)://oauth/cloudflare"
    public let authorizationURL: URL
    public var description: String { "MobileAccessLogin(<redacted>)" }

    private let instance: CloudSSHInstanceOrigin
    private let issuer: String
    private let tokenEndpoint: URL
    private let clientID: String
    private let state: String
    private let verifier: String
    private let exchange: MobileAccessHTTP.Exchange

    public static func start(for instance: CloudSSHInstanceOrigin) async throws -> Self {
        try await start(for: instance, exchange: MobileAccessHTTP.exchange)
    }

    package static func start(for instance: CloudSSHInstanceOrigin, exchange: @escaping MobileAccessHTTP.Exchange) async throws -> Self {
        let discoveryURL = URL(string: instance.value + "/.well-known/oauth-authorization-server")!
        let discovery: Discovery = try await MobileAccessHTTP.decode(URLRequest(url: discoveryURL), exchange: exchange)
        guard let issuer = MobileAccessHTTP.issuerOrigin(discovery.issuer, for: instance),
              let authorization = MobileAccessHTTP.endpoint(discovery.authorizationEndpoint, instance: instance, issuer: issuer),
              let token = MobileAccessHTTP.endpoint(discovery.tokenEndpoint, instance: instance, issuer: issuer),
              let registration = MobileAccessHTTP.endpoint(discovery.registrationEndpoint, instance: instance, issuer: issuer),
              discovery.codeChallengeMethods?.contains("S256") ?? true,
              discovery.responseTypes?.contains("code") ?? true,
              discovery.tokenAuthMethods?.contains("none") ?? true,
              discovery.grantTypes?.contains("authorization_code") ?? true else { throw MobileCloudError.accessUnavailable }

        let grantTypes = discovery.grantTypes?.contains("refresh_token") == false ? ["authorization_code"]
            : ["authorization_code", "refresh_token"]
        var registerRequest = URLRequest(url: registration)
        registerRequest.httpMethod = "POST"
        registerRequest.setValue("application/json", forHTTPHeaderField: "Content-Type")
        registerRequest.httpBody = try JSONEncoder().encode(Registration(grant_types: grantTypes))
        let client: Client = try await MobileAccessHTTP.decode(registerRequest, exchange: exchange)
        guard MobileAccessHTTP.visible(client.clientID, maximum: 1024), client.clientSecret == nil,
              client.redirectURIs.map({ $0 == [callback] }) ?? true,
              client.tokenAuthMethod.map({ $0 == "none" }) ?? true else { throw MobileCloudError.accessUnavailable }

        let state = try MobileBase64.randomToken(count: 32)
        let verifier = try MobileBase64.randomToken(count: 32)
        let challenge = MobileBase64.digest(verifier)
        guard var target = URLComponents(url: authorization, resolvingAgainstBaseURL: false) else {
            throw MobileCloudError.accessUnavailable
        }
        let fields = ["response_type": "code", "client_id": client.clientID, "redirect_uri": callback, "state": state,
                      "code_challenge": challenge, "code_challenge_method": "S256", "resource": instance.value]
        guard (target.queryItems ?? []).allSatisfy({ fields[$0.name] == nil }) else { throw MobileCloudError.accessUnavailable }
        target.queryItems = (target.queryItems ?? []) + fields.sorted(by: { $0.key < $1.key }).map(URLQueryItem.init(name:value:))
        guard let authorizationURL = target.url else { throw MobileCloudError.accessUnavailable }
        return Self(authorizationURL: authorizationURL, instance: instance, issuer: discovery.issuer, tokenEndpoint: token,
                    clientID: client.clientID, state: state, verifier: verifier, exchange: exchange)
    }

    public func finish(at url: URL) async throws -> MobileAccessAuthorization {
        guard let components = URLComponents(url: url, resolvingAgainstBaseURL: false),
              components.scheme == Self.callbackScheme, components.host == "oauth", components.percentEncodedPath == "/cloudflare",
              components.user == nil, components.password == nil, components.port == nil, components.fragment == nil,
              let items = components.queryItems, items.count <= 6,
              Set(items.map(\.name)).count == items.count,
              items.first(where: { $0.name == "state" })?.value == state,
              items.filter({ $0.name == "iss" }).allSatisfy({ $0.value == issuer }),
              !items.contains(where: { $0.name == "error" }),
              let code = items.first(where: { $0.name == "code" })?.value,
              MobileAccessHTTP.visible(code, maximum: 8192) else { throw MobileCloudError.accessUnavailable }
        let request = MobileAccessHTTP.form(tokenEndpoint, fields: ["grant_type": "authorization_code", "client_id": clientID,
            "redirect_uri": Self.callback, "code": code, "code_verifier": verifier, "resource": instance.value])
        let response: MobileAccessToken = try await MobileAccessHTTP.decode(request, exchange: exchange)
        guard response.isValid else { throw MobileCloudError.accessUnavailable }
        return MobileAccessAuthorization(instance: instance, grant: MobileAccessGrant(issuer: issuer, tokenEndpoint: tokenEndpoint,
            clientID: clientID, token: response, now: .now))
    }

    private struct Discovery: Decodable {
        let issuer, authorizationEndpoint, tokenEndpoint, registrationEndpoint: String
        let codeChallengeMethods, responseTypes, tokenAuthMethods, grantTypes: [String]?

        enum CodingKeys: String, CodingKey {
            case issuer, authorizationEndpoint = "authorization_endpoint", tokenEndpoint = "token_endpoint"
            case registrationEndpoint = "registration_endpoint", codeChallengeMethods = "code_challenge_methods_supported"
            case responseTypes = "response_types_supported", tokenAuthMethods = "token_endpoint_auth_methods_supported"
            case grantTypes = "grant_types_supported"
        }
    }

    private struct Registration: Encodable {
        let client_name = "CloudSSH"
        let redirect_uris = [MobileAccessLogin.callback]
        let token_endpoint_auth_method = "none"
        let response_types = ["code"]
        let grant_types: [String]
    }

    private struct Client: Decodable {
        let clientID: String
        let clientSecret, tokenAuthMethod: String?
        let redirectURIs: [String]?

        enum CodingKeys: String, CodingKey {
            case clientID = "client_id", clientSecret = "client_secret"
            case tokenAuthMethod = "token_endpoint_auth_method", redirectURIs = "redirect_uris"
        }
    }
}

public actor MobileAccessSession {
    public nonisolated let instance: CloudSSHInstanceOrigin
    private var grant: MobileAccessGrant?
    private var persistence: MobileAccessPersistence?
    private var refresh: (id: UUID, task: Task<MobileAccessToken, any Error>)?
    private let exchange: MobileAccessHTTP.Exchange

    public init(authorization: MobileAccessAuthorization) {
        instance = authorization.instance
        grant = authorization.grant
        exchange = MobileAccessHTTP.exchange
    }

    init(instance: CloudSSHInstanceOrigin, persistence: MobileAccessPersistence) {
        self.instance = instance
        self.persistence = persistence
        grant = persistence.load()
        exchange = MobileAccessHTTP.exchange
    }

    package init(authorization: MobileAccessAuthorization, exchange: @escaping MobileAccessHTTP.Exchange) {
        instance = authorization.instance
        grant = authorization.grant
        self.exchange = exchange
    }

    func enablePersistence(_ persistence: MobileAccessPersistence) throws {
        try persistence.save(grant)
        self.persistence = persistence
    }

    public func replace(with authorization: MobileAccessAuthorization) throws {
        guard authorization.instance == instance else { throw MobileCloudError.accessUnavailable }
        try persistence?.save(authorization.grant)
        refresh?.task.cancel()
        refresh = nil
        grant = authorization.grant
    }

    public func retire() {
        refresh?.task.cancel()
        refresh = nil
        grant = nil
        persistence = nil
    }

    func reject(_ bearer: String?) {
        guard let bearer, grant?.accessToken == bearer else { return }
        grant?.accessToken = nil
    }

    package func bearer() async throws -> String {
        guard let current = grant else { throw MobileCloudError.accessRequired }
        let refreshMargin: TimeInterval = current.refreshToken == nil ? 0 : 15
        if let token = current.accessToken, current.expires.timeIntervalSinceNow > refreshMargin { return token }
        guard let previousToken = current.refreshToken else { throw MobileCloudError.accessRequired }
        let operation: (id: UUID, task: Task<MobileAccessToken, any Error>)
        if let refresh { operation = refresh }
        else {
            let request = MobileAccessHTTP.form(current.tokenEndpoint, fields: ["grant_type": "refresh_token",
                "client_id": current.clientID, "refresh_token": previousToken, "resource": instance.value])
            let runner = exchange
            operation = (UUID(), Task { try await MobileAccessHTTP.decode(request, exchange: runner, refreshing: true) })
            refresh = operation
        }
        do {
            let response = try await operation.task.value
            guard response.isValid else { throw MobileCloudError.accessUnavailable }
            if refresh?.id == operation.id {
                let updated = MobileAccessGrant(issuer: current.issuer, tokenEndpoint: current.tokenEndpoint,
                    clientID: current.clientID, token: response, now: .now, previousToken: previousToken)
                defer { refresh = nil }
                grant = updated
                try? persistence?.save(updated)
            }
            try Task.checkCancellation()
            guard let token = grant?.accessToken else { throw MobileCloudError.accessRequired }
            return token
        } catch {
            if refresh?.id == operation.id {
                refresh = nil
                if error as? MobileCloudError == .accessRequired {
                    grant = nil
                    try? persistence?.save(nil)
                }
            }
            try Task.checkCancellation()
            throw error
        }
    }
}

struct MobileAccessGrant: Codable, Sendable {
    let issuer: String
    let tokenEndpoint: URL
    let clientID: String
    var accessToken: String?
    let refreshToken: String?
    let expires: Date

    fileprivate init(issuer: String, tokenEndpoint: URL, clientID: String, token: MobileAccessToken,
                     now: Date, previousToken: String? = nil) {
        self.issuer = issuer
        self.tokenEndpoint = tokenEndpoint
        self.clientID = clientID
        accessToken = token.accessToken
        refreshToken = token.refreshToken ?? previousToken
        expires = now.addingTimeInterval(TimeInterval(token.expiresIn ?? 60))
    }

    var forStorage: Self {
        var copy = self
        copy.accessToken = nil
        return copy
    }

    func isValidStored(for instance: CloudSSHInstanceOrigin) -> Bool {
        guard accessToken == nil, MobileAccessHTTP.visible(clientID, maximum: 1024),
              refreshToken.map({ MobileAccessHTTP.visible($0, maximum: 8192) }) == true,
              let issuer = MobileAccessHTTP.issuerOrigin(issuer, for: instance) else { return false }
        return MobileAccessHTTP.endpoint(tokenEndpoint.absoluteString, instance: instance, issuer: issuer) == tokenEndpoint
    }
}

struct MobileAccessPersistence: Sendable {
    let instance: CloudSSHInstanceOrigin
    let deviceID: String
    let key: Data
    let location: URL
    let installationFile: URL

    private var context: Data { Data("cloudssh-mobile-access-v1\n\(instance.value)\n\(deviceID)".utf8) }

    func load() -> MobileAccessGrant? {
        guard let size = try? location.resourceValues(forKeys: [.fileSizeKey]).fileSize, (29...16_384).contains(size),
              let data = try? Data(contentsOf: location), let box = try? AES.GCM.SealedBox(combined: data),
              let plain = try? AES.GCM.open(box, using: SymmetricKey(data: key), authenticating: context),
              let grant = try? JSONDecoder().decode(MobileAccessGrant.self, from: plain), grant.isValidStored(for: instance) else { return nil }
        return grant
    }

    func save(_ grant: MobileAccessGrant?) throws {
        guard let grant, grant.refreshToken != nil else {
            do { try FileManager.default.removeItem(at: location) }
            catch let error as CocoaError where error.code == .fileNoSuchFile || error.code == .fileReadNoSuchFile { }
            return
        }
        guard try Data(contentsOf: installationFile) == key else { throw MobileAuthContractError.staleSession }
        let plaintext = try JSONEncoder().encode(grant.forStorage)
        let encrypted = try AES.GCM.seal(plaintext, using: SymmetricKey(data: key), authenticating: context)
        guard let combined = encrypted.combined, combined.count <= 16_384 else { throw MobileAuthContractError.storageUnavailable }
        try FileManager.default.createDirectory(at: location.deletingLastPathComponent(), withIntermediateDirectories: true)
        #if os(iOS)
        try combined.write(to: location, options: [.atomic, .completeFileProtection])
        #else
        try combined.write(to: location, options: [.atomic])
        #endif
    }
}

private struct MobileAccessToken: Decodable, Sendable {
    let accessToken, tokenType: String
    let refreshToken: String?
    let expiresIn: Int?

    var isValid: Bool {
        tokenType.caseInsensitiveCompare("Bearer") == .orderedSame && MobileAccessHTTP.visible(accessToken, maximum: 8192) &&
            (refreshToken.map { MobileAccessHTTP.visible($0, maximum: 8192) } ?? true) &&
            (expiresIn.map { (1...2_592_000).contains($0) } ?? true)
    }

    enum CodingKeys: String, CodingKey {
        case accessToken = "access_token", tokenType = "token_type", refreshToken = "refresh_token", expiresIn = "expires_in"
    }
}

package enum MobileAccessHTTP {
    package typealias Exchange = @Sendable (URLRequest) async throws -> (Data, Int)

    static func visible(_ text: String, maximum: Int) -> Bool {
        (1...maximum).contains(text.utf8.count) && text.utf8.allSatisfy { (33...126).contains($0) }
    }

    static func issuerOrigin(_ value: String, for instance: CloudSSHInstanceOrigin) -> CloudSSHInstanceOrigin? {
        guard let parts = URLComponents(string: value), parts.query == nil, let origin = origin(of: parts),
              let host = parts.host,
              origin == instance || (parts.port == nil && host.lowercased().hasSuffix(".cloudflareaccess.com")) else { return nil }
        return origin
    }

    static func endpoint(_ value: String, instance: CloudSSHInstanceOrigin, issuer: CloudSSHInstanceOrigin) -> URL? {
        guard value.utf8.count <= 1024, let parts = URLComponents(string: value),
              let origin = origin(of: parts), origin == instance || origin == issuer,
              !parts.path.isEmpty, let url = parts.url else { return nil }
        return url
    }

    private static func origin(of parts: URLComponents) -> CloudSSHInstanceOrigin? {
        guard parts.scheme == "https", let host = parts.encodedHost, parts.user == nil, parts.password == nil,
              parts.fragment == nil else { return nil }
        return try? CloudSSHInstanceOrigin("https://" + host + (parts.port.map { ":\($0)" } ?? ""))
    }

    static func form(_ url: URL, fields: [String: String]) -> URLRequest {
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        let unreserved = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~")
        request.httpBody = Data(fields.sorted(by: { $0.key < $1.key }).map { key, value in
            "\(key)=\(value.addingPercentEncoding(withAllowedCharacters: unreserved)!)"
        }.joined(separator: "&").utf8)
        return request
    }

    fileprivate static func decode<T: Decodable>(_ input: URLRequest, exchange: Exchange, refreshing: Bool = false) async throws -> T {
        var request = input
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        let (data, status) = try await exchange(request)
        if status == 400 || status == 401, let failure = try? JSONDecoder().decode(ProviderError.self, from: data),
           failure.error == "invalid_grant" || (refreshing && failure.error == "invalid_client") {
            throw MobileCloudError.accessRequired
        }
        guard status == 200 || status == 201, data.count <= 32 * 1024,
              let result = try? JSONDecoder().decode(T.self, from: data) else { throw MobileCloudError.accessUnavailable }
        return result
    }

    static func exchange(_ request: URLRequest) async throws -> (Data, Int) {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.httpShouldSetCookies = false
        configuration.httpCookieStorage = nil
        configuration.urlCredentialStorage = nil
        configuration.urlCache = nil
        configuration.timeoutIntervalForRequest = 10
        configuration.timeoutIntervalForResource = 15
        let session = URLSession(configuration: configuration, delegate: RejectRedirects(), delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        do {
            let (bytes, response) = try await session.bytes(for: request)
            guard let http = response as? HTTPURLResponse, http.url == request.url, http.mimeType == "application/json",
                  http.expectedContentLength <= 32 * 1024 else { throw MobileCloudError.accessUnavailable }
            var data = Data()
            for try await byte in bytes {
                guard data.count < 32 * 1024 else { throw MobileCloudError.accessUnavailable }
                data.append(byte)
            }
            return (data, http.statusCode)
        } catch let error as MobileCloudError { throw error }
        catch {
            try Task.checkCancellation()
            throw MobileCloudError.network
        }
    }

    private struct ProviderError: Decodable { let error: String }
}
