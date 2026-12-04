import CryptoKit
import Foundation

public enum MobileShareError: Error, Equatable {
    case invalidLink, invalidResponse, unavailable, rateLimited, expired, accessRequired
}

public struct MobileShareInvite: Sendable, CustomStringConvertible {
    public let instance: CloudSSHInstanceOrigin
    private let token: String
    public var description: String { "MobileShareInvite(<redacted>)" }

    public init(_ value: String) throws {
        let text = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard text.utf8.count <= 768, let separator = text.range(of: "/#/share/"),
              let instance = try? CloudSSHInstanceOrigin(String(text[..<separator.lowerBound])),
              let token = Self.validToken(String(text[separator.upperBound...])) else { throw MobileShareError.invalidLink }
        self.instance = instance
        self.token = token
    }

    public func claim(device: MobileShareDevice, access: MobileAccessSession? = nil) async throws -> MobileShareClaim {
        let request = try await claimRequest(device: device, access: access)
        let session = URLSession(configuration: shareConfiguration(), delegate: RejectRedirects(), delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        let (stream, response) = try await session.bytes(for: request)
        guard let http = response as? HTTPURLResponse else { throw MobileShareError.invalidResponse }
        do {
            try validateClaimResponse(http)
        } catch MobileShareError.accessRequired {
            if let bearer = request.value(forHTTPHeaderField: "Authorization")?.dropFirst("Bearer ".count) {
                await access?.reject(String(bearer))
            }
            throw MobileShareError.accessRequired
        }
        var payload = Data()
        for try await byte in stream {
            guard payload.count < 4096 else { throw MobileShareError.invalidResponse }
            payload.append(byte)
        }
        return try MobileShareClaim(instance: instance, body: payload, expectedShareRef: MobileBase64.digest(token), access: access)
    }

    package func claimRequest(device: MobileShareDevice, access: MobileAccessSession?) async throws -> URLRequest {
        guard let url = URL(string: instance.value + "/api/share/claim") else { throw MobileShareError.invalidLink }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.httpBody = try JSONEncoder().encode(ClaimBody(token: token, devicePubKey: device.publicKey))
        return try await authorizeShareRequest(request, instance: instance, access: access)
    }

    package func validateClaimResponse(_ response: HTTPURLResponse) throws {
        guard response.url?.absoluteString == instance.value + "/api/share/claim" else { throw MobileShareError.invalidResponse }
        let challenge = response.value(forHTTPHeaderField: "WWW-Authenticate")?.trimmingCharacters(in: .whitespaces)
        let mechanism = challenge?.prefix { !$0.isWhitespace && $0 != "," }
        switch response.statusCode {
        case 200:
            guard response.mimeType == "application/json", response.expectedContentLength <= 4096 else { throw MobileShareError.invalidResponse }
        case 401 where mechanism?.lowercased() == "bearer":
            throw MobileShareError.accessRequired
        case 404, 409, 410: throw MobileShareError.expired
        case 429: throw MobileShareError.rateLimited
        default: throw MobileShareError.unavailable
        }
    }

    private struct ClaimBody: Encodable { let token, devicePubKey: String }

    static func validToken(_ value: String) -> String? {
        guard (40...128).contains(value.utf8.count), value.utf8.allSatisfy({
            (65...90).contains($0) || (97...122).contains($0) || (48...57).contains($0) || $0 == 45 || $0 == 95
        }) else { return nil }
        return value
    }
}

public struct MobileShareClaim: Sendable {
    public let serverName: String
    public let expiresAt: Date
    private let socketURL: URL
    private let instance: CloudSSHInstanceOrigin
    private let access: MobileAccessSession?

    private struct Reply: Decodable { let wsUrl, serverName: String; let sessionExpiresAt: Int64 }

    package init(instance: CloudSSHInstanceOrigin, body: Data, expectedShareRef: String, now: Date = .now,
                 access: MobileAccessSession? = nil) throws {
        guard (access?.instance ?? instance) == instance, body.count <= 4096,
              let reply = try? JSONDecoder().decode(Reply.self, from: body) else {
            throw MobileShareError.invalidResponse
        }
        let prefix = "wss://" + instance.value.dropFirst("https://".count) + "/api/ssh?"
        let expires = Date(timeIntervalSince1970: Double(reply.sessionExpiresAt) / 1000)
        guard reply.wsUrl.hasPrefix(prefix), let parts = URLComponents(string: reply.wsUrl),
              parts.fragment == nil, let fields = parts.queryItems, fields.count == 2,
              let ref = fields.first(where: { $0.name == "share_ref" })?.value, ref == expectedShareRef,
              MobileBase64.decode(ref, length: 32) != nil,
              let ticket = fields.first(where: { $0.name == "share_ticket" })?.value, MobileShareInvite.validToken(ticket) != nil,
              (1...512).contains(reply.serverName.utf8.count), expires > now, expires.timeIntervalSince(now) <= 7_320 else {
            throw MobileShareError.invalidResponse
        }
        // Build both sockets from the trusted origin and decoded fields.
        self.socketURL = try Self.url(instance: instance, fields: [
            .init(name: "share_ref", value: ref), .init(name: "share_ticket", value: ticket),
            .init(name: "sftp_native", value: "1")
        ])
        self.instance = instance
        self.access = access
        self.serverName = reply.serverName
        self.expiresAt = expires
    }

    public func initialRequest() async throws -> URLRequest { try await request(socketURL) }

    public func resumeRequest(device: MobileShareDevice, sessionID: String, token: String, columns: Int, rows: Int) async throws -> URLRequest {
        let prefix = "share-session:"
        guard sessionID.hasPrefix(prefix), UUID(uuidString: String(sessionID.dropFirst(prefix.count))) != nil,
              MobileShareInvite.validToken(token) != nil, (2...1000).contains(columns), (2...1000).contains(rows) else {
            throw MobileShareError.invalidResponse
        }
        let challenge = try device.challenge(sessionID: sessionID)
        return try await request(Self.url(instance: instance, fields: [
            .init(name: "session", value: sessionID), .init(name: "resume_token", value: token),
            .init(name: "cols", value: String(columns)), .init(name: "rows", value: String(rows)),
            .init(name: "did_nonce", value: challenge.nonce), .init(name: "did_ts", value: String(challenge.timestamp)),
            .init(name: "did_sig", value: challenge.signature)
        ]))
    }

    public func sftpRequest(attachment: String, sessionID: String, device: MobileShareDevice,
                            now: Date = .now) async throws -> URLRequest {
        let endpoint = "wss://" + instance.value.dropFirst("https://".count) + "/api/ssh/sftp"
        let prefix = "share-session:"
        guard now < expiresAt, sessionID.hasPrefix(prefix),
              UUID(uuidString: String(sessionID.dropFirst(prefix.count))) != nil,
              attachment.utf8.count <= 512, attachment.hasPrefix(endpoint + "?"),
              var parts = URLComponents(string: endpoint),
              let received = URLComponents(string: attachment), received.fragment == nil,
              let fields = received.queryItems, fields.count == 2,
              fields.first(where: { $0.name == "session" })?.value == sessionID,
              let token = fields.first(where: { $0.name == "token" })?.value,
              UUID(uuidString: token) != nil else {
            throw MobileShareError.invalidResponse
        }
        let proof = try device.signChallenge(context: "cloudssh-sftp-attach:v1:\(sessionID):\(token)", now: now)
        parts.queryItems = [
            .init(name: "session", value: sessionID), .init(name: "token", value: token),
            .init(name: "did_nonce", value: proof.nonce), .init(name: "did_ts", value: String(proof.timestamp)),
            .init(name: "did_sig", value: proof.signature)
        ]
        guard let url = parts.url else { throw MobileShareError.invalidResponse }
        return try await request(url)
    }

    public func socketSession() -> URLSession {
        URLSession(configuration: shareConfiguration(), delegate: RejectRedirects(), delegateQueue: nil)
    }

    private func request(_ url: URL) async throws -> URLRequest {
        var request = URLRequest(url: url)
        request.setValue(instance.value, forHTTPHeaderField: "Origin")
        return try await authorizeShareRequest(request, instance: instance, access: access)
    }

    private static func url(instance: CloudSSHInstanceOrigin, fields: [URLQueryItem]) throws -> URL {
        let endpoint = "wss://" + instance.value.dropFirst("https://".count) + "/api/ssh"
        guard var parts = URLComponents(string: endpoint) else { throw MobileShareError.invalidResponse }
        parts.queryItems = fields
        guard let url = parts.url else { throw MobileShareError.invalidResponse }
        return url
    }
}

public struct MobileShareDevice: Sendable {
    private enum Key: Sendable {
        case enclave(SecureEnclave.P256.Signing.PrivateKey)
        case inMemory(P256.Signing.PrivateKey)
    }
    private let key: Key

    public init() {
        if SecureEnclave.isAvailable, let enclaveKey = try? SecureEnclave.P256.Signing.PrivateKey() {
            key = .enclave(enclaveKey)
        } else {
            key = .inMemory(.init())
        }
    }

    public var publicKey: String {
        switch key {
        case .enclave(let key): MobileBase64.encode(key.publicKey.derRepresentation)
        case .inMemory(let key): MobileBase64.encode(key.publicKey.derRepresentation)
        }
    }

    public func challenge(sessionID: String, now: Date = .now) throws -> (nonce: String, timestamp: Int64, signature: String) {
        try signChallenge(context: "cloudssh-resume:v1:\(sessionID)", now: now)
    }

    fileprivate func signChallenge(context: String, now: Date) throws -> (nonce: String, timestamp: Int64, signature: String) {
        let nonce = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
        let timestamp = Int64(now.timeIntervalSince1970 * 1000)
        let message = "\(context):\(nonce):\(timestamp)"
        let bytes = Data(message.utf8)
        let signature = switch key {
        case .enclave(let key): try key.signature(for: bytes)
        case .inMemory(let key): try key.signature(for: bytes)
        }
        return (nonce, timestamp, MobileBase64.encode(signature.rawRepresentation))
    }
}

private func authorizeShareRequest(_ input: URLRequest, instance: CloudSSHInstanceOrigin,
                                   access: MobileAccessSession?) async throws -> URLRequest {
    try Task.checkCancellation()
    guard let access else { return input }
    guard access.instance == instance else { throw MobileShareError.invalidResponse }
    let token = try await access.bearer()
    try Task.checkCancellation()
    var request = input
    request.setValue("Bearer " + token, forHTTPHeaderField: "Authorization")
    return request
}

private func shareConfiguration() -> URLSessionConfiguration {
    let configuration = URLSessionConfiguration.ephemeral
    configuration.httpShouldSetCookies = false
    configuration.httpCookieStorage = nil
    configuration.urlCredentialStorage = nil
    configuration.urlCache = nil
    configuration.requestCachePolicy = .reloadIgnoringLocalCacheData
    configuration.timeoutIntervalForRequest = 10
    return configuration
}
