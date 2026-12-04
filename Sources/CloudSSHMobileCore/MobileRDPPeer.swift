import Foundation

public struct MobileRDPPeerEnvelope: Decodable, Sendable, CustomStringConvertible {
    let ticket: String
    let revision: Int
    let nonce: String
    let expiresAtMS: Int64
    let box: MobileSSHEnvelope

    public var description: String { "MobileRDPPeerEnvelope(<redacted>)" }
    static let plaintextLimit = 8 * 1024
}

public struct MobileRDPPeerCredentials: Sendable, CustomStringConvertible {
    public let ticket: String
    public let expectedFingerprint: String
    public let login: MobileRDPCredentials.Login

    public var description: String { "MobileRDPPeerCredentials(<redacted>)" }
}

extension CloudMobileAPI {
    public static let rdpPeerSubprotocol = "cloudssh-rdp-peer-v2"

    public func rdpPeerTicket(device: MobileDeviceIdentity, server: CloudWindowsServer,
                              recipientKey: String) async throws -> MobileRDPPeerEnvelope {
        try validatePeer(server)
        guard MobileBase64.decode(recipientKey, length: 65) != nil else { throw MobileCloudError.invalidResponse }
        let body = try JSONEncoder().encode(PeerTicketRequest(revision: server.revision, recipientKey: recipientKey))
        return try await request("rdp/\(server.id)/peer-ticket", method: "POST", device: device, body: body, limit: 12 * 1024)
    }

    /// Supply this request to an ephemeral WebSocket session that rejects redirects and checks the negotiated subprotocol.
    public func makeRDPPeerWebSocketRequest(device: MobileDeviceIdentity, server: CloudWindowsServer) async throws -> URLRequest {
        try validatePeer(server)
        return try await makePeerRequest(device: device, server: server, resource: "peer-session")
    }

    public func makeRDPPeerProbeWebSocketRequest(device: MobileDeviceIdentity, server: CloudWindowsServer) async throws -> URLRequest {
        try validatePeerProbe(server)
        return try await makePeerRequest(device: device, server: server, resource: "peer-probe-session")
    }

    private func makePeerRequest(device: MobileDeviceIdentity, server: CloudWindowsServer, resource: String) async throws -> URLRequest {
        guard device.instance == instance else { throw MobileCloudError.invalidResponse }
        let target = "/api/mobile/v1/rdp/\(server.id)/\(resource)"
        guard var parts = URLComponents(string: instance.value + target) else { throw MobileCloudError.invalidResponse }
        parts.scheme = "wss"
        guard let url = parts.url else { throw MobileCloudError.invalidResponse }
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 8)
        request.httpMethod = "GET"
        request.setValue(Self.rdpPeerSubprotocol, forHTTPHeaderField: "Sec-WebSocket-Protocol")
        return try await device.authenticate(request, target: target, body: Data())
    }

    public func renewRDPPeer(device: MobileDeviceIdentity, server: CloudWindowsServer, lease: String) async throws {
        try validatePeer(server)
        guard UUID(uuidString: lease) != nil, lease == lease.lowercased() else { throw MobileCloudError.invalidResponse }
        let body = try JSONEncoder().encode(PeerRenewal(lease: lease))
        let reply: PeerRenewalReply = try await request("rdp/\(server.id)/peer-renew", method: "POST", device: device, body: body, limit: 4096)
        guard reply.ok else { throw MobileCloudError.rejected }
    }

    private func validatePeer(_ server: CloudWindowsServer) throws {
        guard server.supportsNativeConnector, server.hasLogin, UUID(uuidString: server.id) != nil,
              server.id == server.id.lowercased(), (1...9_007_199_254_740_991).contains(server.revision) else {
            throw MobileCloudError.unsupportedServer
        }
        guard server.verifiedFingerprint != nil else { throw MobileCloudError.hostUnverified }
    }

    private struct PeerTicketRequest: Encodable {
        let revision: Int
        let recipientKey: String
    }
    private struct PeerRenewal: Encodable { let lease: String }
    private struct PeerRenewalReply: Decodable { let ok: Bool }
}
