import Foundation

public struct MobileRDPTunnelProbeEnvelope: Decodable, Sendable, CustomStringConvertible {
    let nonce: String
    public let expiresAtMS: Int64
    let box: MobileSSHEnvelope
    public var description: String { "MobileRDPTunnelProbeEnvelope(<redacted>)" }
    static let plaintextLimit = 2048
}

public struct MobileRDPTunnelProbeTarget: Decodable, Sendable, CustomStringConvertible {
    public let host: String
    public let tunnelAccess: MobileRDPCredentials.TunnelAccess?
    public var description: String { "MobileRDPTunnelProbeTarget(<redacted>)" }

    public init(from decoder: any Decoder) throws {
        let fields = try decoder.container(keyedBy: Field.self)
        guard fields.allKeys.allSatisfy({ ["host", "tunnelAccess"].contains($0.stringValue) }) else {
            throw MobileCloudError.invalidResponse
        }
        host = try fields.decode(String.self, forKey: Field(stringValue: "host"))
        tunnelAccess = try fields.decodeIfPresent(MobileRDPCredentials.TunnelAccess.self, forKey: Field(stringValue: "tunnelAccess"))
    }

    private struct Field: CodingKey {
        let stringValue: String
        var intValue: Int? { nil }
        init(stringValue: String) { self.stringValue = stringValue }
        init?(intValue: Int) { return nil }
    }
}

public struct MobileRDPPeerProbeTicket: Decodable, Sendable, CustomStringConvertible {
    public let ticket: String
    public let revision: Int
    public let expiresAtMS: Int64
    public var description: String { "MobileRDPPeerProbeTicket(<redacted>)" }

    func validate(server: CloudWindowsServer, nowMS: Int64) throws {
        guard revision == server.revision, MobileWindowsProfileContract.validFingerprint(ticket),
              nowMS >= 0, nowMS < expiresAtMS, expiresAtMS <= MobileDeviceChallenge.maximumSafeMilliseconds,
              expiresAtMS - nowMS <= 45_000 else { throw MobileCloudError.invalidResponse }
    }
}

extension CloudMobileAPI {
    /// Issuance and one-use redemption both require the paired device's signature.
    public func rdpTunnelProbe(device: MobileDeviceIdentity, server: CloudWindowsServer,
                               recipientKey: String) async throws -> MobileRDPTunnelProbeEnvelope {
        guard server.supportsNativeTunnel, server.hasAccessToken != nil,
              MobileWindowsProfileContract.validServer(server), MobileBase64.decode(recipientKey, length: 65) != nil else {
            throw MobileCloudError.unsupportedServer
        }
        let path = "rdp/\(server.id)/tunnel-probe"
        let grant: MobileRDPPeerProbeTicket = try await request(path, method: "POST", device: device,
            body: JSONEncoder().encode(TunnelProbeRequest(revision: server.revision, recipientKey: recipientKey)), limit: 4096)
        try grant.validate(server: server, nowMS: Int64(Date().timeIntervalSince1970 * 1000))
        try Task.checkCancellation()
        let envelope: MobileRDPTunnelProbeEnvelope = try await request(path + "-redeem", method: "POST", device: device,
            body: JSONEncoder().encode(TunnelProbeRequest(revision: server.revision, recipientKey: recipientKey,
                                                           ticket: grant.ticket)), limit: 4096)
        guard envelope.expiresAtMS == grant.expiresAtMS else { throw MobileCloudError.invalidResponse }
        return envelope
    }

    public func rdpPeerProbeTicket(device: MobileDeviceIdentity, server: CloudWindowsServer) async throws -> MobileRDPPeerProbeTicket {
        try validatePeerProbe(server)
        let grant: MobileRDPPeerProbeTicket = try await request("rdp/\(server.id)/peer-probe-ticket", method: "POST",
            device: device, body: JSONEncoder().encode(PeerProbeRequest(revision: server.revision)), limit: 4096)
        try grant.validate(server: server, nowMS: Int64(Date().timeIntervalSince1970 * 1000))
        return grant
    }

    func validatePeerProbe(_ server: CloudWindowsServer) throws {
        guard server.route == .connector, server.supportsNativeConnector, MobileWindowsProfileContract.validServer(server) else {
            throw MobileCloudError.unsupportedServer
        }
    }

    private struct TunnelProbeRequest: Encodable {
        let revision: Int
        let recipientKey: String
        var ticket: String? = nil
    }
    private struct PeerProbeRequest: Encodable { let revision: Int }
}
