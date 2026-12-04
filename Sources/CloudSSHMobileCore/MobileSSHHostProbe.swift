import Foundation

public struct MobileSSHHostProbeEnvelope: Decodable, Sendable {
    let nonce: String
    let expiresAtMS: Int64
    let box: MobileSSHEnvelope
}

extension CloudMobileAPI {
    public func requestSSHHostProbe(device: MobileDeviceIdentity, server: CloudServer,
                                    recipientKey: String) async throws -> MobileSSHHostProbeEnvelope {
        guard server.canInspectSavedHost, MobileBase64.decode(recipientKey, length: 65) != nil else {
            throw MobileCloudError.unsupportedServer
        }
        let body = try JSONEncoder().encode(SSHHostProbeRequest(revision: server.revision, recipientKey: recipientKey))
        return try await request("servers/\(server.id)/host-probe", method: "POST", device: device, body: body,
                                 limit: MobileSSHRecipient.routeResponseLimit)
    }

    public func saveSSHHostFingerprint(device: MobileDeviceIdentity, server: CloudServer,
                                       previous: SSHFingerprint?, observed: SSHFingerprint) async throws {
        guard server.canInspectSavedHost, previous != observed else { throw MobileCloudError.unsupportedServer }
        let body = try JSONEncoder().encode(SSHHostPinRequest(revision: server.revision, previous: previous?.value,
                                                             fingerprint: observed.value))
        let _: SSHHostPinReply = try await request("servers/\(server.id)/host-pin", method: "PUT", device: device, body: body,
                                                  limit: 4_096)
    }
}

private struct SSHHostProbeRequest: Encodable { let revision, recipientKey: String }
private struct SSHHostPinReply: Decodable {}
private struct SSHHostPinRequest: Encodable {
    let revision: String
    let previous: String?
    let fingerprint: String

    private enum CodingKeys: CodingKey { case revision, expectedFingerprint, fingerprint }

    func encode(to encoder: any Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(revision, forKey: .revision)
        try container.encode(previous, forKey: .expectedFingerprint)
        try container.encode(fingerprint, forKey: .fingerprint)
    }
}
