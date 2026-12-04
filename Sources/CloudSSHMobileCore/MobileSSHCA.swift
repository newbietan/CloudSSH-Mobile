import Foundation

public struct MobileSSHCAEnvelope: Decodable, Sendable {
    let nonce: String
    let expiresAtMS: Int64
    let box: MobileSSHEnvelope
}

extension CloudMobileAPI {
    public func requestSSHCA(device: MobileDeviceIdentity, server: CloudServer, recipientKey: String,
                             publicKey: String) async throws -> MobileSSHCAEnvelope {
        guard server.sshCaStatus == .ready, server.connectionStatus == .ready else {
            throw MobileCloudError.unsupportedServer
        }
        let fields = publicKey.split(separator: " ", omittingEmptySubsequences: false)
        guard publicKey.utf8.count <= 160, fields.count == 2, fields.first == "ecdsa-sha2-nistp256",
              let key = Data(base64Encoded: String(fields[1])), key.count == 104,
              key.base64EncodedString() == String(fields[1]), MobileBase64.decode(recipientKey, length: 65) != nil else {
            throw MobileCloudError.invalidResponse
        }
        let body = try JSONEncoder().encode(SSHCARequest(revision: server.revision, recipientKey: recipientKey, publicKey: publicKey))
        return try await request("servers/\(server.id)/ssh-ca", method: "POST", device: device, body: body,
                                 limit: MobileSSHRecipient.routeResponseLimit, requestTimeout: 25)
    }
}

private struct SSHCARequest: Encodable { let revision, recipientKey, publicKey: String }
