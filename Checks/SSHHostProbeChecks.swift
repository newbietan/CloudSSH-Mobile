import CloudSSHMobileCore
import CryptoKit
import Foundation

func checkSSHHostProbeContract() throws {
    let instance = try CloudSSHInstanceOrigin("https://example.test")
    let account = "AAECAwQFBgcICQoLDA0ODw", device = "UFFSU1RVVldYWVpbXF1eXw"
    let wrongDevice = "EBESExQVFhcYGRobHB0eHw"
    let expires: Int64 = 1_800_000_030_000
    let nonce = Data(repeating: 31, count: 32)
    let revision = probeBase64(Data(repeating: 7, count: 32))
    let host = "same-endpoint.example.test", gateway = "gateway.example.test"
    let prefixPin = SSHFingerprint(publicKeyBlob: Data([1]))
    let targetPin = SSHFingerprint(publicKeyBlob: Data([2]))
    let receiverScalar = Data(repeating: 0, count: 31) + Data([2])
    let recipient = try MobileSSHRecipient(rawRepresentation: receiverScalar)
    let sender = try P256.KeyAgreement.PrivateKey(rawRepresentation: Data(repeating: 0, count: 31) + Data([3]))
    let recipientPublicKey = try P256.KeyAgreement.PrivateKey(rawRepresentation: receiverScalar).publicKey
    let shared = try sender.sharedSecretFromKeyAgreement(with: recipientPublicKey)
    let senderKey = probeBase64(sender.publicKey.x963Representation)
    let card: [String: Any] = ["id": 19, "name": "Target fixture", "host": host, "port": 22, "authMethod": "password",
        "tags": [], "status": "unsupported", "routeStatus": "ready", "jumpServerID": 5, "hostProbe": true,
        "revision": revision, "editRevision": revision]
    let target: [String: Any] = ["id": 19, "host": host, "port": 22, "expectedFingerprint": targetPin.value]
    let leg: [String: Any] = ["id": 5, "host": host, "port": 22, "username": "fixture", "authMethod": "password",
        "expectedFingerprint": prefixPin.value, "password": ""]
    let ready = ["target": target, "preceding": [leg]] as [String: Any]

    func server(_ fields: [String: Any]) throws -> CloudServer {
        try JSONDecoder().decode(CloudServer.self, from: JSONSerialization.data(withJSONObject: fields))
    }
    func wireEnvelope(_ payload: [String: Any], purpose: String) throws -> Data {
        let aad = Data([purpose, instance.value, account, device, "19", revision, probeBase64(nonce), String(expires),
                        recipient.publicKey, senderKey].joined(separator: "\n").utf8)
        let key = shared.hkdfDerivedSymmetricKey(using: SHA256.self, salt: nonce, sharedInfo: aad, outputByteCount: 32)
        let iv = Data(repeating: 17, count: 12)
        let plaintext = try JSONSerialization.data(withJSONObject: payload)
        let sealed = try AES.GCM.seal(plaintext, using: key, nonce: AES.GCM.Nonce(data: iv), authenticating: aad)
        let json: [String: Any] = ["nonce": probeBase64(nonce), "expiresAtMS": expires, "box": [
            "version": 1, "senderKey": senderKey, "iv": probeBase64(iv), "ciphertext": probeBase64(sealed.ciphertext + sealed.tag),
        ] as [String: Any]]
        return try JSONSerialization.data(withJSONObject: json)
    }
    func seal(_ payload: [String: Any], purpose: String = "cloudssh-mobile-ssh-host-probe-v1") throws -> MobileSSHHostProbeEnvelope {
        try JSONDecoder().decode(MobileSSHHostProbeEnvelope.self, from: wireEnvelope(payload, purpose: purpose))
    }
    func open(_ envelope: MobileSSHHostProbeEnvelope, card fields: [String: Any]? = nil,
              accountID: String? = nil, deviceID: String? = nil, now: Int64? = nil) throws -> MobileSSHHostProbe {
        return try recipient.openHostProbe(envelope, instance: instance, account: accountID ?? account, device: deviceID ?? device,
                                           server: server(fields ?? card), nowMS: now ?? expires - 30_000)
    }
    func replacing(_ fields: [String: Any], _ updates: [String: Any]) -> [String: Any] {
        fields.merging(updates) { _, value in value }
    }

    // Independent Node ECDH/HKDF/AES-GCM fixture using the public P-256 scalars above.
    let packet = #"{"nonce":"Hx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8","expiresAtMS":1800000030000,"box":{"version":1,"senderKey":"BF7L5NGmMwpEyPfvlR1L8WXmxrch762phftBZhvG5_1shzRkDEmY_343SwbOGmSi7NgqsDY4T7g9mnmxJ6J9UDI","iv":"ERERERERERERERER","ciphertext":"4pZTvbmbyzjbpbIIvB5kzRdORBMve4YHYHx9EU3VjMiY66wyWfsfRuNjVjET6AKs0jHaK8rstr47J4isRO0iPQ-bCir2SGg4q_8yoA9XefvPD7AhyBQ_k27kSOT7NJHIbVd28USav4FLlaVZP_lc5X4lsaeJr3EjC4AXCD46My7XHl9xVBvxFag30hZO0MJS-wHKVLCDHIUy-RfIPnw2LVdP_wL70umrhX1mKi0eF-5-4h1JPkD5E0Qno0Z-XjKfAmdmj_WB2JXhW3lnb9ybp3d5L84uuGAj5UesfWybLVVUkJPQt4qi4LcGjBp4LCJ5G5wVywOzilybInW0-YVJ-yA57Z4-d6NGdRzbs_1S5aoEc6q69Zbf47oNAghDPhF-6t493GwSn1a5JNJUUhXI-zUV7Vk8FFsCBjreuRQGKA-3LilmGufgC59CJHOj1XHYwkrohxtYYrvhArh1LzSPE2J2rqPncoKb"}}"#
    let valid = try JSONDecoder().decode(MobileSSHHostProbeEnvelope.self, from: Data(packet.utf8))
    let opened = try open(valid)
    try require(opened.address == opened.preceding.first?.profile.address && opened.preceding.map(\.serverID) == [5] &&
                opened.preceding.first?.password == "" && opened.expectedFingerprint == targetPin && opened.tunnel == nil,
                "distinct saved IDs can share an endpoint; the selected probe has no SSH login")

    try requireError(MobileCloudError.invalidResponse) { try open(valid, deviceID: wrongDevice) }
    try requireError(MobileCloudError.invalidResponse) { try open(valid, accountID: wrongDevice) }
    try requireError(MobileCloudError.invalidResponse) { try open(valid, now: expires) }
    try requireError(MobileCloudError.invalidResponse) { try open(valid, now: expires - 45_001) }
    let otherPurpose = try seal(ready, purpose: "cloudssh-mobile-ssh-route-v2")
    try requireError(MobileCloudError.invalidResponse) { try open(otherPurpose) }
    let otherRevision = probeBase64(Data(repeating: 8, count: 32))
    try requireError(MobileCloudError.invalidResponse) { try open(valid, card: replacing(card, ["revision": otherRevision])) }

    let changes: [[String: Any]] = [
        ["target": replacing(target, ["id": 20])],
        ["target": replacing(target, ["id": 5])],
        ["target": replacing(target, ["host": "other.example.test"])],
        ["target": replacing(target, ["port": 2222])],
        ["target": replacing(target, ["username": "never-sent", "password": "not-a-login"])],
        ["target": ["id": 19, "host": host, "port": 22]],
        ["target": replacing(target, ["expectedFingerprint": NSNull()])],
        ["preceding": [replacing(leg, ["id": 6])]],
        ["preceding": [replacing(leg, ["id": 19])]],
        ["preceding": [replacing(leg, ["targetPassword": "unexpected"])]],
        ["login": leg],
    ]
    for change in changes {
        let malformed = try seal(replacing(ready, change))
        try requireError(MobileCloudError.invalidResponse) { try open(malformed) }
    }

    let unverified = replacing(card, ["routeStatus": "host_unverified"])
    let earlyTarget = replacing(target, ["id": 5, "expectedFingerprint": NSNull()])
    let firstHop = try seal(replacing(ready, ["target": earlyTarget, "preceding": []]))
    let early = try open(firstHop, card: unverified)
    try require(early.expectedFingerprint == nil && early.preceding.isEmpty, "probe the first unverified jump without its credential")
    let wrongUpstream = try seal(replacing(ready, ["target": replacing(earlyTarget, ["id": 11])]))
    try requireError(MobileCloudError.invalidResponse) { try open(wrongUpstream, card: unverified) }

    var tunnelCard = replacing(card, ["tunnelStatus": "ready", "tunnelHost": gateway])
    tunnelCard.removeValue(forKey: "routeStatus")
    tunnelCard.removeValue(forKey: "jumpServerID")
    let access = ["clientId": "fixture-access-id", "clientSecret": "fixture-access-secret"]
    let tunnel = ["host": gateway, "access": access] as [String: Any]
    let tunnelBody = replacing(ready, ["preceding": [], "tunnel": tunnel])
    let tunnelProbe = try seal(tunnelBody)
    let tunneled = try open(tunnelProbe, card: tunnelCard)
    try require(tunneled.address.host.value == host && tunneled.tunnel?.host == gateway && tunneled.tunnel?.access?.clientID == access["clientId"],
                "Tunnel carrier Access and the SSH host key use distinct endpoints")
    try requireError(MobileCloudError.invalidResponse) { try open(tunnelProbe) }
    let wrongGateway = try seal(replacing(tunnelBody, ["tunnel": replacing(tunnel, ["host": "other-gateway.example.test"])]))
    try requireError(MobileCloudError.invalidResponse) { try open(wrongGateway, card: tunnelCard) }
    let extraSecret = try seal(replacing(tunnelBody, ["tunnel": replacing(tunnel, ["access":
        replacing(access, ["password": "unexpected SSH login"])])]))
    try requireError(MobileCloudError.invalidResponse) { try open(extraSecret, card: tunnelCard) }

    var caCard = replacing(card, ["sshCaStatus": "ready", "routeStatus": "unsupported"])
    let caTarget = replacing(target, ["username": "unix-account", "authMethod": "cloudflare-ca",
                                      "certificate": "fixture-signed-certificate"])
    let caRoute = ["route": [leg, caTarget]]
    func caSeal(_ payload: [String: Any], purpose: String = "cloudssh-mobile-ssh-ca-v1") throws -> MobileSSHCAEnvelope {
        try JSONDecoder().decode(MobileSSHCAEnvelope.self, from: wireEnvelope(payload, purpose: purpose))
    }
    func openCA(_ envelope: MobileSSHCAEnvelope, fields: [String: Any], origin: CloudSSHInstanceOrigin? = nil,
                deviceID: String? = nil, now: Int64? = nil) throws -> MobileSSHCredential {
        try recipient.openSSHCA(envelope, instance: origin ?? instance, account: account, device: deviceID ?? device,
                                server: server(fields), nowMS: now ?? expires - 30_000)
    }
    let sealedRoute = try caSeal(caRoute)
    let ca = try openCA(sealedRoute, fields: caCard)
    try require(ca.target.privateKey == nil && ca.target.password == nil && ca.target.certificate == "fixture-signed-certificate" &&
                ca.target.profile.authentication == .publicKey && ca.target.profile.username == "unix-account" &&
                ca.target.fingerprint == targetPin && ca.jumpHosts.first?.password == "" &&
                ca.target.profile.jumpServerID == ca.jumpHosts.first?.profile.id,
                "the signed route binds the ephemeral certificate separately from saved jump credentials")
    try requireError(MobileCloudError.invalidResponse) { try openCA(sealedRoute, fields: caCard, deviceID: wrongDevice) }
    try requireError(MobileCloudError.invalidResponse) {
        try openCA(sealedRoute, fields: caCard, origin: CloudSSHInstanceOrigin("https://other.example.test"))
    }
    try requireError(MobileCloudError.invalidResponse) { try openCA(sealedRoute, fields: caCard, now: expires) }
    for wrongCard in [["revision": otherRevision], ["sshCaStatus": "host_unverified"], ["jumpServerID": 7]] as [[String: Any]] {
        try requireError(MobileCloudError.invalidResponse) { try openCA(sealedRoute, fields: replacing(caCard, wrongCard)) }
    }
    let otherCAContext = try caSeal(caRoute, purpose: "cloudssh-mobile-ssh-route-v2")
    try requireError(MobileCloudError.invalidResponse) { try openCA(otherCAContext, fields: caCard) }
    for wrongTarget in [["id": 20], ["host": "other.example.test"], ["port": 2200], ["authMethod": "publickey"],
                        ["certificate": ""], ["password": "unexpected-target-credential"], ["privateKey": NSNull()]] as [[String: Any]] {
        let malformedCA = try caSeal(["route": [leg, replacing(caTarget, wrongTarget)]])
        try requireError(MobileCloudError.invalidResponse) { try openCA(malformedCA, fields: caCard) }
    }
    let duplicateID = try caSeal(["route": [replacing(leg, ["id": 19]), caTarget]])
    try requireError(MobileCloudError.invalidResponse) { try openCA(duplicateID, fields: caCard) }
    let caAsJump = try caSeal(["route": [replacing(caTarget, ["id": 5]), caTarget]])
    try requireError(MobileCloudError.invalidResponse) { try openCA(caAsJump, fields: caCard) }

    caCard.removeValue(forKey: "routeStatus")
    caCard.removeValue(forKey: "jumpServerID")
    let direct = try caSeal(["route": [caTarget]])
    try require(try openCA(direct, fields: caCard).jumpHosts.isEmpty, "direct CA envelope opens without jump credentials")
    let tunnelRoute = try caSeal(["route": [caTarget], "tunnel": tunnel])
    try requireError(MobileCloudError.invalidResponse) { try openCA(tunnelRoute, fields: caCard) }
    let caTunnelCard = replacing(caCard, ["tunnelStatus": "unsupported", "tunnelHost": gateway])
    let caTunnel = try openCA(tunnelRoute, fields: caTunnelCard)
    try require(caTunnel.target.tunnel?.host == gateway && caTunnel.target.tunnel?.access?.clientID == access["clientId"],
                "the CA envelope binds its separate carrier to the saved Tunnel")
    try requireError(MobileCloudError.invalidResponse) {
        try openCA(tunnelRoute, fields: replacing(caTunnelCard, ["tunnelHost": "other-gateway.example.test"]))
    }
}

private func probeBase64(_ data: Data) -> String {
    data.base64EncodedString().replacingOccurrences(of: "=", with: "").replacingOccurrences(of: "+", with: "-")
        .replacingOccurrences(of: "/", with: "_")
}
