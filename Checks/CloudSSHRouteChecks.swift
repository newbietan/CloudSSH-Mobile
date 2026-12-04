import CloudSSHMobileCore
import Foundation

func checkCloudSSHRouteContract() throws {
    let origin = try CloudSSHInstanceOrigin("https://example.test")
    let fixture = #"{"id":3,"name":"Jumped key fixture","host":"node.example.com","port":22,"authMethod":"publickey","tags":[],"os":null,"status":"unsupported","routeStatus":"ready","revision":"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc","editRevision":"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc"}"#
    let server = try JSONDecoder().decode(CloudServer.self, from: Data(fixture.utf8))
    try require(server.status == .unsupported && server.connectionStatus == .ready, "the legacy display still fails closed")
    // Public interop vector generated with Node P-256 (recipient scalar 2, sender scalar 3).
    let json = #"{"version":1,"senderKey":"BF7L5NGmMwpEyPfvlR1L8WXmxrch762phftBZhvG5_1shzRkDEmY_343SwbOGmSi7NgqsDY4T7g9mnmxJ6J9UDI","iv":"ExMTExMTExMTExMT","ciphertext":"houZ9YE9ZIiXR43kz7-lLHgSDCvGYI4AGSZs8vUdiD61xaywzgaXKcNBrs7eAFv8ogqSCwWaVq6SOg8w4eX4yj9w4w0NgZBD96O6w-1_F1WQavhFtUa6SA7jeAIQz5QhWQBRQ7QA4ydXdImZdhGYkDO-YNNQcUEDUPhd4pKH9m8iTrURRtlv-RGo74ssQJRGb3e-i4uOy68p-rEewIXxh0sBHmcixRM7Vl9VTZ6Qzf7ETBM8W79j920qqHZY01KdelqF6IEFTQQRc75BQDs2jN6RsY6MdLwMhjbo29Q7AI9mKsZ5KTi346oMovoqOfdBWtP-8719GXGpxcNTJVvqzuaaok8RIPbFSW-Aano7CoL7brW-EJsKuOZt5JuVJQV5QXqcxWXw58K9j9GJk34O1olf1k0HL_0bTePY_Y-x5VsWDuGwKJMAAWxeeFXh32lyQoADUokm-FTlsaKPLu09GYUjeyLgstn8wqJyJsooPOotiwyTLMWVfqEhKsSCeJny3CPbUEVH6qxm4EM4jpSZCX9iPtZILoYWJ9ay9s0L-uvYvFDR-mDEI-vvHuH2aga0YhJUdYCtcLeh8a0gnTLQvIA-Od_AHFtC5vuM4iiyzqGkIyYD3JDcjUCjDuAzD1rBi1XTmhYsQICTSAPw_0i8PiX7gZ7JoCZxwjm8rCVeQRvDMBMvKQBniiRfgW9fiuhHDaDXR8oPTEj0VWUlSxH5QO2zZ3dEMl8w4V9hP5WHbVBCe9fl47kCoDTzXMCRUosuzLnifGcIZ26rg46LycbcZREV9qqorg"}"#
    let box = try JSONDecoder().decode(MobileSSHEnvelope.self, from: Data(json.utf8))
    var scalar = Data(count: 32)
    scalar[31] = 2
    let receiver = try MobileSSHRecipient(rawRepresentation: scalar)
    let expires: Int64 = 1_800_000_030_000
    let challenge = try MobileDeviceChallenge(instance: origin, operation: .sshConnect,
        deviceID: "UFFSU1RVVldYWVpbXF1eXw", nonce: "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8", expiresAtMS: expires)
    let account = "AAECAwQFBgcICQoLDA0ODw"
    func take(_ selected: CloudServer) throws -> MobileSSHCredential {
        try receiver.open(box, accountId: account, server: selected, challenge: challenge, nowMS: expires - 30_000)
    }
    let login = try take(server)
    let route = login.route
    try require(route.count == 3 && login.jumpHosts.count == 2, "the authenticated order retains all hops")
    try require(route.map(\.profile.address.host.value) == ["outer.example", "inner.example", "node.example.com"], "hop addresses come from the encrypted route")
    try require(route.map(\.profile.jumpServerID) == [nil, route[0].profile.id, route[1].profile.id], "the route cannot dial a different hop")
    try require(route.map(\.profile.authentication) == [.password, .none, .publicKey] && route[0].password == "", "the empty password is distinct from none")
    try require(route.map(\.fingerprint.value).count == Set(route.map(\.fingerprint.value)).count, "each hop has its own expected pin")
    try require(login.target.privateKey == "private-key-fixture" && login.target.certificate == "certificate-fixture",
                "the selected certificate is scoped to its private key")
    for changed in [fixture.replacingOccurrences(of: "node.example.com", with: "mismatched.example"),
                    fixture.replacingOccurrences(of: #""routeStatus":"ready","#, with: ""),
                    fixture.replacingOccurrences(of: #""routeStatus":"ready""#, with: #""routeStatus":"host_unverified""#)] {
        let selected = try JSONDecoder().decode(CloudServer.self, from: Data(changed.utf8))
        try requireError(MobileCloudError.invalidResponse) { try take(selected) }
    }
    try checkCloudSSHTunnelContract(receiver, account: account, challenge: challenge, now: expires - 30_000)
}

private func checkCloudSSHTunnelContract(_ receiver: MobileSSHRecipient, account: String,
                                         challenge: MobileDeviceChallenge, now: Int64) throws {
    let card = #"{"id":4,"name":"Tunnel target","host":"ssh-origin.example.test","port":2222,"authMethod":"password","tags":[],"status":"unsupported","tunnelStatus":"ready","tunnelHost":"ssh-gateway.example.test","revision":"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc","editRevision":"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc"}"#
    // Independent Node vector using the same public P-256 fixture scalars.
    let encrypted = #"{"version":1,"senderKey":"BF7L5NGmMwpEyPfvlR1L8WXmxrch762phftBZhvG5_1shzRkDEmY_343SwbOGmSi7NgqsDY4T7g9mnmxJ6J9UDI","iv":"GhoaGhoaGhoaGhoa","ciphertext":"tG_i4eGqPl2tcsELgkLY5g1n7kb1Okzwq4ONBxK8Pzg45bnCfuRa5vw1xoQWXKNrz6CTJrECa5HYqRX_lYrHUN1BLIKc_9w-hgY7rOHc7lOizNTgOGCU-Sf-Bi-NM82IDEa54WFrCItxktCX8I7AVcktHO6M1PPekYs8d0QxGVSYD7mhl7k4MvJk2mIxOo0F7q03GU7fUPIN8GPjislQf8Mt-gAaroMdroPvT22FL6noUYrUWbeaEhKXWnnD3n-1NuDqYObhw-udPOR4cXWvu4v5YJnaWp2u3HTgV3aTMg2mPFbp4EwHw9CI6tw9w_MU2SY_OO3zddQ_iipC7txITf9BUX0PKEkgvgIMmNb9GZW1kCe025LRgD889PCHj7mD-ijEoaQynD6Cl1YxUuQbR6vaXBTllooqfDDqjKbnCRFqPnvb_g"}"#
    let box = try JSONDecoder().decode(MobileSSHEnvelope.self, from: Data(encrypted.utf8))
    func open(_ raw: String, accountID: String? = nil) throws -> MobileSSHCredential {
        let server = try JSONDecoder().decode(CloudServer.self, from: Data(raw.utf8))
        return try receiver.open(box, accountId: accountID ?? account, server: server, challenge: challenge, nowMS: now)
    }
    let result = try open(card)
    try require(result.jumpHosts.isEmpty && result.profile.address.displayText == "ssh-origin.example.test:2222" &&
                result.target.tunnel?.url.absoluteString == "wss://ssh-gateway.example.test/" && result.password == "" &&
                result.target.tunnel?.access?.clientID == "fixture-id" && result.target.tunnel?.access?.clientSecret == "fixture-secret",
                "the sealed Tunnel gateway and SSH trust identity stay distinct")
    try requireError(MobileCloudError.invalidResponse) { try open(card, accountID: challenge.deviceID) }
    for (before, after) in [("ssh-gateway.example.test", "other.example.test"), ("ssh-origin.example.test", "other.example.test"),
                            ("ssh-gateway.example.test", "127.0.0.1"), (#""tunnelStatus":"ready""#, #""tunnelStatus":"host_unverified""#),
                            (#""tunnelStatus":"ready","#, "")] {
        try requireError(MobileCloudError.invalidResponse) { try open(card.replacingOccurrences(of: before, with: after)) }
    }
    for host in ["ssh://gateway.example.test", "gateway.example.test:443", "gateway.example.test@other.example.test", "host.local"] {
        try requireError(MobileCloudError.invalidResponse) { try SSHTunnelEndpoint(host: host) }
    }
}
