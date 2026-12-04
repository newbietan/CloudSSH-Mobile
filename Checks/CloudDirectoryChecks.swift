import CloudSSHMobileCore
import Foundation

func checkCloudDirectoryContract() throws {
    try checkSSHProfileAuthoringContract()
    try checkSSHHostProbeContract()
    let origin = try CloudSSHInstanceOrigin("https://example.test")
    let serverFixture = #"{"id":1,"name":"Demo","host":"node.example.com","port":22,"authMethod":"password","tags":[],"os":null,"status":"ready","revision":"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc","editRevision":"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc"}"#
    let server = try JSONDecoder().decode(CloudServer.self, from: Data(serverFixture.utf8))
    try checkRecentDirectory(serverFixture)
    let text = MobileMCPContext.boundedOutput((0...200).map { "line \($0)" } + ["", ""])
    try require(text.split(separator: "\n").count == 200 && text.hasPrefix("line 1\n") && text.hasSuffix("line 200"),
                "MCP snapshots retain the latest nonempty terminal rows")
    let multilingual = MobileMCPContext.boundedOutput(["discard", String(repeating: "界", count: 6_000) + "\u{1b}\u{0}\t末"])
    try require(multilingual.utf8.count <= 16_000 && multilingual.hasPrefix("界") && multilingual.hasSuffix("\t末") &&
                !multilingual.contains("\u{FFFD}") && !multilingual.contains("\u{1b}"),
                "MCP snapshots respect the UTF-8 limit without torn characters or terminal controls")
    let boxFixture = #"{"version":1,"iv":"Zml4dHVyZS1kZW1v","senderKey":"BElDxM4gl7IxerE9SUV9CZ8x0Yubphupp6XmkBQv9qg8fmlje3ZMPzDAHofZpTol4SJ5Gf4h6ztPOAdf0yOPkZ4","ciphertext":"yypECr1yIbxYECtc8NT46Db-N1J3639ReeWkgOPYj9caeQeoT0QNf-PtXIRsJBV-DgGbMiTTcRMCWvXfNL8_SVS2KaiGfYAqjledozRvyYnZM3iNQMA5cyb6bVkyv5YCmLc_3w67DUnIK4rW4WiE0R6UbkB9V-i3b3WKp3b4YvJpkF5GhoEezacar0CYnOxZ0UkPWJZqJrVtAfhJDwQ4LTfanbRx6dswVoj0NLr83OB91JTAQZaJJKHR2g"}"#
    let box = try JSONDecoder().decode(MobileSSHEnvelope.self, from: Data(boxFixture.utf8))
    var privateFixture = Data(count: 32)
    privateFixture[31] = 2 // Public test vector; never an actual private key.
    let recipient = try MobileSSHRecipient(rawRepresentation: privateFixture)
    let expires: Int64 = 1_800_000_030_000
    let challenge = try MobileDeviceChallenge(instance: origin, operation: .sshConnect,
        deviceID: "UFFSU1RVVldYWVpbXF1eXw", nonce: "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8", expiresAtMS: expires)
    let account = "AAECAwQFBgcICQoLDA0ODw"
    let result = try recipient.open(box, accountId: account, server: server, challenge: challenge, nowMS: expires - 30_000)
    try require(result.password == "" && result.profile.username == "fixture", "WebCrypto-to-CryptoKit credential fixture and exact empty password")
    try requireError(MobileCloudError.invalidResponse) {
        try MobileSSHRecipient().open(box, accountId: account, server: server, challenge: challenge, nowMS: expires - 30_000)
    }
    try requireError(MobileCloudError.invalidResponse) {
        try recipient.open(box, accountId: challenge.deviceID, server: server, challenge: challenge, nowMS: expires - 30_000)
    }
    try requireError(MobileCloudError.invalidResponse) {
        try recipient.open(box, accountId: account, server: server, challenge: challenge, nowMS: expires)
    }

    let windowsFixture = #"{"id":"d86210ab-833a-406f-a002-2ee8983f8092","revision":2,"name":"Windows fixture","host":"win.example.com","port":3390,"route":"direct","hasLogin":true,"tags":[],"fingerprint":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#
    let windows = try JSONDecoder().decode(CloudWindowsServer.self, from: Data(windowsFixture.utf8))
    let windowsBox = #"{"nonce":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8","expiresAtMS":1800000030000,"box":{"version":1,"senderKey":"BF7L5NGmMwpEyPfvlR1L8WXmxrch762phftBZhvG5_1shzRkDEmY_343SwbOGmSi7NgqsDY4T7g9mnmxJ6J9UDI","iv":"QkJCQkJCQkJCQkJC","ciphertext":"rSMfmaxgdwTPUfAKQUNihL1nRThZFn-12A49jqfthfTGwlfTLQoLw0Yj_-XuB2VZgL0Y45gEywISSN6eAKwPRRCChIgL-2ZLfmblg3E2RBsrh6G1NambYOwy9IIOiRc-CREdD9Q36D1yVmPGcGeyYorKtTXbB6jjFtcsRTyZE-blPEEI7Ol0PLOs15Y4tIOZ12aaIMYlpAd3r5kXot2uWO-MB9zSOVG3GJWI6rt3igsTv-dA5yZMBVNTplGHLkm7ef8aOq8jXoBAQqc4DZL5wu9H96LuvNGnpAs7NWSG0g"}}"#
    let rdp = try JSONDecoder().decode(MobileRDPEnvelope.self, from: Data(windowsBox.utf8))
    let windowsRecipient = try MobileRDPRecipient(rawRepresentation: privateFixture)
    let login = try windowsRecipient.open(rdp, instance: origin, account: account, device: challenge.deviceID, server: windows, nowMS: expires - 30_000)
    try require(login.login.password == "synthetic RDP login" && login.port == 3390, "native RDP verifies the WebCrypto envelope")
    try requireError(MobileCloudError.invalidResponse) {
        try windowsRecipient.open(rdp, instance: origin, account: account, device: account, server: windows, nowMS: expires - 30_000)
    }
    try checkRDPTunnelContract(windowsRecipient, instance: origin, account: account, device: challenge.deviceID, expires: expires)
    try checkRDPPeerContract(windowsRecipient, instance: origin, account: account, device: challenge.deviceID, expires: expires)

    // An old cursor can legitimately have no more rows after an audit is purged.
    let auditFixture = #"{"share":{"id":"d86210ab-833a-406f-a002-2ee8983f8092","serverName":"SSH fixture","status":"closed","auditBytes":0},"events":[],"removals":[],"hasMore":false,"nextAfter":26}"#
    let audit = try JSONDecoder().decode(CloudShareAuditPage.self, from: Data(auditFixture.utf8))
    let shareID = audit.share.id
    try require(try audit.validated(shareID: shareID, after: 26).events.isEmpty, "allow an empty final audit page after purge")
    try requireError(MobileCloudError.invalidResponse) { try audit.validated(shareID: shareID, after: 25) }
    try requireError(MobileCloudError.invalidResponse) { try audit.validated(shareID: UUID(), after: 26) }
    let repeatedEvent = #"{"id":26,"occurredAt":1800000000000,"eventType":"session.closed","details":{}}"#
    let repeatedAudit = auditFixture.replacingOccurrences(of: #""events":[]"#, with: "\"events\":[\(repeatedEvent),\(repeatedEvent)]")
    let repeatedPage = try JSONDecoder().decode(CloudShareAuditPage.self, from: Data(repeatedAudit.utf8))
    try requireError(MobileCloudError.invalidResponse) { try repeatedPage.validated(shareID: shareID, after: 25) }

    let mcpFixture = #"{"configured":true,"id":"d86210ab-833a-406f-a002-2ee8983f8092","grants":[],"hasAccessCredentials":false,"legacy":false}"#
    let oldMCP = try JSONDecoder().decode(CloudMCPConfiguration.self, from: Data(mcpFixture.utf8))
    try require(oldMCP.configured && !oldMCP.canManage, "older Workers keep MCP metadata available without management buttons")
    let token = "mcp_-1:" + String(repeating: "a", count: 64)
    let mcpClient = try CloudMCPClientConfiguration(instance: origin, token: token)
    let clipboard = try mcpClient.clipboardText()
    try require(!String(reflecting: mcpClient).contains(token) && clipboard.contains("https://example.test/mcp") &&
                clipboard.contains("Bearer " + token), "MCP key remains redacted except in the explicit copy payload")
    try requireError(MobileCloudError.invalidResponse) { try CloudMCPClientConfiguration(instance: origin, token: token + "\n") }

    let memoryFixture = #"{"format":"mobile-v1","revision":4,"workLogs":[],"knowledge":[{"id":8,"category":"credential","key":"fixture_password","value":null,"created_at":1,"updated_at":2}],"nextOffset":null}"#
    let safeMemory = try JSONDecoder().decode(CloudServerMemoryPage.self, from: Data(memoryFixture.utf8))
    try require(try safeMemory.validated(offset: 0, expectedRevision: 4).knowledge[0].isHidden, "redacted memory remains identifiable")
    try requireError(MobileCloudError.invalidResponse) { try safeMemory.validated(offset: 20, expectedRevision: 3) }
    let exposed = memoryFixture.replacingOccurrences(of: "\"value\":null", with: "\"value\":\"unexpected-plaintext\"")
    let exposedMemory = try JSONDecoder().decode(CloudServerMemoryPage.self, from: Data(exposed.utf8))
    try requireError(MobileCloudError.invalidResponse) { try exposedMemory.validated(offset: 0, expectedRevision: nil) }
}

private func checkRecentDirectory(_ fixture: String) throws {
    func row(_ id: Int, time: Int64?) throws -> [String: Any] {
        var row = try JSONSerialization.jsonObject(with: Data(fixture.utf8)) as! [String: Any]
        row["id"] = id
        row["lastConnectedAtMS"] = time
        return row
    }
    func page(_ rows: [[String: Any]], next: String? = nil) throws -> CloudServerPage {
        var fields: [String: Any] = ["servers": rows, "nextCursor": NSNull()]
        fields["nextRecentCursor"] = next
        return try JSONDecoder().decode(CloudServerPage.self, from: JSONSerialization.data(withJSONObject: fields))
    }
    let time: Int64 = 1_700_000_000_000
    let rows = try [row(1, time: time + 1), row(3, time: time), row(2, time: time)] + (4...40).reversed().map { try row($0, time: nil) }
    try require(try page(rows, next: "0.4").validRecentPage(after: nil), "recent sort uses time before ID, including equal times and nulls")
    try require(try !page(rows, next: "0.5").validRecentPage(after: nil), "reject cursor unrelated to the last row")
    try require(try !page(Array(rows.reversed())).validRecentPage(after: nil), "reject unsorted connection history")
    try require(try !page([row(1, time: time)]).validRecentPage(after: CloudSSHConnectionHistory.Cursor("\(time).1")),
                "recent pagination cannot repeat its cursor row")
    for invalid in ["00.1", "0.0", "-1.2", "0.2&order=recent"] {
        try require(CloudSSHConnectionHistory.Cursor(invalid) == nil, "invalid recent cursor accepted")
    }
}

private func checkSSHProfileAuthoringContract() throws {
    func draft(_ route: CloudSSHProfileRoute?, credential: String? = nil, method: LocalSSHAuthentication = .none,
               usesCA: Bool = false) throws -> CloudSSHProfileDraft {
        try .init(name: "Fixture host", host: "internal.example.test", port: "22", username: "fixture",
                  tags: ["test"], authentication: method, credential: credential, route: route, usesCloudflareCA: usesCA)
    }
    func wire(_ draft: CloudSSHProfileDraft, revision: Int? = nil) throws -> [String: Any] {
        try JSONSerialization.jsonObject(with: draft.payload(profileRevision: revision)) as? [String: Any] ?? [:]
    }
    try require(try wire(draft(nil))["route"] == nil, "v1 draft retains its original signed fields")
    let jump = try wire(draft(.jump(serverID: 41)), revision: 9)
    try require(jump["profileRevision"] as? Int == 9 && (jump["route"] as? [String: Any])?["jumpServerId"] as? Int == 41,
                "v2 uses the explicit signed jump profile and stale-checked revision")
    let tunnel = try draft(.tunnel(host: " Gateway.Example.Test ", access: .replace(clientID: "fixture-id", clientSecret: "fixture-secret")))
    let saved = try wire(tunnel)
    let route = saved["route"] as? [String: Any]
    let access = route?["access"] as? [String: String]
    try require(saved["host"] as? String == "gateway.example.test" && route?["hostname"] as? String == "gateway.example.test" &&
                access == ["action": "replace", "clientId": "fixture-id", "clientSecret": "fixture-secret"],
                "v2 saves a canonical Tunnel gateway and an explicit Access pair")
    try require(!String(describing: tunnel).contains("fixture-secret") && !String(describing: tunnel.route).contains("fixture-secret"),
                "Tunnel draft and route descriptions redact service secrets")
    let keep = try draft(.tunnel(host: "gateway.example.test", access: .keep))
    try requireError(MobileCloudError.credentialRequired) { try keep.payload(profileRevision: nil) }
    try requireError(MobileCloudError.credentialRequired) { try draft(.jump(serverID: 4), method: .password).payload(profileRevision: nil) }
    try requireError(LocalProfileError.invalidConfiguration) { try draft(.tunnel(host: "https://other.example.test", access: .clear)) }
    try requireError(LocalProfileError.invalidConfiguration) { try draft(.tunnel(host: "gateway.example.test", access: .replace(clientID: "fixture-id", clientSecret: " "))) }
    let empty = try JSONDecoder().decode(CloudServerPage.self, from: Data(#"{"servers":[],"nextCursor":null,"profileRouteEditing":true}"#.utf8))
    try require(empty.profileRouteEditing == true, "empty account may negotiate route creation")

    let ca = try draft(.jump(serverID: 41), method: .publicKey, usesCA: true)
    let caBody = try wire(ca)
    try require(caBody["authMethod"] as? String == "cloudflare-ca" && caBody["credential"] is NSNull && caBody["team"] == nil,
                "a CA profile uses the instance team and cannot carry a stored login")
    try requireError(LocalProfileError.invalidConfiguration) { try draft(nil, method: .publicKey, usesCA: true) }
    try requireError(LocalProfileError.invalidConfiguration) { try draft(.direct, credential: "old login", method: .publicKey, usesCA: true) }
    try requireError(LocalProfileError.invalidConfiguration) { try draft(.direct, method: .none, usesCA: true) }
    let storedCA = #"{"id":7,"name":"CA fixture","host":"ssh.example.test","port":22,"username":"fixture","tags":[],"authMethod":"cloudflare-ca","profileRevision":4,"transport":"jump","jumpServerID":41}"#
    let decodedCA = try JSONDecoder().decode(CloudSSHProfileDetails.self, from: Data(storedCA.utf8))
    try require(decodedCA.usesCloudflareCA && decodedCA.authMethod == .publicKey && decodedCA.jumpServerID == 41,
                "SSH CA details preserve the route and expose no static login")
    let legacyCA = storedCA.replacingOccurrences(of: #","transport":"jump""#, with: "")
    try requireError(MobileCloudError.invalidResponse) { try JSONDecoder().decode(CloudSSHProfileDetails.self, from: Data(legacyCA.utf8)) }
}

private func checkRDPTunnelContract(_ recipient: MobileRDPRecipient, instance: CloudSSHInstanceOrigin,
                                    account: String, device: String, expires: Int64) throws {
    let card = #"{"id":"d86210ab-833a-406f-a002-2ee8983f8092","revision":2,"name":"Tunnel fixture","host":"win-tunnel.example.com","route":"tunnel","hasLogin":true,"hasAccessToken":true,"nativeTunnel":true,"tags":[],"fingerprint":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}"#
    // Independent Node ECDH/HKDF/AES-GCM vector. The recipient/sender scalars are public fixtures.
    let sample = #"{"nonce":"KSkpKSkpKSkpKSkpKSkpKSkpKSkpKSkpKSkpKSkpKSk","expiresAtMS":1800000030000,"box":{"version":1,"senderKey":"BF7L5NGmMwpEyPfvlR1L8WXmxrch762phftBZhvG5_1shzRkDEmY_343SwbOGmSi7NgqsDY4T7g9mnmxJ6J9UDI","iv":"Hx8fHx8fHx8fHx8f","ciphertext":"3uP8jr86cE7PKR-fbJibhz4mpmYqD6h91UodamvB372bTQimuycNuptfocNcB8wbX7VxwIqlkTKIc3naUGTaULTg8F_rgPScLVOs2r8vaM8A6P3LN2oJvpUASH1ic2ZBWQ5lyVPEs9zfHwc3THfcqqYAJwYgfgzJ9LZQcxvhFN-9AVuyb_P8N91q-RzOqu-c1NzGqWNck62Of0MY6hzT9mqxMd3aBLqOAybDsNFfo-rqRsIRTCRZYnr76yUeqP_VlDXp0OJDOIaCtT435A1VCHKorPW6sC0zBvbzFIbr9OegphOhcG1unADdD39697uCznn-eCTR9UygvCr6q9QkCJraXbTzzkQCKm32o4xZoK64jb2OvFShvsi1bc7ZrSboMZI7ysFx6e15eeipFGn9peI1LCL8TP02VxDTH1yr8g_ztgy8JvLIBg"}}"#
    let envelope = try JSONDecoder().decode(MobileRDPEnvelope.self, from: Data(sample.utf8))
    func read(_ card: String, accountID: String? = nil) throws -> MobileRDPCredentials {
        let profile = try JSONDecoder().decode(CloudWindowsServer.self, from: Data(card.utf8))
        return try recipient.open(envelope, instance: instance, account: accountID ?? account, device: device,
                                  server: profile, nowMS: expires - 30_000)
    }
    let connected = try read(card)
    try require(connected.route == .tunnel && connected.port == nil && connected.host == "win-tunnel.example.com",
                "Tunnel grants carry only the selected Tunnel endpoint")
    try require(connected.login.password == "synthetic tunnel login" && connected.tunnelAccess?.clientID == "synthetic-access-id" &&
                connected.tunnelAccess?.clientSecret == "synthetic-access-secret", "selected RDP and Access credentials decrypt together")
    try requireError(MobileCloudError.invalidResponse) { try read(card, accountID: device) }
    let changes = [
        ("win-tunnel.example.com", "different-tunnel.example.com"),
        (#""route":"tunnel""#, #""route":"connector""#),
        (#""route":"tunnel""#, #""route":"direct","port":3389"#),
        (String(repeating: "b", count: 64), String(repeating: "c", count: 64)),
        (#""revision":2"#, #""revision":3"#),
        (#""hasAccessToken":true"#, #""hasAccessToken":false"#),
        (#""nativeTunnel":true,"#, ""),
    ]
    for (before, after) in changes {
        try requireError(MobileCloudError.invalidResponse) { try read(card.replacingOccurrences(of: before, with: after)) }
    }
}

private func checkRDPPeerContract(_ recipient: MobileRDPRecipient, instance: CloudSSHInstanceOrigin,
                                  account: String, device: String, expires: Int64) throws {
    let card = #"{"id":"d86210ab-833a-406f-a002-2ee8983f8092","revision":2,"name":"Connector fixture","host":"","route":"connector","hasLogin":true,"nativeConnector":true,"tags":[],"fingerprint":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"}"#
    // Independent Node ECDH/HKDF/AES-GCM encryption with public fixture scalars.
    let sample = #"{"ticket":"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd","revision":2,"nonce":"KioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKio","expiresAtMS":1800000030000,"box":{"version":1,"senderKey":"BF7L5NGmMwpEyPfvlR1L8WXmxrch762phftBZhvG5_1shzRkDEmY_343SwbOGmSi7NgqsDY4T7g9mnmxJ6J9UDI","iv":"ExMTExMTExMTExMT","ciphertext":"eLNfLe7MU1q0kmh4gIsmKC8dQW0ruSaV4l8O-JQI2ek-cxgNz4WCHh2ibDmXPbsACW8B6srMFg0Vs2kR6FQ8kmQmtsAHbASf0gzranLgcDojgH1NIkXKbqeRpoajtTuuZxdmiyHqbxwiTg-U_AZUL_QWYQNm5PXWwKChyKi8X8MCZgUzk4Dj0ttfCR5rYvlin_a4yeukBrVMk-IXoYjy6z0NN19H8qRI31cN3-O0n84ciyiLKEBJhWb0G0DHyFYw2tUDhrfy84_b70mBZow"}}"#
    func read(card profileJSON: String? = nil, envelope envelopeJSON: String? = nil,
              accountID: String? = nil, deviceID: String? = nil, nowMS: Int64? = nil) throws -> MobileRDPPeerCredentials {
        let profile = try JSONDecoder().decode(CloudWindowsServer.self, from: Data((profileJSON ?? card).utf8))
        let envelope = try JSONDecoder().decode(MobileRDPPeerEnvelope.self, from: Data((envelopeJSON ?? sample).utf8))
        return try recipient.openPeer(envelope, instance: instance, account: accountID ?? account, device: deviceID ?? device,
                                      server: profile, nowMS: nowMS ?? expires - 30_000)
    }
    let connected = try read()
    try require(connected.ticket == String(repeating: "d", count: 64) &&
                connected.expectedFingerprint == String(repeating: "c", count: 64) &&
                connected.login.domain == "LAB" && connected.login.password == "synthetic peer login",
                "RDP connector decrypts the ticket-bound login with no public endpoint")
    let optionalConnector = card.replacingOccurrences(of: #""nativeConnector":true"#, with: #""nativeConnectorPreferred":true"#)
    let direct = optionalConnector.replacingOccurrences(of: #""host":"","route":"connector""#,
        with: #""host":"windows.example.test","route":"direct","port":3391"#)
    let tunnel = optionalConnector.replacingOccurrences(of: #""host":"","route":"connector""#,
        with: #""host":"windows.example.test","route":"tunnel","nativeTunnel":true"#)
    try require(try read(card: direct).ticket == connected.ticket, "optional Connector login for a public TCP profile")
    try require(try read(card: tunnel).ticket == connected.ticket, "optional Connector login for a native Tunnel profile")
    for profile in [direct, tunnel] {
        try requireError(MobileCloudError.invalidResponse) {
            try read(card: profile.replacingOccurrences(of: #""nativeConnectorPreferred":true"#, with: #""nativeConnectorPreferred":false"#))
        }
    }
    try requireError(MobileCloudError.invalidResponse) { try read(accountID: device) }
    try requireError(MobileCloudError.invalidResponse) { try read(deviceID: account) }
    try requireError(MobileCloudError.invalidResponse) { try read(nowMS: expires) }
    let changes = [
        ("d86210ab-833a-406f-a002-2ee8983f8092", "d86210ab-833a-406f-a002-2ee8983f8093"),
        (#""route":"connector""#, #""route":"tunnel""#),
        (#""host":"""#, #""host":"other.example.test""#),
        (#""revision":2"#, #""revision":3"#),
        (#""nativeConnector":true,"#, ""),
        (String(repeating: "c", count: 64), String(repeating: "e", count: 64)),
    ]
    for (before, after) in changes {
        try requireError(MobileCloudError.invalidResponse) { try read(card: card.replacingOccurrences(of: before, with: after)) }
    }
    try requireError(MobileCloudError.invalidResponse) {
        try read(envelope: sample.replacingOccurrences(of: String(repeating: "d", count: 64),
                                                       with: String(repeating: "e", count: 64)))
    }
}
