import CloudSSHMobileCore
import CryptoKit
import Foundation

func checkMobileAuthContract() async throws {
    let token = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8" // Public fixture, never a usable invite.
    let instance = try CloudSSHInstanceOrigin("HTTPS://[::FFFF:192.0.2.1]:8443/")
    try require(instance.value == "https://[::ffff:c000:201]:8443", "IPv6 instance must agree with Worker URL.origin")
    try requireError(InstanceDiscoveryError.invalidOrigin) { try CloudSSHInstanceOrigin("https://my-gateway.101") }
    let raw = MobilePairingInvite.link + "?origin=https%3A%2F%2F%5B%3A%3Affff%3Ac000%3A201%5D%3A8443&code=\(token)"
    let invite = try MobilePairingInvite(raw)
    try require(invite.instance == instance, "deep link opens only its canonical HTTPS instance")
    for bad in [raw + "&code=\(token)", raw + "#fragment", raw + "&host=https://other.example",
                raw.replacingOccurrences(of: "pair/v1", with: "pair/v0"),
                raw.replacingOccurrences(of: "https%3A", with: "http%3A"), raw + "=", raw + "\n"] {
        try requireError(MobileAuthContractError.invalidPairing) { try MobilePairingInvite(bad) }
    }

    let device = "UFFSU1RVVldYWVpbXF1eXw", nonce = "ICEiIyQlJicoKSorLC0uLw"
    let now: Int64 = 1_800_000_000_000
    let pk = "BLVv3lrrDN7xWX7UJiJ5BgMAErZ6icQhG6PCztFgtRT_1ViKkuuPPc_ZFOj7Z_G2CIlPv44vWnepDVzNibeTixM"
    let key = try P256.Signing.PublicKey(x963Representation: bytes(pk))
    let claim = try P256.Signing.ECDSASignature(rawRepresentation: bytes(
        "OrbRy-7qUBpAYMjUBvFTqp-Cr9aWgIojJZe-jMVMDB4HE_CMf7MX8KXOcN9qGnzpeXCJwVcWeyuFHaCgbEhkWA"))
    try require(key.isValidSignature(claim, for: invite.signingInput(publicKey: pk, deviceName: "iPhone")), "claim from WebCrypto")
    try require(!key.isValidSignature(claim, for: invite.signingInput(publicKey: pk, deviceName: "Other")), "claim is device-context bound")
    let signature = try P256.Signing.ECDSASignature(rawRepresentation: bytes(
        "_mA0tHJo_o-JkCEf6yQMXCbLbH40b8reyBgntD92BeoAz1jeZWVGeq39YHwFd5LI3kuFrN9C7_cUvZ5ddpgRsA"))
    let message = try MobileRequestProof.signingInput(instance: instance, method: "GET", target: "/api/mobile/v1/servers?after=42",
        deviceID: device, nowMS: now, nonce: nonce, body: Data())
    try require(key.isValidSignature(signature, for: message), "request from WebCrypto")
    let changed = try MobileRequestProof.signingInput(instance: instance, method: "GET", target: "/api/mobile/v1/servers?after=43",
        deviceID: device, nowMS: now, nonce: nonce, body: Data())
    try require(!key.isValidSignature(signature, for: changed), "request is exact path and query bound")

    let account = "AAECAwQFBgcICQoLDA0ODw"
    let record = try MobileBindingRecord(origin: instance, accountID: account, deviceID: device, wrappedKey: Data([1, 2, 3]))
    let firstInstall = Data(repeating: 17, count: 32), reinstall = Data(repeating: 25, count: 32)
    let sameKeychainItem = try record.seal(using: firstInstall)
    try require(try MobileBindingRecord.open(sameKeychainItem, using: firstInstall) == record, "update preserves installation identity")
    try requireError(MobileAuthContractError.invalidStoredSession) { try MobileBindingRecord.open(sameKeychainItem, using: nil) }
    try requireError(MobileAuthContractError.invalidStoredSession) { try MobileBindingRecord.open(sameKeychainItem, using: reinstall) }
    var tampered = sameKeychainItem
    tampered[tampered.index(before: tampered.endIndex)] ^= 1
    try requireError(MobileAuthContractError.invalidStoredSession) { try MobileBindingRecord.open(tampered, using: firstInstall) }
    try await checkShareRecipient()
}

private func checkShareRecipient() async throws {
    let token = String(repeating: "a", count: 43)
    let ref = String(repeating: "A", count: 43)
    let now = Date(timeIntervalSince1970: 1_800_000_000)
    let invite = try MobileShareInvite(" https://ssh.example:8443/#/share/\(token) ")
    try require(invite.instance.value == "https://ssh.example:8443", "share link retains HTTPS origin and port")
    for invalid in ["http://ssh.example/#/share/\(token)", "https://a@ssh.example/#/share/\(token)",
                    "https://ssh.example/deep/#/share/\(token)", "https://ssh.example/#/share/\(token)?x=y"] {
        try requireError(MobileShareError.invalidLink) { try MobileShareInvite(invalid) }
    }
    func reply(_ host: String, _ query: String) throws -> Data {
        try JSONSerialization.data(withJSONObject: ["wsUrl": "wss://\(host)/api/ssh?\(query)", "serverName": "Fixture",
                                                     "sessionExpiresAt": 1_800_000_900_000 as Int64])
    }
    let query = "share_ref=\(ref)&share_ticket=\(token)"
    let claim = try MobileShareClaim(instance: invite.instance, body: reply("ssh.example:8443", query), expectedShareRef: ref, now: now)
    let initial = try await claim.initialRequest()
    try require(initial.value(forHTTPHeaderField: "Origin") == invite.instance.value &&
                initial.value(forHTTPHeaderField: "Authorization") == nil, "public WebSocket retains exact share Origin")
    try requireError(MobileShareError.invalidResponse) {
        try MobileShareClaim(instance: invite.instance, body: reply("other.example", query), expectedShareRef: ref, now: now)
    }
    try requireError(MobileShareError.invalidResponse) {
        try MobileShareClaim(instance: invite.instance, body: reply("ssh.example:8443", query + "&session=override"),
                             expectedShareRef: ref, now: now)
    }
    try requireError(MobileShareError.invalidResponse) {
        try MobileShareClaim(instance: invite.instance, body: reply("ssh.example:8443", query),
                             expectedShareRef: String(repeating: "B", count: 43), now: now)
    }
    let device = MobileShareDevice()
    let session = "share-session:44a3e571-61c6-4b2f-a247-6f7f806b46ad"
    let request = try await claim.resumeRequest(device: device, sessionID: session, token: token, columns: 80, rows: 24)
    let fields = URLComponents(url: request.url!, resolvingAgainstBaseURL: false)!.queryItems!
    let values = Dictionary(uniqueKeysWithValues: fields.compactMap { field in field.value.map { (field.name, $0) } })
    let pubkey = try P256.Signing.PublicKey(derRepresentation: bytes(device.publicKey))
    let signature = try P256.Signing.ECDSASignature(rawRepresentation: bytes(values["did_sig"]!))
    let proof = "cloudssh-resume:v1:\(session):\(values["did_nonce"]!):\(values["did_ts"]!)"
    try require(pubkey.isValidSignature(signature, for: Data(proof.utf8)), "restore proof uses Worker format and binds the originating device")
    try require(values["share_ticket"] == nil && values["session"] == session && values["resume_token"] == token,
                "resume sends scoped rotating token")
    let attachmentToken = "3f6bb01d-972f-4b47-89f1-d618d5b5586a"
    let endpoint = "wss://ssh.example:8443/api/ssh/sftp"
    let attachment = "\(endpoint)?session=\(session)&token=\(attachmentToken)"
    let fileRequest = try await claim.sftpRequest(attachment: attachment, sessionID: session, device: device, now: now)
    try require(fileRequest.value(forHTTPHeaderField: "Origin") == invite.instance.value, "SFTP proof stays on the share instance")
    let fileFields = URLComponents(url: fileRequest.url!, resolvingAgainstBaseURL: false)!.queryItems!
    let fileValues = Dictionary(uniqueKeysWithValues: fileFields.compactMap { field in field.value.map { (field.name, $0) } })
    let fileSignature = try P256.Signing.ECDSASignature(rawRepresentation: bytes(fileValues["did_sig"]!))
    let fileProof = "cloudssh-sftp-attach:v1:\(session):\(attachmentToken):\(fileValues["did_nonce"]!):\(fileValues["did_ts"]!)"
    try require(pubkey.isValidSignature(fileSignature, for: Data(fileProof.utf8)), "file proof binds the exact share session and attachment token")
    try require(fileValues["resume_token"] == nil && fileValues["share_ticket"] == nil, "file attach carries independent proof")
    let malformed = [attachment + "&token=extra", attachment + "#fragment",
                     attachment.replacingOccurrences(of: "ssh.example", with: "other.example"),
                     attachment.replacingOccurrences(of: "/api/ssh/sftp", with: "/api/sftp")]
    for (invalid, date) in malformed.map({ ($0, now) }) + [(attachment, claim.expiresAt)] {
        do {
            _ = try await claim.sftpRequest(attachment: invalid, sessionID: session, device: device, now: date)
            throw CheckFailure(description: "guest SFTP accepted an invalid or expired attachment")
        } catch MobileShareError.invalidResponse {}
    }

    let claimURL = URL(string: invite.instance.value + "/api/share/claim")!
    let headers = ["WWW-Authenticate": "Bearer resource_metadata=\"https://untrusted.example/.well-known/oauth-protected-resource\""]
    let challenge = HTTPURLResponse(url: claimURL, statusCode: 401, httpVersion: nil, headerFields: headers)!
    try requireError(MobileShareError.accessRequired) { try invite.validateClaimResponse(challenge) }
    for (status, otherHeaders) in [(401, [:]), (401, ["WWW-Authenticate": "Basic realm=\"Site\""]), (403, headers), (503, headers)] {
        let uncertain = HTTPURLResponse(url: claimURL, statusCode: status, httpVersion: nil, headerFields: otherHeaders)!
        try requireError(MobileShareError.unavailable) { try invite.validateClaimResponse(uncertain) }
    }
    let elsewhere = HTTPURLResponse(url: URL(string: "https://other.example/api/share/claim")!, statusCode: 401,
                                    httpVersion: nil, headerFields: headers)!
    try requireError(MobileShareError.invalidResponse) { try invite.validateClaimResponse(elsewhere) }

    let access = try await guestAccess(for: invite.instance)
    let bare = try await invite.claimRequest(device: device, access: nil)
    let protected = try await invite.claimRequest(device: device, access: access)
    let bareBody = try JSONDecoder().decode([String: String].self, from: bare.httpBody!)
    let protectedBody = try JSONDecoder().decode([String: String].self, from: protected.httpBody!)
    try require(bare.url == claimURL && protected.url == claimURL && bareBody == protectedBody &&
                protectedBody == ["token": token, "devicePubKey": device.publicKey] &&
                bare.value(forHTTPHeaderField: "Authorization") == nil &&
                protected.value(forHTTPHeaderField: "Authorization") == "Bearer oauth:guest-fixture",
                "the challenged guest keeps the same key and gains only its own exact-origin bearer")
    let signed = try MobileShareClaim(instance: invite.instance, body: reply("ssh.example:8443", query), expectedShareRef: ref,
                                      now: now, access: access)
    let protectedSockets = try await [
        signed.initialRequest(),
        signed.resumeRequest(device: device, sessionID: session, token: token, columns: 80, rows: 24),
        signed.sftpRequest(attachment: attachment, sessionID: session, device: device, now: now)
    ]
    let socketOrigin = "wss://" + invite.instance.value.dropFirst("https://".count)
    try require(protectedSockets.allSatisfy {
        $0.url?.absoluteString.hasPrefix(socketOrigin + "/") == true &&
            $0.value(forHTTPHeaderField: "Authorization") == "Bearer oauth:guest-fixture" &&
            $0.value(forHTTPHeaderField: "Origin") == invite.instance.value &&
            $0.value(forHTTPHeaderField: "X-CloudSSH-Device") == nil &&
            $0.url?.absoluteString.contains("oauth:guest-fixture") == false
    }, "terminal, resume, SFTP keep the guest bearer in headers for the exact share origin")
    let different = try MobileShareInvite("https://other.example/#/share/\(token)")
    do {
        _ = try await different.claimRequest(device: device, access: access)
        throw CheckFailure(description: "a guest Access bearer escaped its resource origin")
    } catch MobileShareError.invalidResponse {}
    await access.retire()
}

private func guestAccess(for instance: CloudSSHInstanceOrigin) async throws -> MobileAccessSession {
    let origin = instance.value
    let exchange: MobileAccessHTTP.Exchange = { request in
        guard let url = request.url, url.absoluteString.hasPrefix(origin + "/") else {
            throw CheckFailure(description: "guest OAuth left the share origin")
        }
        let result: [String: Any]
        let status: Int
        switch url.path {
        case "/.well-known/oauth-authorization-server":
            result = ["issuer": origin, "authorization_endpoint": origin + "/access/authorize",
                      "registration_endpoint": origin + "/access/register", "token_endpoint": origin + "/access/token"]
            status = 200
        case "/access/register":
            result = ["client_id": "guest-fixture"]
            status = 201
        case "/access/token":
            result = ["access_token": "oauth:guest-fixture", "token_type": "Bearer", "expires_in": 600]
            status = 200
        default:
            throw CheckFailure(description: "guest OAuth used an unknown endpoint")
        }
        return try (JSONSerialization.data(withJSONObject: result), status)
    }
    let login = try await MobileAccessLogin.start(for: instance, exchange: exchange)
    guard let state = URLComponents(url: login.authorizationURL, resolvingAgainstBaseURL: false)?
        .queryItems?.first(where: { $0.name == "state" })?.value,
          let callback = URL(string: MobileAccessLogin.callback + "?code=guest&state=" + state) else {
        throw CheckFailure(description: "missing guest PKCE state")
    }
    return try await MobileAccessSession(authorization: login.finish(at: callback), exchange: exchange)
}

private func bytes(_ base64url: String) -> Data {
    Data(base64Encoded: base64url.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        + String(repeating: "=", count: (4 - base64url.count % 4) % 4))!
}
