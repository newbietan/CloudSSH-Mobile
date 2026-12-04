import CloudSSHMobileCore
import CryptoKit
import Foundation

func checkManagedAccess() async throws {
    let instance = try CloudSSHInstanceOrigin("https://cloudssh.example")
    let origin = instance.value
    let code = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
    let pair = MobilePairingInvite.link + "?origin=https%3A%2F%2Fcloudssh.example&code=\(code)"
    try require(try !MobilePairingInvite(pair).usesManagedAccess, "legacy QR remains supported")
    try require(try MobilePairingInvite(pair + "&access=managed-oauth").usesManagedAccess, "Access QR selects OAuth")
    try requireError(MobileAuthContractError.invalidPairing) { try MobilePairingInvite(pair + "&access=oauth") }
    try requireError(MobileAuthContractError.invalidPairing) { try MobilePairingInvite(pair + "&access=managed-oauth&access=managed-oauth") }

    let fixture = AccessProviderFixture(origin: origin)
    let login = try await MobileAccessLogin.start(for: instance, exchange: fixture.exchange)
    let fields = try accessFields(login.authorizationURL)
    let state = try accessField("state", in: fields)
    let challenge = try accessField("code_challenge", in: fields)
    await fixture.expectChallenge(challenge)
    try require(login.authorizationURL.path == "/access/authorize" && fields["resource"] == origin &&
                fields["code_challenge_method"] == "S256" && fields["redirect_uri"] == MobileAccessLogin.callback &&
                fields["response_type"] == "code", "browser uses S256, the exact callback and RFC 8707 resource")
    for suffix in ["?code=fixture&state=wrong", "?code=fixture&state=\(state)&state=\(state)",
                   "?code=fixture&state=\(state)&iss=https%3A%2F%2Fforeign.example", "?error=access_denied&state=\(state)"] {
        do {
            _ = try await login.finish(at: URL(string: MobileAccessLogin.callback + suffix)!)
            throw CheckFailure(description: "Access accepted an invalid callback")
        } catch MobileCloudError.accessUnavailable { }
    }
    let untouched = await fixture.counts()
    try require(untouched.exchanges == 0, "invalid callback never reaches token endpoint")
    let authorization = try await login.finish(at: URL(string: MobileAccessLogin.callback + "?code=fixture%2Bcode&state=" + state)!)
    let session = MobileAccessSession(authorization: authorization, exchange: fixture.exchange)
    async let first = session.bearer()
    async let second = session.bearer()
    let results = try await [first, second]
    try require(results == ["oauth:refreshed", "oauth:refreshed"], "concurrent Access requests share a refresh")
    let counts = await fixture.counts()
    try require(counts.exchanges == 1 && counts.refreshes == 1, "one exchange, one refresh")

    await session.retire()
    do {
        _ = try await session.bearer()
        throw CheckFailure(description: "retired Access session returned a bearer")
    } catch MobileCloudError.accessRequired { }
    let foreign = AccessProviderFixture(origin: origin, foreignToken: true)
    do {
        _ = try await MobileAccessLogin.start(for: instance, exchange: foreign.exchange)
        throw CheckFailure(description: "accepted unrelated metadata endpoint")
    } catch MobileCloudError.accessUnavailable { }
    let foreignCalls = await foreign.counts()
    try require(foreignCalls.registrations == 0, "foreign endpoint rejected before sending registration data")

    let accessOnly = try await accessFixtureSession(instance, fixture: AccessProviderFixture(origin: origin, accessOnly: true))
    let validShortBearer = try await accessOnly.bearer()
    try require(validShortBearer == "oauth:short", "the last seconds of an access-only grant remain usable")

    let invalidClient = AccessProviderFixture(origin: origin, invalidClient: true)
    let invalidSession = try await accessFixtureSession(instance, fixture: invalidClient)
    for _ in 1...2 {
        do {
            _ = try await invalidSession.bearer()
            throw CheckFailure(description: "retired OAuth client remained authorized")
        } catch MobileCloudError.accessRequired { }
    }
    let invalidCalls = await invalidClient.counts()
    try require(invalidCalls.refreshes == 1, "a retired dynamic client prompts reauthorization without repeating refresh")
    print("Cloudflare Access QR, OAuth discovery, S256, exact callback, resource scope and refresh checks passed.")
}

private func accessFixtureSession(_ instance: CloudSSHInstanceOrigin, fixture: AccessProviderFixture) async throws -> MobileAccessSession {
    let login = try await MobileAccessLogin.start(for: instance, exchange: fixture.exchange)
    let fields = try accessFields(login.authorizationURL)
    let state = try accessField("state", in: fields)
    await fixture.expectChallenge(try accessField("code_challenge", in: fields))
    let callback = URL(string: MobileAccessLogin.callback + "?code=fixture%2Bcode&state=" + state)!
    let authorization = try await login.finish(at: callback)
    return MobileAccessSession(authorization: authorization, exchange: fixture.exchange)
}

private actor AccessProviderFixture {
    let origin: String
    let foreignToken: Bool
    let accessOnly: Bool
    let invalidClient: Bool
    private var challenge: String?
    private var registrations = 0
    private var exchanges = 0
    private var refreshes = 0

    init(origin: String, foreignToken: Bool = false, accessOnly: Bool = false, invalidClient: Bool = false) {
        self.origin = origin
        self.foreignToken = foreignToken
        self.accessOnly = accessOnly
        self.invalidClient = invalidClient
    }

    func expectChallenge(_ value: String) { challenge = value }
    func counts() -> (registrations: Int, exchanges: Int, refreshes: Int) { (registrations, exchanges, refreshes) }

    func exchange(_ request: URLRequest) async throws -> (Data, Int) {
        guard let url = request.url else { throw CheckFailure(description: "request lacks URL") }
        let reply: [String: Any]
        let status: Int
        switch url.path {
        case "/.well-known/oauth-authorization-server":
            try require(url.absoluteString == origin + "/.well-known/oauth-authorization-server", "canonical discovery origin")
            reply = ["issuer": origin, "authorization_endpoint": origin + "/access/authorize", "registration_endpoint": origin + "/access/register",
                     "token_endpoint": (foreignToken ? "https://foreign.example" : origin) + "/access/token",
                     "code_challenge_methods_supported": ["S256"], "grant_types_supported": ["authorization_code", "refresh_token"],
                     "response_types_supported": ["code"], "token_endpoint_auth_methods_supported": ["none"]]
            status = 200
        case "/access/register":
            registrations += 1
            let form = try JSONSerialization.jsonObject(with: request.httpBody ?? Data()) as? [String: Any]
            try require(form?["redirect_uris"] as? [String] == [MobileAccessLogin.callback] &&
                        form?["token_endpoint_auth_method"] as? String == "none", "public client registration")
            reply = ["client_id": "fixture-oauth-app", "redirect_uris": [MobileAccessLogin.callback], "token_endpoint_auth_method": "none"]
            status = 201
        case "/access/token":
            guard let form = request.httpBody, let url = URL(string: origin + "/?" + String(decoding: form, as: UTF8.self)) else {
                throw CheckFailure(description: "token form missing")
            }
            let fields = try accessFields(url)
            try require(fields["client_id"] == "fixture-oauth-app" && fields["resource"] == origin,
                        "token remains bound to the registered client and original resource")
            if fields["grant_type"] == "authorization_code" {
                exchanges += 1
                let verifier = try accessField("code_verifier", in: fields)
                let digest = Data(SHA256.hash(data: Data(verifier.utf8))).base64EncodedString()
                    .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
                    .trimmingCharacters(in: CharacterSet(charactersIn: "="))
                try require(verifier != challenge && digest == challenge && fields["code"] == "fixture+code" &&
                            fields["redirect_uri"] == MobileAccessLogin.callback, "token exchange proves exact PKCE challenge")
                reply = accessOnly ? ["access_token": "oauth:short", "token_type": "Bearer", "expires_in": 10]
                    : ["access_token": "oauth:short", "token_type": "Bearer", "refresh_token": "fixture-refresh", "expires_in": 1]
            } else {
                refreshes += 1
                try require(fields["grant_type"] == "refresh_token" && fields["refresh_token"] == "fixture-refresh",
                            "refresh form uses scoped refresh token")
                if invalidClient { return (Data(#"{"error":"invalid_client"}"#.utf8), 400) }
                try await Task.sleep(for: .milliseconds(20))
                reply = ["access_token": "oauth:refreshed", "token_type": "Bearer", "refresh_token": "fixture-rotated", "expires_in": 300]
            }
            status = 200
        default: throw CheckFailure(description: "unexpected OAuth URL path")
        }
        return (try JSONSerialization.data(withJSONObject: reply), status)
    }
}

private func accessFields(_ url: URL) throws -> [String: String] {
    let items = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems ?? []
    guard Set(items.map(\.name)).count == items.count else { throw CheckFailure(description: "duplicate OAuth field") }
    return Dictionary(uniqueKeysWithValues: items.compactMap { item in item.value.map { (item.name, $0) } })
}

private func accessField(_ name: String, in fields: [String: String]) throws -> String {
    guard let value = fields[name] else { throw CheckFailure(description: "missing \(name)") }
    return value
}
