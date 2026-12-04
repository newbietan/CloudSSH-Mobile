import Foundation

/// The application hostname and optional credentials for one Cloudflare Tunnel.
public struct SSHTunnelEndpoint: Decodable, Sendable, CustomStringConvertible {
    public struct Access: Decodable, Sendable, CustomStringConvertible {
        public let clientID: String
        public let clientSecret: String

        private enum CodingKeys: String, CodingKey { case clientID = "clientId", clientSecret }

        public init(clientID: String, clientSecret: String) throws {
            guard (1...256).contains(clientID.utf8.count), (1...512).contains(clientSecret.utf8.count),
                  clientID.utf8.allSatisfy({ (33...126).contains($0) }),
                  clientSecret.utf8.allSatisfy({ (33...126).contains($0) }) else { throw MobileCloudError.invalidResponse }
            self.clientID = clientID
            self.clientSecret = clientSecret
        }

        public init(from decoder: any Decoder) throws {
            let container = try decoder.container(keyedBy: CodingKeys.self)
            try self.init(clientID: container.decode(String.self, forKey: .clientID),
                          clientSecret: container.decode(String.self, forKey: .clientSecret))
        }

        public var description: String { "SSHTunnelEndpoint.Access(<redacted>)" }
    }

    public let host: String
    public let access: Access?
    public let url: URL

    public init(host: String, access: Access? = nil) throws {
        guard Self.isValidHost(host), let url = URL(string: "wss://" + host + "/") else { throw MobileCloudError.invalidResponse }
        self.host = host
        self.access = access
        self.url = url
    }

    private enum CodingKeys: String, CodingKey { case host, access }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        try self.init(host: container.decode(String.self, forKey: .host),
                      access: container.decodeIfPresent(Access.self, forKey: .access))
    }

    public var description: String { "SSHTunnelEndpoint(<redacted>)" }

    static func isValidHost(_ value: String) -> Bool {
        let labels = value.split(separator: ".", omittingEmptySubsequences: false)
        let https = "https://" + value
        return labels.count >= 2 && (try? SSHHost(value).value) == value &&
            labels.last?.utf8.contains(where: { (97...122).contains($0) }) == true &&
            labels.last != "local" && labels.last != "localhost" &&
            (try? CloudSSHInstanceOrigin(https).value) == https
    }
}
