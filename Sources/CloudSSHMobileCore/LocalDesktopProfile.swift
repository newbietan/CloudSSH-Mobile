import Foundation

public struct LocalDesktopProfile: Codable, Equatable, Identifiable, Sendable {
    public let id: UUID
    public let name: String
    public let address: SSHAddress
    public let username: String
    public let domain: String
    public let fingerprint: String?
    public let tags: [String]

    public init(id: UUID = UUID(), name: String, address: SSHAddress, username: String, domain: String,
                fingerprint: String? = nil, tags: [String] = []) throws {
        let name = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard (1...160).contains(name.utf8.count), SnippetTemplate.canSend(name, execute: false) else {
            throw LocalProfileError.invalidName
        }
        guard !username.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              username.utf16.count <= 128, domain.utf16.count <= 128,
              SnippetTemplate.canSend(username, execute: false), domain.isEmpty || SnippetTemplate.canSend(domain, execute: false) else {
            throw LocalProfileError.invalidUsername
        }
        let pin = try fingerprint.map(Self.normalizedFingerprint)
        self.id = id
        self.name = name
        self.address = address
        self.username = username
        self.domain = domain
        self.fingerprint = pin
        self.tags = try LocalServerProfile.normalizedTags(tags)
    }

    public static func normalizedFingerprint(_ input: String) throws -> String {
        let pin = input.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard pin.utf8.count == 64, pin.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }) else {
            throw LocalProfileError.invalidFingerprint
        }
        return pin
    }

    public static func validPassword(_ password: String) -> Bool {
        (1...1024).contains(password.utf8.count) && !password.utf8.contains { $0 == 0 || $0 == 10 || $0 == 13 }
    }

    public init(from decoder: any Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        try self.init(id: values.decode(UUID.self, forKey: .id), name: values.decode(String.self, forKey: .name),
                      address: values.decode(SSHAddress.self, forKey: .address), username: values.decode(String.self, forKey: .username),
                      domain: values.decode(String.self, forKey: .domain), fingerprint: values.decodeIfPresent(String.self, forKey: .fingerprint),
                      tags: values.decodeIfPresent([String].self, forKey: .tags) ?? [])
    }
}
