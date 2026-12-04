import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

public enum LocalProfileError: Error, Equatable {
    case invalidName, invalidHost, invalidPort, invalidUsername, invalidFingerprint, invalidTags
    case invalidConfiguration, capacityExceeded, storageUnavailable, trustConflict
    case invalidJumpRoute, jumpProfileInUse
}

/// A DNS name or IP literal, never a URL or a host:port pair. Private addresses are
/// intentionally allowed: the phone, not a CloudSSH Worker, will dial this address.
public struct SSHHost: Hashable, Sendable, Codable {
    public let value: String

    public init(_ input: String) throws {
        guard input.utf8.count <= 255 else { throw LocalProfileError.invalidHost }
        let trimmed = input.trimmingCharacters(in: CharacterSet(charactersIn: " \t"))
        let hasBracket = trimmed.hasPrefix("[") || trimmed.hasSuffix("]")
        guard !hasBracket || (trimmed.hasPrefix("[") && trimmed.hasSuffix("]")) else {
            throw LocalProfileError.invalidHost
        }
        let candidate = hasBracket ? String(trimmed.dropFirst().dropLast()) : trimmed
        guard !candidate.isEmpty, !candidate.utf8.contains(0) else { throw LocalProfileError.invalidHost }

        if candidate.contains(":") || hasBracket {
            var address = in6_addr()
            guard inet_pton(AF_INET6, candidate, &address) == 1 else { throw LocalProfileError.invalidHost }
            var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            let printable = buffer.withUnsafeMutableBufferPointer {
                inet_ntop(AF_INET6, &address, $0.baseAddress, socklen_t($0.count)) != nil
            }
            guard printable else { throw LocalProfileError.invalidHost }
            value = String(decoding: buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
            return
        }

        var address = in_addr()
        if inet_pton(AF_INET, candidate, &address) == 1 {
            let parts = candidate.split(separator: ".", omittingEmptySubsequences: false)
            // Some inet_pton implementations accept leading zeroes. Do not pass an ambiguous
            // spelling on to a different resolver or use it as a second trust identity.
            guard parts.count == 4, parts.allSatisfy({ $0.count == 1 || $0.first != "0" }) else {
                throw LocalProfileError.invalidHost
            }
            value = candidate
            return
        }

        // Reject legacy/ambiguous IPv4 spellings (short, octal, hexadecimal, integer).
        // Preserve an explicit final DNS dot: a relative name can resolve via a search domain.
        let labels = (candidate.hasSuffix(".") ? candidate.dropLast() : candidate[...])
            .split(separator: ".", omittingEmptySubsequences: false)
        guard candidate.utf8.count <= (candidate.hasSuffix(".") ? 254 : 253),
              !labels.allSatisfy({ label in
                  let lower = label.lowercased()
                  return label.utf8.allSatisfy { (48...57).contains($0) }
                      || (lower.hasPrefix("0x") && lower.dropFirst(2).utf8.allSatisfy {
                          (48...57).contains($0) || (97...102).contains($0)
                      })
              }),
              labels.allSatisfy({ label in
                  (1...63).contains(label.utf8.count) && label.first != "-" && label.last != "-"
                      && label.utf8.allSatisfy {
                          (48...57).contains($0) || (65...90).contains($0) || (97...122).contains($0) || $0 == 45
                      }
              }) else { throw LocalProfileError.invalidHost }
        value = candidate.lowercased()
    }

    public init(from decoder: any Decoder) throws {
        try self.init(decoder.singleValueContainer().decode(String.self))
    }

    public func encode(to encoder: any Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(value)
    }
}

public struct SSHAddress: Hashable, Sendable, Codable {
    public let host: SSHHost
    public let port: UInt16

    public init(host: SSHHost, port: UInt16) throws {
        guard port != 0 else { throw LocalProfileError.invalidPort }
        self.host = host
        self.port = port
    }

    public init(host: String, port: String) throws {
        guard (1...5).contains(port.utf8.count), port.utf8.allSatisfy({ (48...57).contains($0) }),
              let parsed = UInt16(port) else { throw LocalProfileError.invalidPort }
        try self.init(host: SSHHost(host), port: parsed)
    }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        try self.init(host: container.decode(SSHHost.self, forKey: .host), port: container.decode(UInt16.self, forKey: .port))
    }

    public var displayText: String {
        host.value.contains(":") ? "[\(host.value)]:\(port)" : "\(host.value):\(port)"
    }
}

public enum LocalSSHAuthentication: String, CaseIterable, Sendable, Codable {
    case password, none
    case publicKey = "publickey"
    case keyboardInteractive = "keyboard-interactive"
}

/// Saved on this device only. Credentials are deliberately not part of this type.
public struct LocalServerProfile: Identifiable, Equatable, Sendable, Codable {
    public static let maximumJumpHosts = 3
    public let id: UUID
    public let name: String
    public let address: SSHAddress
    public let username: String
    public let authentication: LocalSSHAuthentication
    public let jumpServerID: UUID?
    public let tags: [String]

    public init(
        id: UUID = UUID(), name: String, address: SSHAddress, username: String,
        authentication: LocalSSHAuthentication, jumpServerID: UUID? = nil, tags: [String] = []
    ) throws {
        let displayName = name.trimmingCharacters(in: .whitespaces)
        guard (1...160).contains(displayName.utf8.count), Self.isSingleLine(displayName) else {
            throw LocalProfileError.invalidName
        }
        // Do not trim or case-fold the SSH username; for `none` it can itself be bearer-like.
        guard (1...1024).contains(username.utf8.count), Self.isSingleLine(username) else {
            throw LocalProfileError.invalidUsername
        }
        guard jumpServerID != id else { throw LocalProfileError.invalidJumpRoute }
        let normalizedTags = try Self.normalizedTags(tags)
        self.id = id
        self.name = displayName
        self.address = address
        self.username = username
        self.authentication = authentication
        self.jumpServerID = jumpServerID
        self.tags = normalizedTags
    }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        try self.init(
            id: container.decode(UUID.self, forKey: .id), name: container.decode(String.self, forKey: .name),
            address: container.decode(SSHAddress.self, forKey: .address),
            username: container.decode(String.self, forKey: .username),
            authentication: container.decode(LocalSSHAuthentication.self, forKey: .authentication),
            jumpServerID: container.decodeIfPresent(UUID.self, forKey: .jumpServerID),
            tags: container.decodeIfPresent([String].self, forKey: .tags) ?? []
        )
    }

    static func normalizedTags(_ tags: [String]) throws -> [String] {
        var seen = Set<String>()
        let uniqueTags = tags.map { $0.split(whereSeparator: \.isWhitespace).joined(separator: " ") }
            .filter { !$0.isEmpty && seen.insert($0.lowercased()).inserted }
        guard uniqueTags.count <= 10, uniqueTags.allSatisfy({ $0.utf16.count <= 24 && Self.isSingleLine($0) }) else {
            throw LocalProfileError.invalidTags
        }
        return uniqueTags
    }

    private static func isSingleLine(_ value: String) -> Bool {
        value.unicodeScalars.allSatisfy { !CharacterSet.controlCharacters.contains($0) && !CharacterSet.newlines.contains($0) }
    }
}
