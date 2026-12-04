import CryptoKit
import Foundation
import Security

/// OpenSSH SHA256 fingerprint of a raw SSH public-key blob, not its text wrapper.
public struct SSHFingerprint: Hashable, Sendable, Codable {
    public let value: String

    public init(publicKeyBlob: Data) {
        let digest = Data(SHA256.hash(data: publicKeyBlob)).base64EncodedString()
        self.value = "SHA256:" + digest.dropLast()
    }

    public init(_ value: String) throws {
        guard value.utf8.count == 50, value.hasPrefix("SHA256:"),
              let digest = Data(base64Encoded: String(value.dropFirst(7)) + "="), digest.count == 32,
              "SHA256:" + digest.base64EncodedString().dropLast() == value else {
            throw LocalProfileError.invalidFingerprint
        }
        self.value = value
    }

    public init(from decoder: any Decoder) throws {
        try self.init(decoder.singleValueContainer().decode(String.self))
    }

    public func encode(to encoder: any Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(value)
    }
}

/// Device-only profiles and trust pins are saved together in protected storage.
/// Host identity is the exact canonical host and port, including for jump profiles.
public struct LocalConfiguration: Sendable, Equatable {
    public static let maximumProfiles = 100
    public static let maximumKnownHosts = 200
    public static let maximumSnippets = 50
    public static let maximumDesktops = 32
    public static let maximumEncodedBytes = 192 * 1024

    public private(set) var profiles: [LocalServerProfile] = []
    public private(set) var snippets: [CommandSnippet] = []
    public private(set) var desktops: [LocalDesktopProfile] = []
    private var fingerprints: [SSHAddress: SSHFingerprint] = [:]
    private var passwords: [UUID: String] = [:]
    private var desktopPasswords: [UUID: String] = [:]
    private var lastConnected: [UUID: Date] = [:]
    private var operatingSystems: [UUID: ServerOperatingSystem] = [:]
    private var lastDesktopConnected: [UUID: Date] = [:]

    public init() {}

    public mutating func saveSnippet(_ snippet: CommandSnippet) throws {
        if let index = snippets.firstIndex(where: { $0.id == snippet.id }) {
            snippets[index] = snippet
        } else {
            guard snippets.count < Self.maximumSnippets else { throw LocalProfileError.capacityExceeded }
            snippets.append(snippet)
        }
    }

    public mutating func removeSnippet(id: UUID) {
        snippets.removeAll { $0.id == id }
    }

    public mutating func saveDesktop(_ profile: LocalDesktopProfile) throws {
        if let index = desktops.firstIndex(where: { $0.id == profile.id }) {
            let previous = desktops[index]
            if previous.address != profile.address || previous.username != profile.username || previous.domain != profile.domain {
                desktopPasswords.removeValue(forKey: profile.id)
            }
            if previous.address != profile.address || previous.username != profile.username ||
                previous.domain != profile.domain || previous.fingerprint != profile.fingerprint {
                lastDesktopConnected.removeValue(forKey: profile.id)
            }
            desktops[index] = profile
        } else {
            guard desktops.count < Self.maximumDesktops else { throw LocalProfileError.capacityExceeded }
            desktops.append(profile)
        }
    }

    public mutating func removeDesktop(id: UUID) {
        desktops.removeAll { $0.id == id }
        desktopPasswords.removeValue(forKey: id)
        lastDesktopConnected.removeValue(forKey: id)
    }

    public func desktopPassword(for profile: LocalDesktopProfile) -> String? {
        guard let saved = desktops.first(where: { $0.id == profile.id }), saved.address == profile.address,
              saved.username == profile.username, saved.domain == profile.domain else { return nil }
        return desktopPasswords[profile.id]
    }

    public mutating func setDesktopPassword(_ password: String?, for profile: LocalDesktopProfile) throws {
        guard desktops.contains(profile), password.map(LocalDesktopProfile.validPassword) ?? true else {
            throw LocalProfileError.invalidConfiguration
        }
        desktopPasswords[profile.id] = password
    }

    public mutating func setDesktopFingerprint(_ fingerprint: String, replacing previous: String?,
                                               for profile: LocalDesktopProfile) throws -> LocalDesktopProfile {
        guard let saved = desktops.first(where: { $0.id == profile.id }), saved.address == profile.address,
              saved.username == profile.username, saved.domain == profile.domain, saved.fingerprint == previous else {
            throw LocalProfileError.trustConflict
        }
        let updated = try LocalDesktopProfile(id: saved.id, name: saved.name, address: saved.address,
                                              username: saved.username, domain: saved.domain, fingerprint: fingerprint, tags: saved.tags)
        try saveDesktop(updated)
        return updated
    }

    public mutating func save(_ profile: LocalServerProfile) throws {
        var updated = profiles
        let previous = profiles.first(where: { $0.id == profile.id })
        if let index = updated.firstIndex(where: { $0.id == profile.id }) {
            updated[index] = profile
        } else {
            guard profiles.count < Self.maximumProfiles else { throw LocalProfileError.capacityExceeded }
            updated.append(profile)
        }
        try Self.validateRoutes(updated)
        if let previous {
            let identityChanged = previous.address != profile.address || previous.username != profile.username
            if identityChanged || profile.authentication != .password { passwords.removeValue(forKey: profile.id) }
            if identityChanged || previous.authentication != profile.authentication || previous.jumpServerID != profile.jumpServerID {
                lastConnected.removeValue(forKey: profile.id)
                operatingSystems.removeValue(forKey: profile.id)
            }
        }
        profiles = updated
    }

    public mutating func removeProfiles(ids: Set<UUID>) throws {
        let remaining = profiles.filter { !ids.contains($0.id) }
        guard !remaining.contains(where: { profile in profile.jumpServerID.map(ids.contains) == true }) else {
            throw LocalProfileError.jumpProfileInUse
        }
        profiles = remaining
        for id in ids {
            passwords.removeValue(forKey: id)
            lastConnected.removeValue(forKey: id)
            operatingSystems.removeValue(forKey: id)
        }
    }

    public func lastConnectedAt(_ id: UUID) -> Date? { lastConnected[id] }

    public func operatingSystem(for profile: LocalServerProfile) -> ServerOperatingSystem? {
        operatingSystems[profile.id]
    }

    @discardableResult
    public mutating func recordOperatingSystem(_ system: ServerOperatingSystem, for profile: LocalServerProfile) -> Bool {
        guard profiles.contains(profile), operatingSystems[profile.id] != system else { return false }
        operatingSystems[profile.id] = system
        return true
    }

    public func lastDesktopConnectedAt(_ id: UUID) -> Date? { lastDesktopConnected[id] }

    @discardableResult
    public mutating func recordConnection(to profile: LocalServerProfile, at date: Date = .now) -> Bool {
        guard profiles.contains(profile), date.timeIntervalSinceReferenceDate.isFinite,
              lastConnected[profile.id].map({ $0 < date }) ?? true else { return false }
        lastConnected[profile.id] = date
        return true
    }

    @discardableResult
    public mutating func recordDesktopConnection(to profile: LocalDesktopProfile, at date: Date = .now) -> Bool {
        guard desktops.contains(profile), date.timeIntervalSinceReferenceDate.isFinite,
              lastDesktopConnected[profile.id].map({ $0 < date }) ?? true else { return false }
        lastDesktopConnected[profile.id] = date
        return true
    }

    /// Returns the profiles in dial order, ending with the target.
    public func route(to id: UUID) throws -> [LocalServerProfile] {
        let byID = Dictionary(uniqueKeysWithValues: profiles.map { ($0.id, $0) })
        guard let profile = byID[id] else { throw LocalProfileError.invalidJumpRoute }
        return try Self.route(to: profile, byID: byID)
    }

    private static func validateRoutes(_ profiles: [LocalServerProfile]) throws {
        let byID = Dictionary(uniqueKeysWithValues: profiles.map { ($0.id, $0) })
        for profile in profiles { _ = try route(to: profile, byID: byID) }
    }

    private static func route(to profile: LocalServerProfile, byID: [UUID: LocalServerProfile]) throws -> [LocalServerProfile] {
        var ordered = [profile]
        var seen = Set([profile.id])
        while let jump = ordered.last?.jumpServerID {
            guard ordered.count <= LocalServerProfile.maximumJumpHosts, seen.insert(jump).inserted,
                  let hop = byID[jump] else { throw LocalProfileError.invalidJumpRoute }
            ordered.append(hop)
        }
        return ordered.reversed()
    }

    public func password(for profile: LocalServerProfile) -> String? {
        guard profiles.contains(profile) else { return nil }
        return passwords[profile.id]
    }

    public mutating func setPassword(_ value: String?, for profile: LocalServerProfile) throws {
        guard profiles.contains(profile), value.map({ profile.authentication == .password && $0.utf8.count <= 16 * 1024 }) ?? true else {
            throw LocalProfileError.invalidConfiguration
        }
        passwords[profile.id] = value
    }

    public func fingerprint(for address: SSHAddress) -> SSHFingerprint? {
        fingerprints[address]
    }

    public mutating func setFingerprint(
        _ fingerprint: SSHFingerprint, for address: SSHAddress, replacing previous: SSHFingerprint?
    ) throws {
        guard fingerprints[address] == previous else { throw LocalProfileError.trustConflict }
        guard previous != nil || fingerprints.count < Self.maximumKnownHosts else {
            throw LocalProfileError.capacityExceeded
        }
        fingerprints[address] = fingerprint
    }

    public init(encoded data: Data) throws {
        guard data.count <= Self.maximumEncodedBytes else { throw LocalProfileError.invalidConfiguration }
        do {
            let payload = try JSONDecoder().decode(Payload.self, from: data)
            guard payload.version == 1, payload.profiles.count <= Self.maximumProfiles,
                  payload.hosts.count <= Self.maximumKnownHosts,
                  Set(payload.profiles.map(\.id)).count == payload.profiles.count else {
                throw LocalProfileError.invalidConfiguration
            }
            self.profiles = payload.profiles
            let desktops = payload.desktops ?? []
            guard desktops.count <= Self.maximumDesktops, Set(desktops.map(\.id)).count == desktops.count else {
                throw LocalProfileError.invalidConfiguration
            }
            self.desktops = desktops
            let snippets = payload.snippets ?? []
            guard snippets.count <= Self.maximumSnippets, Set(snippets.map(\.id)).count == snippets.count else {
                throw LocalProfileError.invalidConfiguration
            }
            self.snippets = snippets
            let connections = payload.lastConnected ?? []
            let systems = payload.operatingSystems ?? [:]
            guard systems.keys.allSatisfy({ id in profiles.contains { $0.id == id } }) else {
                throw LocalProfileError.invalidConfiguration
            }
            operatingSystems = systems
            guard connections.count <= profiles.count, Set(connections.map(\.id)).count == connections.count else {
                throw LocalProfileError.invalidConfiguration
            }
            for connection in connections {
                guard let profile = profiles.first(where: { $0.id == connection.id }),
                      recordConnection(to: profile, at: connection.date) else { throw LocalProfileError.invalidConfiguration }
            }
            let desktopConnections = payload.lastDesktopConnected ?? []
            guard desktopConnections.count <= desktops.count,
                  Set(desktopConnections.map(\.id)).count == desktopConnections.count else {
                throw LocalProfileError.invalidConfiguration
            }
            for connection in desktopConnections {
                guard let profile = desktops.first(where: { $0.id == connection.id }),
                      recordDesktopConnection(to: profile, at: connection.date) else { throw LocalProfileError.invalidConfiguration }
            }
            try Self.validateRoutes(profiles)
            let saved = payload.savedPasswords ?? []
            guard saved.count <= Self.maximumProfiles, Set(saved.map(\.id)).count == saved.count else {
                throw LocalProfileError.invalidConfiguration
            }
            for entry in saved {
                guard let profile = profiles.first(where: { $0.id == entry.id }) else { throw LocalProfileError.invalidConfiguration }
                try setPassword(entry.value, for: profile)
            }
            let savedDesktops = payload.savedDesktopPasswords ?? []
            guard savedDesktops.count <= desktops.count, Set(savedDesktops.map(\.id)).count == savedDesktops.count else {
                throw LocalProfileError.invalidConfiguration
            }
            for entry in savedDesktops {
                guard let profile = desktops.first(where: { $0.id == entry.id }) else { throw LocalProfileError.invalidConfiguration }
                try setDesktopPassword(entry.value, for: profile)
            }
            for host in payload.hosts {
                guard fingerprints.updateValue(host.fingerprint, forKey: host.address) == nil else {
                    throw LocalProfileError.invalidConfiguration
                }
            }
        } catch {
            throw LocalProfileError.invalidConfiguration
        }
    }

    public func encoded() throws -> Data {
        let hosts = fingerprints.map { HostPin(address: $0.key, fingerprint: $0.value) }
            .sorted { $0.address.displayText < $1.address.displayText }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let saved = passwords.map { SavedPassword(id: $0.key, value: $0.value) }
            .sorted { $0.id.uuidString < $1.id.uuidString }
        let recent = lastConnected.map { LastConnection(id: $0.key, date: $0.value) }
            .sorted { $0.id.uuidString < $1.id.uuidString }
        let recentDesktops = lastDesktopConnected.map { LastConnection(id: $0.key, date: $0.value) }
            .sorted { $0.id.uuidString < $1.id.uuidString }
        let savedDesktops = desktopPasswords.map { SavedPassword(id: $0.key, value: $0.value) }
            .sorted { $0.id.uuidString < $1.id.uuidString }
        let data = try encoder.encode(Payload(version: 1, profiles: profiles, hosts: hosts, savedPasswords: saved.isEmpty ? nil : saved,
                                              snippets: snippets.isEmpty ? nil : snippets, lastConnected: recent.isEmpty ? nil : recent,
                                              desktops: desktops.isEmpty ? nil : desktops,
                                              lastDesktopConnected: recentDesktops.isEmpty ? nil : recentDesktops,
                                              savedDesktopPasswords: savedDesktops.isEmpty ? nil : savedDesktops,
                                              operatingSystems: operatingSystems.isEmpty ? nil : operatingSystems))
        guard data.count <= Self.maximumEncodedBytes else { throw LocalProfileError.capacityExceeded }
        return data
    }

    private struct Payload: Codable {
        let version: Int
        let profiles: [LocalServerProfile]
        let hosts: [HostPin]
        let savedPasswords: [SavedPassword]?
        let snippets: [CommandSnippet]?
        let lastConnected: [LastConnection]?
        let desktops: [LocalDesktopProfile]?
        let lastDesktopConnected: [LastConnection]?
        let savedDesktopPasswords: [SavedPassword]?
        let operatingSystems: [UUID: ServerOperatingSystem]?
    }

    private struct LastConnection: Codable {
        let id: UUID
        let date: Date
    }

    private struct SavedPassword: Codable {
        let id: UUID
        let value: String
    }

    private struct HostPin: Codable {
        let address: SSHAddress
        let fingerprint: SSHFingerprint
    }
}

public struct KeychainLocalConfiguration {
    public init() {}

    public func load() throws -> LocalConfiguration {
        var query = item
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return LocalConfiguration() }
        guard status == errSecSuccess, let data = result as? Data else { throw LocalProfileError.storageUnavailable }
        return try LocalConfiguration(encoded: data)
    }

    public func save(_ configuration: LocalConfiguration) throws {
        let data = try configuration.encoded()
        let properties: [String: Any] = [
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            kSecValueData as String: data,
        ]
        let status = SecItemUpdate(item as CFDictionary, properties as CFDictionary)
        if status == errSecItemNotFound {
            guard SecItemAdd(item.merging(properties) { _, new in new } as CFDictionary, nil) == errSecSuccess else {
                throw LocalProfileError.storageUnavailable
            }
        } else if status != errSecSuccess {
            throw LocalProfileError.storageUnavailable
        }
    }

    public func remove() throws {
        let result = SecItemDelete(item as CFDictionary)
        guard result == errSecSuccess || result == errSecItemNotFound else { throw LocalProfileError.storageUnavailable }
    }

    private var item: [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "com.cloudssh.mobile.local",
            kSecAttrAccount as String: "configuration-v1",
            kSecAttrSynchronizable as String: false,
            kSecUseDataProtectionKeychain as String: true,
        ]
    }
}
