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
/// Host identity for this direct-only implementation is the exact canonical host and port.
public struct LocalConfiguration: Sendable, Equatable {
    public static let maximumProfiles = 100
    public static let maximumKnownHosts = 200
    public static let maximumEncodedBytes = 192 * 1024

    public private(set) var profiles: [LocalServerProfile] = []
    private var fingerprints: [SSHAddress: SSHFingerprint] = [:]
    private var passwords: [UUID: String] = [:]

    public init() {}

    public mutating func save(_ profile: LocalServerProfile) throws {
        if let index = profiles.firstIndex(where: { $0.id == profile.id }) {
            let before = profiles[index]
            if profile.address != before.address || profile.username != before.username || profile.authentication != .password {
                passwords.removeValue(forKey: profile.id)
            }
            profiles[index] = profile
        } else {
            guard profiles.count < Self.maximumProfiles else { throw LocalProfileError.capacityExceeded }
            profiles.append(profile)
        }
    }

    public mutating func removeProfile(id: UUID) {
        // Removing a profile does not erase the host pin and turn reuse into a silent first trust.
        profiles.removeAll { $0.id == id }
        passwords.removeValue(forKey: id)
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
            let saved = payload.savedPasswords ?? []
            guard saved.count <= Self.maximumProfiles, Set(saved.map(\.id)).count == saved.count else {
                throw LocalProfileError.invalidConfiguration
            }
            for entry in saved {
                guard let profile = profiles.first(where: { $0.id == entry.id }) else { throw LocalProfileError.invalidConfiguration }
                try setPassword(entry.value, for: profile)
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
        let data = try encoder.encode(Payload(version: 1, profiles: profiles, hosts: hosts, savedPasswords: saved.isEmpty ? nil : saved))
        guard data.count <= Self.maximumEncodedBytes else { throw LocalProfileError.capacityExceeded }
        return data
    }

    private struct Payload: Codable {
        let version: Int
        let profiles: [LocalServerProfile]
        let hosts: [HostPin]
        let savedPasswords: [SavedPassword]?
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
