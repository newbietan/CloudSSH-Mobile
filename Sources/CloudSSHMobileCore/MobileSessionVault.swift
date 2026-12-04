import CryptoKit
import Foundation
import Security

/// The wrapped key is a Secure Enclave representation. Access refresh data has its own record.
package struct MobileBindingRecord: Equatable, Sendable {
    let origin: CloudSSHInstanceOrigin
    let accountID: String
    let deviceID: String
    let wrappedKey: Data
    let usesManagedAccess: Bool

    package init(origin: CloudSSHInstanceOrigin, accountID: String, deviceID: String, wrappedKey: Data,
                 usesManagedAccess: Bool = false) throws {
        guard MobileBase64.decode(accountID, length: 16) != nil, MobileBase64.decode(deviceID, length: 16) != nil,
              (1...2048).contains(wrappedKey.count) else { throw MobileAuthContractError.invalidStoredSession }
        self.origin = origin
        self.accountID = accountID
        self.deviceID = deviceID
        self.wrappedKey = wrappedKey
        self.usesManagedAccess = usesManagedAccess
    }

    package func seal(using installationKey: Data) throws -> Data {
        guard installationKey.count == 32 else { throw MobileAuthContractError.storageUnavailable }
        let payload = try JSONEncoder().encode(Wire(version: 1, origin: origin.value, accountID: accountID,
                                                    deviceID: deviceID, wrappedKey: wrappedKey,
                                                    managedAccess: usesManagedAccess ? true : nil))
        guard let combined = try AES.GCM.seal(payload, using: SymmetricKey(data: installationKey),
            authenticating: Self.context).combined else { throw MobileAuthContractError.storageUnavailable }
        return combined
    }

    package static func open(_ bytes: Data, using installationKey: Data?) throws -> Self {
        guard let installationKey, installationKey.count == 32, bytes.count <= 4096,
              let box = try? AES.GCM.SealedBox(combined: bytes),
              let plain = try? AES.GCM.open(box, using: SymmetricKey(data: installationKey), authenticating: context),
              let wire = try? JSONDecoder().decode(Wire.self, from: plain), wire.version == 1,
              let instance = try? CloudSSHInstanceOrigin(wire.origin), instance.value == wire.origin else {
            throw MobileAuthContractError.invalidStoredSession
        }
        return try Self(origin: instance, accountID: wire.accountID, deviceID: wire.deviceID, wrappedKey: wire.wrappedKey,
                        usesManagedAccess: wire.managedAccess == true)
    }

    private static let context = Data("cloudssh-mobile-installation-v1".utf8)
    private struct Wire: Codable {
        let version: Int
        let origin, accountID, deviceID: String
        let wrappedKey: Data
        let managedAccess: Bool?
    }
}

#if os(iOS) || os(macOS)
/// No software fallback for pairing. Use a physical device to enroll.
public struct MobileDeviceSigner: Sendable {
    private let key: SecureEnclave.P256.Signing.PrivateKey

    public init() throws {
        guard SecureEnclave.isAvailable, let control = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage], nil
        ) else { throw MobileAuthContractError.keyUnavailable }
        do { key = try SecureEnclave.P256.Signing.PrivateKey(accessControl: control) }
        catch { throw MobileAuthContractError.keyUnavailable }
    }

    fileprivate init(wrappedKey: Data) throws {
        guard SecureEnclave.isAvailable else { throw MobileAuthContractError.keyUnavailable }
        do { key = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: wrappedKey) }
        catch { throw MobileAuthContractError.keyUnavailable }
    }

    public var publicKey: String { MobileBase64.encode(key.publicKey.x963Representation) }
    fileprivate var wrappedKey: Data { key.dataRepresentation }

    func sign(_ message: Data) throws -> String {
        do { return MobileBase64.encode(try key.signature(for: message).rawRepresentation) }
        catch { throw MobileAuthContractError.keyUnavailable }
    }
}

public struct MobileDeviceIdentity: Sendable, CustomStringConvertible {
    public let instance: CloudSSHInstanceOrigin
    public let deviceID: String
    public let access: MobileAccessSession?
    fileprivate let signer: MobileDeviceSigner
    public var description: String { "MobileDeviceIdentity(<redacted>)" }

    public init(instance: CloudSSHInstanceOrigin, deviceID: String, signer: MobileDeviceSigner, access: MobileAccessSession? = nil) throws {
        guard MobileBase64.decode(deviceID, length: 16) != nil, access.map({ $0.instance == instance }) ?? true else {
            throw MobileAuthContractError.invalidStoredSession
        }
        self.instance = instance
        self.deviceID = deviceID
        self.signer = signer
        self.access = access
    }

    func authorization(method: String, target: String, body: Data) throws -> String {
        "CloudSSH-Device " + (try proof(method: method, target: target, body: body))
    }

    func proof(method: String, target: String, body: Data) throws -> String {
        let nonce = try MobileBase64.randomToken(count: 16)
        let now = Int64(Date().timeIntervalSince1970 * 1000)
        let input = try MobileRequestProof.signingInput(instance: instance, method: method, target: target,
                                                        deviceID: deviceID, nowMS: now, nonce: nonce, body: body)
        return "\(deviceID).\(now).\(nonce).\(try signer.sign(input))"
    }

    func authenticate(_ input: URLRequest, target: String, body: Data) async throws -> URLRequest {
        guard let url = input.url?.absoluteString, let method = input.httpMethod,
              url == instance.value + target || url == "wss" + instance.value.dropFirst(5) + target else {
            throw MobileCloudError.invalidResponse
        }
        var request = input
        if let access {
            request.setValue("Bearer " + (try await access.bearer()), forHTTPHeaderField: "Authorization")
            request.setValue(try proof(method: method, target: target, body: body), forHTTPHeaderField: "X-CloudSSH-Device")
        } else {
            request.setValue(try authorization(method: method, target: target, body: body), forHTTPHeaderField: "Authorization")
        }
        return request
    }
}

public struct MobileDeviceSession: Sendable, CustomStringConvertible {
    fileprivate let record: MobileBindingRecord
    public let identity: MobileDeviceIdentity
    public var instance: CloudSSHInstanceOrigin { identity.instance }
    public var accountID: String { record.accountID }
    public var deviceID: String { identity.deviceID }
    public var description: String { "MobileDeviceSession(<redacted>)" }

    public init(identity: MobileDeviceIdentity, accountID: String) throws {
        record = try MobileBindingRecord(origin: identity.instance, accountID: accountID,
                                         deviceID: identity.deviceID, wrappedKey: identity.signer.wrappedKey,
                                         usesManagedAccess: identity.access != nil)
        self.identity = identity
    }

    fileprivate init(record: MobileBindingRecord, access: MobileAccessSession?) throws {
        self.record = record
        identity = try MobileDeviceIdentity(instance: record.origin, deviceID: record.deviceID,
                                             signer: MobileDeviceSigner(wrappedKey: record.wrappedKey), access: access)
    }
}

/// Optional cloud state is separate from the local profile vault. Reinstall/update semantics
/// depend on a protected install file, not on whether iOS happens to retain Keychain items.
@MainActor
public struct MobileSessionVault {
    public init() {}

    public func load() throws -> MobileDeviceSession? {
        guard let key = try readInstallKey() else { return nil }
        var query = Self.item
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = result as? Data else { throw MobileAuthContractError.storageUnavailable }
        let record = try MobileBindingRecord.open(data, using: key)
        let access = record.usesManagedAccess ? try MobileAccessSession(instance: record.origin,
            persistence: makeAccessPersistence(instance: record.origin, deviceID: record.deviceID, key: key)) : nil
        return try MobileDeviceSession(record: record, access: access)
    }

    /// Caller owns the in-memory pairing generation. Never replace a live installation implicitly.
    public func saveNew(_ session: MobileDeviceSession, beforeCommit: () throws -> Void) async throws {
        guard try load() == nil else { throw MobileAuthContractError.staleSession }
        let key = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
        let sealed = try session.record.seal(using: key)
        // An uninstall may retain the previous encrypted Keychain record. Clear it *before*
        // writing the new install key so a crash cannot make the old record appear current.
        try Self.removeItem()
        try writeInstallKey(key)
        do {
            if let access = session.identity.access {
                try await access.enablePersistence(makeAccessPersistence(instance: session.instance, deviceID: session.deviceID, key: key))
            }
            try Task.checkCancellation()
            try beforeCommit()
            guard try readInstallKey() == key else { throw MobileAuthContractError.staleSession }
        } catch {
            if (try? readInstallKey()) == key { try? remove() }
            throw error
        }
        let attributes = Self.item.merging([
            kSecValueData as String: sealed,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        ]) { _, value in value }
        guard SecItemAdd(attributes as CFDictionary, nil) == errSecSuccess else {
            try? remove()
            throw MobileAuthContractError.storageUnavailable
        }
    }

    public func remove() throws {
        // Either destruction independently makes the retained blob unusable; try both.
        let keyCleared: Bool
        do { try FileManager.default.removeItem(at: installFile()); keyCleared = true }
        catch let error as CocoaError where error.code == .fileNoSuchFile || error.code == .fileReadNoSuchFile { keyCleared = true }
        catch { keyCleared = false }
        do { try Self.removeItem() }
        catch { if !keyCleared { throw MobileAuthContractError.storageUnavailable } }
        if let folder = try? installFile().deletingLastPathComponent().appendingPathComponent("access", isDirectory: true) {
            try? FileManager.default.removeItem(at: folder)
        }
    }

    private func makeAccessPersistence(instance: CloudSSHInstanceOrigin, deviceID: String, key: Data) throws -> MobileAccessPersistence {
        let installationFile = try installFile()
        let location = installationFile.deletingLastPathComponent().appendingPathComponent("access", isDirectory: true)
            .appendingPathComponent(deviceID, isDirectory: false)
        return MobileAccessPersistence(instance: instance, deviceID: deviceID, key: key, location: location,
                                       installationFile: installationFile)
    }

    private func installFile() throws -> URL {
        guard let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first else {
            throw MobileAuthContractError.storageUnavailable
        }
        return base.appendingPathComponent("CloudSSH-Installation", isDirectory: true).appendingPathComponent("binding-key")
    }

    private func readInstallKey() throws -> Data? {
        do {
            let file = try installFile()
            let size = try file.resourceValues(forKeys: [.fileSizeKey]).fileSize
            guard size == 32 else { throw MobileAuthContractError.storageUnavailable }
            return try Data(contentsOf: file)
        } catch let error as CocoaError where error.code == .fileNoSuchFile || error.code == .fileReadNoSuchFile { return nil }
        catch { throw MobileAuthContractError.storageUnavailable }
    }

    private func writeInstallKey(_ data: Data) throws {
        let file = try installFile()
        var folder = file.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        var excluded = URLResourceValues()
        excluded.isExcludedFromBackup = true
        try folder.setResourceValues(excluded)
        #if os(iOS)
        try data.write(to: file, options: [.atomic, .completeFileProtection])
        #else
        try data.write(to: file, options: .atomic)
        #endif
        // Atomic writes replace file metadata. Set the exclusion before we publish any
        // corresponding Keychain item, even though the containing directory is excluded too.
        var protectedFile = file
        try protectedFile.setResourceValues(excluded)
    }

    private static func removeItem() throws {
        let status = SecItemDelete(item as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw MobileAuthContractError.storageUnavailable }
    }

    private static var item: [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: "org.cloudssh.mobile.pairing.v1", kSecAttrAccount as String: "install",
         kSecAttrSynchronizable as String: false, kSecUseDataProtectionKeychain as String: true]
    }
}
#endif
