import CryptoKit
import Foundation
import Security

public enum MobileAuthContractError: Error, Equatable, Sendable {
    case entropyUnavailable, invalidPairing, invalidChallenge, keyUnavailable, invalidStoredSession, storageUnavailable
    case staleSession
}

/// Fixed-width, canonical tokens. Reject padding and multiple spellings of the same bytes.
enum MobileBase64 {
    static func encode(_ data: Data) -> String {
        data.base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }

    static func decode(_ value: String, length: Int) -> Data? {
        let maximum = (length * 4 + 2) / 3
        guard value.utf8.count == maximum, value.utf8.allSatisfy({ byte in
            (48...57).contains(byte) || (65...90).contains(byte) || (97...122).contains(byte) || byte == 45 || byte == 95
        }), let bytes = Data(base64Encoded: value.replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/") + String(repeating: "=", count: (4 - maximum % 4) % 4)),
              bytes.count == length, encode(bytes) == value else { return nil }
        return bytes
    }

    static func digest(_ text: String) -> String { digest(Data(text.utf8)) }
    static func digest(_ bytes: Data) -> String { encode(Data(SHA256.hash(data: bytes))) }

    static func randomToken(count: Int) throws -> String {
        var entropy = Data(count: count)
        let status = entropy.withUnsafeMutableBytes { buffer -> OSStatus in
            guard let address = buffer.baseAddress else { return errSecParam }
            return SecRandomCopyBytes(kSecRandomDefault, buffer.count, address)
        }
        guard status == errSecSuccess else { throw MobileAuthContractError.entropyUnavailable }
        return encode(entropy)
    }
}

/// An ephemeral invitation, never stored or sent to a URL selected by the server.
public struct MobilePairingInvite: Sendable, CustomStringConvertible {
    public static let link = "org.cloudssh.mobile.development://pair/v1"
    public let instance: CloudSSHInstanceOrigin
    public let usesManagedAccess: Bool
    let code: String
    public var description: String { "MobilePairingInvite(<redacted>)" }

    public init(_ text: String) throws {
        guard text.utf8.count <= 850, text.hasPrefix(Self.link + "?"), !text.contains("#"),
              let url = URLComponents(string: text), let fields = url.queryItems,
              Set(fields.map(\.name)) == (fields.count == 2 ? ["origin", "code"] : ["origin", "code", "access"]),
              Set(fields.map(\.name)).count == fields.count,
              fields.count == 2 || fields.first(where: { $0.name == "access" })?.value == "managed-oauth",
              let originText = fields.first(where: { $0.name == "origin" })?.value,
              let origin = try? CloudSSHInstanceOrigin(originText), origin.value == originText,
              let code = fields.first(where: { $0.name == "code" })?.value,
              MobileBase64.decode(code, length: 32) != nil else { throw MobileAuthContractError.invalidPairing }
        instance = origin
        usesManagedAccess = fields.count == 3
        self.code = code
    }

    package func signingInput(publicKey: String, deviceName: String) -> Data {
        MobileRequestProof.input(["cloudssh-mobile-pair-claim-v1", instance.value, MobileBase64.digest(code), publicKey, deviceName])
    }
}

package enum MobileRequestProof {
    static func input(_ fields: [String]) -> Data { Data(fields.joined(separator: "\n").utf8) }

    package static func signingInput(instance: CloudSSHInstanceOrigin, method: String, target: String,
                                     deviceID: String, nowMS: Int64, nonce: String, body: Data) throws -> Data {
        guard ["GET", "POST", "PUT", "DELETE"].contains(method), target.hasPrefix("/api/mobile/v1/"),
              target.utf8.count <= 270, target.utf8.allSatisfy({ (0x21...0x7e).contains($0) }), !target.contains("#"),
              MobileBase64.decode(deviceID, length: 16) != nil, MobileBase64.decode(nonce, length: 16) != nil,
              (1_000_000_000_000...9_999_999_999_999).contains(nowMS) else { throw MobileAuthContractError.invalidChallenge }
        return input(["cloudssh-mobile-request-v1", instance.value, method, target, deviceID, String(nowMS), nonce, MobileBase64.digest(body)])
    }
}

/// Expiring, server-bound SSH envelope context. All HTTP requests have independent device proofs.
public struct MobileDeviceChallenge: Sendable, CustomStringConvertible {
    public enum Operation: Sendable { case sshConnect }
    static let maximumSafeMilliseconds: Int64 = 9_007_199_254_740_991
    public let instance: CloudSSHInstanceOrigin
    public let operation: Operation
    public let deviceID: String
    public let nonce: String
    public let expiresAtMS: Int64
    public var description: String { "MobileDeviceChallenge(<redacted>)" }

    public init(instance: CloudSSHInstanceOrigin, operation: Operation, deviceID: String, nonce: String, expiresAtMS: Int64) throws {
        guard MobileBase64.decode(deviceID, length: 16) != nil, MobileBase64.decode(nonce, length: 32) != nil,
              (1...Self.maximumSafeMilliseconds).contains(expiresAtMS) else { throw MobileAuthContractError.invalidChallenge }
        self.instance = instance
        self.operation = operation
        self.deviceID = deviceID
        self.nonce = nonce
        self.expiresAtMS = expiresAtMS
    }

    public func isLive(nowMS: Int64) -> Bool {
        nowMS >= 0 && nowMS < expiresAtMS && expiresAtMS - nowMS <= 60_000
    }
}
