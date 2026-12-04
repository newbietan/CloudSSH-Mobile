import CryptoKit
import Foundation
import NIOCore
import NIOSSH

public enum SSHKeyImportError: Error, Equatable, Sendable {
    case invalidFile, tooLarge, unsupportedKey, encryptedKey, invalidCertificate, certificateDoesNotMatch
    case passphraseFailed, unlockLimitExceeded
}

public struct SSHLockedPrivateKey: Sendable, CustomStringConvertible {
    private enum Format: Sendable {
        case pkcs8(SSHEncryptedPKCS8Key)
        case openSSH(SSHEncryptedOpenSSHKey)
    }

    private let format: Format
    fileprivate init(_ key: SSHEncryptedPKCS8Key) { format = .pkcs8(key) }
    fileprivate init(_ key: SSHEncryptedOpenSSHKey) { format = .openSSH(key) }
    public var description: String { "SSHLockedPrivateKey(<redacted>)" }

    public func unlock(passphrase: Data) throws -> SSHPrivateKeyIdentity {
        switch format {
        case .pkcs8(let key): try key.unlock(passphrase: passphrase)
        case .openSSH(let key): try key.unlock(passphrase: passphrase)
        }
    }
}

/// Imported for the current connection only. The key and its optional certificate stay on the device.
public struct SSHPrivateKeyIdentity: Sendable, CustomStringConvertible, CustomReflectable {
    public enum ImportResult: Sendable {
        case ready(SSHPrivateKeyIdentity)
        case encrypted(SSHLockedPrivateKey)
    }

    public static let maximumFileBytes = 32 * 1024
    private let key: NIOSSHPrivateKey
    private let certificate: NIOSSHPublicKey?

    public var description: String { "SSHPrivateKeyIdentity(<redacted>)" }
    public var customMirror: Mirror { Mirror(self, children: [:]) }
    public var hasCertificate: Bool { certificate != nil }

    public static func importFile(_ data: Data) throws -> ImportResult {
        let text = try pemText(data)
        if text.hasPrefix("-----BEGIN ENCRYPTED PRIVATE KEY-----") {
            return .encrypted(try SSHLockedPrivateKey(SSHEncryptedPKCS8Key(der: pemPayload(text, label: "ENCRYPTED PRIVATE KEY"))))
        }
        if text.hasPrefix("-----BEGIN OPENSSH PRIVATE KEY-----") {
            let envelope = try OpenSSHKeyEnvelope(pemPayload(text, label: "OPENSSH PRIVATE KEY"))
            if envelope.cipher == "none" { return .ready(try envelope.readUnencrypted()) }
            return .encrypted(try SSHLockedPrivateKey(SSHEncryptedOpenSSHKey(envelope)))
        }
        return .ready(try Self(pem: text))
    }

    public init(privateKey data: Data) throws {
        try self.init(pem: Self.pemText(data))
    }

    private init(pem text: String) throws {
        if text.contains("-----BEGIN ENCRYPTED PRIVATE KEY-----") || text.contains("Proc-Type: 4,ENCRYPTED") {
            throw SSHKeyImportError.encryptedKey
        }
        if text.hasPrefix("-----BEGIN OPENSSH PRIVATE KEY-----") {
            self = try OpenSSHKeyEnvelope(Self.pemPayload(text, label: "OPENSSH PRIVATE KEY")).readUnencrypted()
            return
        } else if text.hasPrefix("-----BEGIN PRIVATE KEY-----") || text.hasPrefix("-----BEGIN EC PRIVATE KEY-----") {
            key = try Self.pemKey(text)
        } else if text.hasPrefix("-----BEGIN RSA PRIVATE KEY-----") {
            let der = try Self.pemPayload(text, label: "RSA PRIVATE KEY")
            guard let rsa = try? NIOSSHPrivateKey(rsaPrivateKeyDER: der) else { throw SSHKeyImportError.unsupportedKey }
            key = rsa
        } else {
            throw SSHKeyImportError.unsupportedKey
        }
        certificate = nil
    }

    init(pkcs8DER: Data) throws {
        key = try Self.derKey(pkcs8DER)
        certificate = nil
    }

    fileprivate init(key: NIOSSHPrivateKey, certificate: NIOSSHPublicKey?) {
        self.key = key
        self.certificate = certificate
    }

    public func removingCertificate() -> Self { Self(key: key, certificate: nil) }

    public func withCertificate(_ data: Data) throws -> Self {
        guard data.count <= Self.maximumFileBytes else { throw SSHKeyImportError.tooLarge }
        guard let text = String(data: data, encoding: .utf8), text.split(whereSeparator: \.isNewline).count == 1,
              let publicKey = try? NIOSSHPublicKey(openSSHPublicKey: text.trimmingCharacters(in: .whitespacesAndNewlines)),
              let certificate = NIOSSHCertifiedPublicKey(publicKey), certificate.type == .user else {
            throw SSHKeyImportError.invalidCertificate
        }
        guard certificate.key == key.publicKey else { throw SSHKeyImportError.certificateDoesNotMatch }
        return Self(key: key, certificate: publicKey)
    }

    fileprivate func withEphemeralCertificate(_ text: String) throws -> Self {
        guard text.utf8.count <= Self.maximumFileBytes else { throw SSHKeyImportError.tooLarge }
        let issued = try withCertificate(Data(text.utf8))
        let fields = text.trimmingCharacters(in: .whitespacesAndNewlines).split(separator: " ", maxSplits: 2)
        guard let publicKey = issued.certificate, let certificate = NIOSSHCertifiedPublicKey(publicKey),
              String(openSSHPublicKey: publicKey) == fields.prefix(2).joined(separator: " "),
              let principal = certificate.validPrincipals.first, !principal.isEmpty else {
            throw SSHKeyImportError.invalidCertificate
        }
        let now = Date().timeIntervalSince1970
        // Check the signed expiry before SwiftNIO converts it to a wall clock. Cloudflare's certificate
        // expires in minutes. Keep headroom for issuers that allow a longer connection window.
        guard now >= 0, Double(certificate.validAfter) <= now, now < Double(certificate.validBefore),
              Double(certificate.validBefore) <= now + 3600 else {
            throw SSHKeyImportError.invalidCertificate
        }
        do {
            // This checks signature integrity. The target's sshd applies its trusted CA, principal
            // mappings, and critical option policies when accepting the certificate.
            _ = try certificate.validate(principal: principal, type: .user,
                                         allowedAuthoritySigningKeys: [certificate.signatureKey],
                                         acceptableCriticalOptions: Array(certificate.criticalOptions.keys))
        } catch {
            throw SSHKeyImportError.invalidCertificate
        }
        return issued
    }

    func offer() -> NIOSSHUserAuthenticationOffer.Offer {
        if let certificate, let certifiedKey = NIOSSHCertifiedPublicKey(certificate) {
            return .privateKey(.init(privateKey: key, certifiedKey: certifiedKey))
        }
        return .privateKey(.init(privateKey: key))
    }

    private static func pemText(_ data: Data) throws -> String {
        guard data.count <= maximumFileBytes else { throw SSHKeyImportError.tooLarge }
        guard let text = String(data: data, encoding: .utf8) else { throw SSHKeyImportError.invalidFile }
        return text.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private static func pemPayload(_ text: String, label: String) throws -> Data {
        let lines = text.split(whereSeparator: \.isNewline)
        guard lines.count >= 3, lines.first == "-----BEGIN \(label)-----", lines.last == "-----END \(label)-----",
              let payload = Data(base64Encoded: lines.dropFirst().dropLast().joined()) else {
            throw SSHKeyImportError.invalidFile
        }
        return payload
    }

    private static func pemKey(_ text: String) throws -> NIOSSHPrivateKey {
        if text.hasPrefix("-----BEGIN PRIVATE KEY-----") {
            return try derKey(pemPayload(text, label: "PRIVATE KEY"))
        }
        if let key = try? P256.Signing.PrivateKey(pemRepresentation: text) { return .init(p256Key: key) }
        if let key = try? P384.Signing.PrivateKey(pemRepresentation: text) { return .init(p384Key: key) }
        if let key = try? P521.Signing.PrivateKey(pemRepresentation: text) { return .init(p521Key: key) }
        throw SSHKeyImportError.unsupportedKey
    }

    private static func derKey(_ bytes: Data) throws -> NIOSSHPrivateKey {
        if let key = try? P256.Signing.PrivateKey(derRepresentation: bytes) { return .init(p256Key: key) }
        if let key = try? P384.Signing.PrivateKey(derRepresentation: bytes) { return .init(p384Key: key) }
        if let key = try? P521.Signing.PrivateKey(derRepresentation: bytes) { return .init(p521Key: key) }
        // RFC 8410 Ed25519 PrivateKeyInfo version 0, no parameters, a nested 32-byte seed.
        let prefix: [UInt8] = [0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20]
        if bytes.count == prefix.count + 32, bytes.starts(with: prefix) {
            return try .init(ed25519Key: Curve25519.Signing.PrivateKey(rawRepresentation: bytes.suffix(32)))
        }
        if let rsa = try? NIOSSHPrivateKey(rsaPrivateKeyDER: bytes) { return rsa }
        throw SSHKeyImportError.unsupportedKey
    }

    init(openSSHPayload: ByteBuffer, publicBlob: ByteBuffer, blockSize: Int) throws {
        var payload = openSSHPayload
        guard payload.readableBytes.isMultiple(of: blockSize),
              let check = payload.readInteger(as: UInt32.self), check == payload.readInteger(as: UInt32.self) else {
            throw SSHKeyImportError.invalidFile
        }
        let algorithm = try payload.readKeyString()
        let key: NIOSSHPrivateKey
        if algorithm == "ssh-ed25519" {
            let point = try payload.readKeyBytes().readableBytesView
            let secret = try payload.readKeyBytes().readableBytesView
            guard point.count == 32, secret.count == 64, secret.suffix(32).elementsEqual(point) else {
                throw SSHKeyImportError.invalidFile
            }
            let parsed = try Curve25519.Signing.PrivateKey(rawRepresentation: secret.prefix(32))
            guard parsed.publicKey.rawRepresentation.elementsEqual(point) else { throw SSHKeyImportError.invalidFile }
            key = .init(ed25519Key: parsed)
        } else if algorithm == "ssh-rsa" {
            key = try Self.readRSA(from: &payload)
        } else {
            key = try Self.readECDSA(algorithm: algorithm, from: &payload)
        }
        _ = try payload.readKeyBytes() // Comment.
        let padding = payload.readableBytesView
        guard padding.count < blockSize, padding.enumerated().allSatisfy({ $0.element == $0.offset + 1 }),
              let keyTextBlob = String(openSSHPublicKey: key.publicKey).split(separator: " ").dropFirst().first,
              let actual = Data(base64Encoded: String(keyTextBlob)), actual.elementsEqual(publicBlob.readableBytesView) else {
            throw SSHKeyImportError.invalidFile
        }
        self.key = key
        certificate = nil
    }

    private static func readRSA(from payload: inout ByteBuffer) throws -> NIOSSHPrivateKey {
        let modulus = try payload.readPositiveKeyNumber(maximumBytes: 1024)
        let publicExponent = try payload.readPositiveKeyNumber(maximumBytes: 8)
        let privateExponent = try payload.readPositiveKeyNumber(maximumBytes: modulus.count)
        // OpenSSH encodes the CRT coefficient. Swift Crypto derives it from the validated primes.
        _ = try payload.readPositiveKeyNumber(maximumBytes: modulus.count)
        let firstPrime = try payload.readPositiveKeyNumber(maximumBytes: modulus.count)
        let secondPrime = try payload.readPositiveKeyNumber(maximumBytes: modulus.count)
        guard let key = try? NIOSSHPrivateKey(rsaModulus: modulus, publicExponent: publicExponent,
                                             privateExponent: privateExponent, firstPrime: firstPrime, secondPrime: secondPrime) else {
            throw SSHKeyImportError.invalidFile
        }
        return key
    }

    private static func readECDSA(algorithm: String, from payload: inout ByteBuffer) throws -> NIOSSHPrivateKey {
        guard ["ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"].contains(algorithm) else {
            throw SSHKeyImportError.unsupportedKey
        }
        let curve = try payload.readKeyString()
        let point = Data(try payload.readKeyBytes().readableBytesView)
        let integer = Data(try payload.readKeyBytes().readableBytesView)
        guard algorithm == "ecdsa-sha2-\(curve)", let first = integer.first, first < 0x80 else {
            throw SSHKeyImportError.invalidFile
        }
        let scalar = first == 0 ? integer.dropFirst() : integer[...]
        guard let lead = scalar.first, first != 0 || lead >= 0x80 else { throw SSHKeyImportError.invalidFile }
        func padded(_ length: Int) throws -> Data {
            guard scalar.count <= length else { throw SSHKeyImportError.invalidFile }
            return Data(repeating: 0, count: length - scalar.count) + scalar
        }
        switch curve {
        case "nistp256":
            let key = try P256.Signing.PrivateKey(rawRepresentation: padded(32))
            guard key.publicKey.x963Representation == point else { throw SSHKeyImportError.invalidFile }
            return .init(p256Key: key)
        case "nistp384":
            let key = try P384.Signing.PrivateKey(rawRepresentation: padded(48))
            guard key.publicKey.x963Representation == point else { throw SSHKeyImportError.invalidFile }
            return .init(p384Key: key)
        case "nistp521":
            let key = try P521.Signing.PrivateKey(rawRepresentation: padded(66))
            guard key.publicKey.x963Representation == point else { throw SSHKeyImportError.invalidFile }
            return .init(p521Key: key)
        default: throw SSHKeyImportError.unsupportedKey
        }
    }
}

/// A fresh P-256 key for one short-lived SSH user certificate request.
public struct SSHEphemeralCertificateKey: Sendable, CustomStringConvertible, CustomReflectable {
    private let key = NIOSSHPrivateKey(p256Key: P256.Signing.PrivateKey())

    public init() {}

    public var publicKeyOpenSSH: String { String(openSSHPublicKey: key.publicKey) }
    public var description: String { "SSHEphemeralCertificateKey(<redacted>)" }
    public var customMirror: Mirror { Mirror(self, children: [:]) }

    public func identity(certificate: String) throws -> SSHPrivateKeyIdentity {
        try SSHPrivateKeyIdentity(key: key, certificate: nil).withEphemeralCertificate(certificate)
    }
}

extension ByteBuffer {
    fileprivate mutating func readPositiveKeyNumber(maximumBytes: Int) throws -> Data {
        let raw = try readKeyBytes().readableBytesView
        guard let first = raw.first, first < 128 else { throw SSHKeyImportError.invalidFile }
        let magnitude = first == 0 ? raw.dropFirst() : raw
        guard (1...maximumBytes).contains(magnitude.count), first != 0 || (magnitude.first ?? 0) >= 128 else {
            throw SSHKeyImportError.invalidFile
        }
        return Data(magnitude)
    }
    mutating func readKeyBytes() throws -> ByteBuffer {
        guard let length = readInteger(as: UInt32.self), let bytes = readSlice(length: Int(length)) else {
            throw SSHKeyImportError.invalidFile
        }
        return bytes
    }

    mutating func readKeyString() throws -> String {
        let bytes = try readKeyBytes()
        guard let text = String(bytes: bytes.readableBytesView, encoding: .utf8) else { throw SSHKeyImportError.invalidFile }
        return text
    }
}
