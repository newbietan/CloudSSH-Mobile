import CommonCrypto
import Foundation
import NIOCore

/// A bounded PBES2 envelope from a local file. It contains no passphrase or decrypted secret.
struct SSHEncryptedPKCS8Key: Sendable {
    private let salt: Data
    private let iterations: UInt32
    private let prf: CCPseudoRandomAlgorithm
    private let keySize: Int
    private let iv: Data
    private let ciphertext: Data

    init(der: Data) throws {
        var root = PKCS8Reader(ByteBuffer(bytes: der))
        var envelope = try root.sequence()
        try root.requireEnd()
        var algorithm = try envelope.sequence()
        guard try algorithm.oid() == [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 5, 13] else { // PBES2
            throw SSHKeyImportError.encryptedKey
        }
        var parameters = try algorithm.sequence()
        try algorithm.requireEnd()
        var kdf = try parameters.sequence()
        var cipher = try parameters.sequence()
        try parameters.requireEnd()
        guard try kdf.oid() == [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 5, 12] else { // PBKDF2
            throw SSHKeyImportError.encryptedKey
        }
        var derivation = try kdf.sequence()
        try kdf.requireEnd()

        salt = try derivation.octets()
        iterations = try derivation.integer()
        guard (8...64).contains(salt.count), (1...1_000_000).contains(iterations) else {
            throw SSHKeyImportError.unlockLimitExceeded
        }
        switch try cipher.oid() {
        case [0x60, 0x86, 0x48, 1, 0x65, 3, 4, 1, 2]: keySize = kCCKeySizeAES128
        case [0x60, 0x86, 0x48, 1, 0x65, 3, 4, 1, 22]: keySize = kCCKeySizeAES192
        case [0x60, 0x86, 0x48, 1, 0x65, 3, 4, 1, 42]: keySize = kCCKeySizeAES256
        default: throw SSHKeyImportError.encryptedKey
        }
        if derivation.nextTag == 2 {
            guard try derivation.integer() == UInt32(keySize) else { throw SSHKeyImportError.invalidFile }
        }
        if derivation.nextTag == nil {
            prf = CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA1) // RFC 8018 PBKDF2 default.
        } else {
            var identifier = try derivation.sequence()
            switch try identifier.oid() {
            case [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 2, 7]: prf = CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA1)
            case [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 2, 9]: prf = CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256)
            case [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 2, 10]: prf = CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA384)
            case [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 2, 11]: prf = CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA512)
            default: throw SSHKeyImportError.encryptedKey
            }
            if identifier.nextTag != nil { try identifier.null() }
            try identifier.requireEnd()
        }
        try derivation.requireEnd()
        iv = try cipher.octets()
        try cipher.requireEnd()
        ciphertext = try envelope.octets()
        try envelope.requireEnd()
        guard iv.count == kCCBlockSizeAES128, !ciphertext.isEmpty, ciphertext.count.isMultiple(of: kCCBlockSizeAES128) else {
            throw SSHKeyImportError.invalidFile
        }
    }

    func unlock(passphrase: Data) throws -> SSHPrivateKeyIdentity {
        let passwordSize = passphrase.count
        guard passwordSize <= 1024 else { throw SSHKeyImportError.unlockLimitExceeded }
        try Task.checkCancellation()
        // Keep a nonnil pointer even when the user supplies an explicit empty passphrase.
        var password = passphrase
        password.append(0)
        defer { password.resetBytes(in: 0..<password.count) }
        var key = Data(count: keySize)
        defer { key.resetBytes(in: 0..<key.count) }
        let derivationStatus = password.withUnsafeBytes { passwordBytes in
            salt.withUnsafeBytes { saltBytes in
                key.withUnsafeMutableBytes { keyBytes in
                    CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2),
                        passwordBytes.bindMemory(to: CChar.self).baseAddress, passwordSize,
                        saltBytes.bindMemory(to: UInt8.self).baseAddress, salt.count, prf, iterations,
                        keyBytes.bindMemory(to: UInt8.self).baseAddress, keySize)
                }
            }
        }
        guard derivationStatus == kCCSuccess else { throw SSHKeyImportError.passphraseFailed }
        try Task.checkCancellation()
        var decrypted = Data(count: ciphertext.count + kCCBlockSizeAES128)
        defer { decrypted.resetBytes(in: 0..<decrypted.count) }
        var clearLength = 0
        let status = key.withUnsafeBytes { keyBytes in
            iv.withUnsafeBytes { ivBytes in
                ciphertext.withUnsafeBytes { encryptedBytes in
                    decrypted.withUnsafeMutableBytes { clearBytes in
                        CCCrypt(CCOperation(kCCDecrypt), CCAlgorithm(kCCAlgorithmAES), CCOptions(kCCOptionPKCS7Padding),
                                keyBytes.baseAddress, keySize, ivBytes.baseAddress,
                                encryptedBytes.baseAddress, encryptedBytes.count,
                                clearBytes.baseAddress, clearBytes.count, &clearLength)
                    }
                }
            }
        }
        guard status == kCCSuccess else { throw SSHKeyImportError.passphraseFailed }
        try Task.checkCancellation()
        let plaintext = decrypted.prefix(clearLength)
        do {
            var root = PKCS8Reader(ByteBuffer(bytes: plaintext))
            var info = try root.sequence()
            try root.requireEnd()
            let version = try info.integer()
            guard version <= 1 else { throw SSHKeyImportError.invalidFile }
            _ = try info.sequence()
            _ = try info.octets()
        } catch {
            throw SSHKeyImportError.passphraseFailed
        }
        return try SSHPrivateKeyIdentity(pkcs8DER: plaintext)
    }
}

/// Reads only the fixed ASN.1 fields used by PBES2. It never recursively walks arbitrary input.
private struct PKCS8Reader {
    private var bytes: ByteBuffer

    init(_ bytes: ByteBuffer) { self.bytes = bytes }
    var nextTag: UInt8? { bytes.getInteger(at: bytes.readerIndex) }

    mutating func sequence() throws -> Self { Self(try read(tag: 0x30)) }
    mutating func oid() throws -> [UInt8] { Array(try read(tag: 6).readableBytesView) }
    mutating func octets() throws -> Data { Data(try read(tag: 4).readableBytesView) }

    mutating func null() throws {
        guard try read(tag: 5).readableBytes == 0 else { throw SSHKeyImportError.invalidFile }
    }

    mutating func integer() throws -> UInt32 {
        let field = try read(tag: 2).readableBytesView
        guard let first = field.first, first < 0x80, field.count <= 4,
              field.count == 1 || first != 0 || (field.dropFirst().first ?? 0) >= 0x80 else {
            throw SSHKeyImportError.invalidFile
        }
        return field.reduce(0) { ($0 << 8) | UInt32($1) }
    }

    func requireEnd() throws {
        guard bytes.readableBytes == 0 else { throw SSHKeyImportError.invalidFile }
    }

    private mutating func read(tag: UInt8) throws -> ByteBuffer {
        guard bytes.readInteger(as: UInt8.self) == tag, let first = bytes.readInteger(as: UInt8.self) else {
            throw SSHKeyImportError.invalidFile
        }
        var length = Int(first)
        if first >= 0x80 {
            let count = Int(first & 0x7f)
            guard (1...2).contains(count), let digits = bytes.readSlice(length: count),
                  digits.readableBytesView.first != 0 else { throw SSHKeyImportError.invalidFile }
            length = digits.readableBytesView.reduce(0) { ($0 << 8) | Int($1) }
            guard length >= (count == 1 ? 128 : 256) else { throw SSHKeyImportError.invalidFile }
        }
        guard let field = bytes.readSlice(length: length) else { throw SSHKeyImportError.invalidFile }
        return field
    }
}
