import COpenSSHKeyKDF
import CommonCrypto
import Foundation
import NIOCore

struct OpenSSHKeyEnvelope: Sendable {
    let cipher: String
    let kdf: String
    let options: ByteBuffer
    let publicBlob: ByteBuffer
    let payload: ByteBuffer

    init(_ data: Data) throws {
        var envelope = ByteBuffer(bytes: data)
        guard envelope.readString(length: 15) == "openssh-key-v1\0" else { throw SSHKeyImportError.invalidFile }
        cipher = try envelope.readKeyString()
        kdf = try envelope.readKeyString()
        options = try envelope.readKeyBytes()
        guard envelope.readInteger(as: UInt32.self) == 1 else { throw SSHKeyImportError.invalidFile }
        publicBlob = try envelope.readKeyBytes()
        payload = try envelope.readKeyBytes()
        guard envelope.readableBytes == 0 else { throw SSHKeyImportError.invalidFile }
    }

    func readUnencrypted() throws -> SSHPrivateKeyIdentity {
        guard cipher == "none" && kdf == "none" else { throw SSHKeyImportError.encryptedKey }
        guard options.readableBytes == 0 else { throw SSHKeyImportError.invalidFile }
        return try SSHPrivateKeyIdentity(openSSHPayload: payload, publicBlob: publicBlob, blockSize: 8)
    }
}

struct SSHEncryptedOpenSSHKey: Sendable {
    private let envelope: OpenSSHKeyEnvelope
    private let keySize: Int
    private let salt: Data
    private let rounds: UInt32

    init(_ envelope: OpenSSHKeyEnvelope) throws {
        guard envelope.kdf == "bcrypt" else { throw SSHKeyImportError.encryptedKey }
        switch envelope.cipher {
        case "aes128-ctr": keySize = kCCKeySizeAES128
        case "aes192-ctr": keySize = kCCKeySizeAES192
        case "aes256-ctr": keySize = kCCKeySizeAES256
        default: throw SSHKeyImportError.encryptedKey
        }
        var options = envelope.options
        salt = Data(try options.readKeyBytes().readableBytesView)
        guard let rounds = options.readInteger(as: UInt32.self), options.readableBytes == 0,
              envelope.payload.readableBytes > 0, envelope.payload.readableBytes.isMultiple(of: kCCBlockSizeAES128) else {
            throw SSHKeyImportError.invalidFile
        }
        guard (8...64).contains(salt.count), (1...64).contains(rounds) else { throw SSHKeyImportError.unlockLimitExceeded }
        self.rounds = rounds
        self.envelope = envelope
    }

    func unlock(passphrase: Data) throws -> SSHPrivateKeyIdentity {
        guard !passphrase.isEmpty else { throw SSHKeyImportError.passphraseFailed }
        guard passphrase.count <= 1024 else { throw SSHKeyImportError.unlockLimitExceeded }
        try Task.checkCancellation()
        let materialSize = keySize + kCCBlockSizeAES128
        var material = Data(count: materialSize)
        defer { material.resetBytes(in: 0..<material.count) }
        let derived = passphrase.withUnsafeBytes { passwordBytes in
            salt.withUnsafeBytes { saltBytes in
                material.withUnsafeMutableBytes { result in
                    cloudssh_openssh_derive_key(passwordBytes.bindMemory(to: UInt8.self).baseAddress, passphrase.count,
                                               saltBytes.bindMemory(to: UInt8.self).baseAddress, salt.count, rounds,
                                               result.bindMemory(to: UInt8.self).baseAddress, materialSize)
                }
            }
        }
        guard derived == 0 else { throw SSHKeyImportError.passphraseFailed }
        try Task.checkCancellation()

        var cryptor: CCCryptorRef?
        let configured = material.withUnsafeBytes { bytes in
            CCCryptorCreateWithMode(CCOperation(kCCDecrypt), CCMode(kCCModeCTR), CCAlgorithm(kCCAlgorithmAES),
                                    CCPadding(ccNoPadding), bytes.baseAddress?.advanced(by: keySize),
                                    bytes.baseAddress, keySize, nil, 0, 0, CCModeOptions(kCCModeOptionCTR_BE), &cryptor)
        }
        guard configured == kCCSuccess, let cryptor else { throw SSHKeyImportError.passphraseFailed }
        defer { CCCryptorRelease(cryptor) }
        var opened = Data(count: envelope.payload.readableBytes)
        defer { opened.resetBytes(in: 0..<opened.count) }
        var processed = 0
        let status = envelope.payload.withUnsafeReadableBytes { input in
            opened.withUnsafeMutableBytes { output in
                CCCryptorUpdate(cryptor, input.baseAddress, input.count, output.baseAddress, output.count, &processed)
            }
        }
        guard status == kCCSuccess, processed == opened.count else { throw SSHKeyImportError.passphraseFailed }
        try Task.checkCancellation()
        do {
            return try SSHPrivateKeyIdentity(openSSHPayload: ByteBuffer(bytes: opened), publicBlob: envelope.publicBlob,
                                             blockSize: kCCBlockSizeAES128)
        } catch SSHKeyImportError.invalidFile {
            throw SSHKeyImportError.passphraseFailed
        }
    }
}
