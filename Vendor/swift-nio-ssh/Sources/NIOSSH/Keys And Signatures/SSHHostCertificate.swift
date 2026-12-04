// Copyright (c) 2026 CloudSSH Mobile contributors
// SPDX-License-Identifier: Apache-2.0

import Foundation
import NIOCore

struct SSHHostCertificate: Equatable, Sendable {
    let wireType: String
    let blob: ByteBuffer

    struct Algorithm: Sendable {
        let offeredName: String
        let wireType: String
        let signatureType: String
        let rawKeyType: String

        init(_ signature: String, rawKeyType: String? = nil) {
            let suffix = "-cert-v01@openssh.com"
            self.rawKeyType = rawKeyType ?? signature
            self.offeredName = signature + suffix
            self.wireType = (rawKeyType ?? signature) + suffix
            self.signatureType = signature
        }
    }

    static let algorithms: [Algorithm] = [
        .init("ssh-ed25519"),
        .init("rsa-sha2-512", rawKeyType: "ssh-rsa"),
        .init("rsa-sha2-256", rawKeyType: "ssh-rsa"),
        .init("ecdsa-sha2-nistp256"),
        .init("ecdsa-sha2-nistp384"),
        .init("ecdsa-sha2-nistp521"),
    ]
    private static let maxCertificate = 64 * 1024
    private static let maxField = 16 * 1024
    private static let maxEntries = 256
    private static let invalid = NIOSSHError.invalidSSHMessage(reason: "Invalid SSH host certificate or host key")

    /// Validates the certificate's embedded CA signature and returns the subject key used for TOFU.
    /// The caller retains the unmodified certificate blob for its key exchange transcript.
    static func decodeHostKey(_ original: ByteBuffer) throws -> (key: NIOSSHPublicKey, certificate: Self?) {
        guard original.readableBytes <= maxCertificate else { throw invalid }
        var wire = original
        let type = try wire.readHostCertificateName()
        guard let algorithm = algorithms.first(where: { $0.wireType == type }) else {
            return (try readRawHostKey(original), nil)
        }
        _ = try wire.readHostCertificateString(limit: 1024) // nonce
        guard let key = try wire.readPublicKeyWithoutPrefixForIdentifier(algorithm.rawKeyType.utf8),
              wire.readInteger(as: UInt64.self) != nil, wire.readInteger(as: UInt32.self) == 2 else { throw invalid }
        _ = try wire.readHostCertificateString(limit: 4096) // key ID
        try validatePrincipals(wire.readHostCertificateString(limit: maxField))
        let now = Date().timeIntervalSince1970
        guard now >= 0, now < Double(UInt64.max), let start = wire.readInteger(as: UInt64.self), let end = wire.readInteger(as: UInt64.self),
              start < end, start <= UInt64(now), UInt64(now) < end,
              try wire.readHostCertificateString(limit: maxField).readableBytes == 0 else { throw invalid }
        try validateExtensions(wire.readHostCertificateString(limit: maxField))
        _ = try wire.readHostCertificateString(limit: maxField) // reserved
        let ca = try readRawHostKey(wire.readHostCertificateString(limit: maxField))
        guard let signed = original.getSlice(at: original.readerIndex, length: wire.readerIndex - original.readerIndex) else { throw invalid }
        let signature = try readSignature(wire.readHostCertificateString(limit: maxField))
        guard wire.readableBytes == 0, ca.isValidSignature(signature, for: signed) else { throw invalid }
        return (key, .init(wireType: type, blob: original))
    }

    private static func readRawHostKey(_ input: ByteBuffer) throws -> NIOSSHPublicKey {
        var bytes = input
        let name = try bytes.readHostCertificateName()
        let supported = name == "ssh-rsa" || NIOSSHPublicKey.knownAlgorithms.contains { name.utf8.elementsEqual($0) }
        guard supported, let key = try bytes.readPublicKeyWithoutPrefixForIdentifier(name.utf8), bytes.readableBytes == 0 else { throw invalid }
        return key
    }

    static func readSignature(_ input: ByteBuffer) throws -> NIOSSHSignature {
        guard input.readableBytes <= maxField else { throw invalid }
        var fields = input
        let name = try fields.readHostCertificateName()
        var signature = try fields.readHostCertificateString(limit: maxField)
        guard fields.readableBytes == 0 else { throw invalid }
        switch name {
        case "ssh-ed25519":
            guard signature.readableBytes == 64 else { throw invalid }
        case "rsa-sha2-256", "rsa-sha2-512":
            guard (1...1024).contains(signature.readableBytes) else { throw invalid }
        case "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521":
            let width = name.hasSuffix("256") ? 32 : (name.hasSuffix("384") ? 48 : 66)
            for _ in 0..<2 {
                let value = try signature.readHostCertificateString(limit: width + 1).readableBytesView
                guard let first = value.first, first < 128 else { throw invalid }
                let magnitude = first == 0 ? value.dropFirst() : value
                guard (1...width).contains(magnitude.count), first != 0 || (magnitude.first ?? 0) >= 128 else { throw invalid }
            }
            guard signature.readableBytes == 0 else { throw invalid }
        default: throw invalid
        }
        var encoded = input
        guard let result = try encoded.readSSHSignature(), encoded.readableBytes == 0 else { throw invalid }
        return result
    }

    private static func validatePrincipals(_ input: ByteBuffer) throws {
        var fields = input
        var count = 0
        while fields.readableBytes > 0 {
            count += 1
            let bytes = try fields.readHostCertificateString(limit: 1024).readableBytesView
            let name = String(decoding: bytes, as: UTF8.self)
            guard count <= maxEntries, !bytes.isEmpty, name.utf8.elementsEqual(bytes),
                  bytes.allSatisfy({ $0 >= 32 && $0 != 127 }) else { throw invalid }
        }
    }

    private static func validateExtensions(_ input: ByteBuffer) throws {
        var fields = input
        var previous = ""
        var count = 0
        while fields.readableBytes > 0 {
            count += 1
            let name = try fields.readHostCertificateName()
            guard count <= maxEntries, previous < name else { throw invalid }
            _ = try fields.readHostCertificateString(limit: maxField)
            previous = name
        }
    }
}

private extension ByteBuffer {
    mutating func readHostCertificateString(limit: Int) throws -> ByteBuffer {
        guard let length = self.readInteger(as: UInt32.self), length <= UInt32(limit),
              let bytes = self.readSlice(length: Int(length)) else {
            throw NIOSSHError.invalidSSHMessage(reason: "Malformed SSH host key field")
        }
        return bytes
    }

    mutating func readHostCertificateName() throws -> String {
        let bytes = try self.readHostCertificateString(limit: 128).readableBytesView
        guard !bytes.isEmpty, bytes.allSatisfy({ (33...126).contains($0) }) else {
            throw NIOSSHError.invalidSSHMessage(reason: "Malformed SSH host key field name")
        }
        return String(decoding: bytes, as: UTF8.self)
    }
}
