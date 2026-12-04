// Copyright (c) 2026 CloudSSH Mobile contributors
// SPDX-License-Identifier: Apache-2.0

import Crypto
import Foundation
import NIOCore
import _CryptoExtras

enum RSASHA2: String, CaseIterable, Sendable {
    case sha512 = "rsa-sha2-512"
    case sha256 = "rsa-sha2-256"

    func sign(_ message: some DataProtocol, using key: _RSA.Signing.PrivateKey) throws -> NIOSSHSignature {
        let padding = _RSA.Signing.Padding.insecurePKCS1v1_5
        let signed = switch self {
        case .sha512: try key.signature(for: SHA512.hash(data: message), padding: padding)
        case .sha256: try key.signature(for: SHA256.hash(data: message), padding: padding)
        }
        return NIOSSHSignature(backingSignature: .rsa(self, signed.rawRepresentation))
    }

    func verify(_ signature: Data, message: some DataProtocol, using key: _RSA.Signing.PublicKey) -> Bool {
        let width = (key.keySizeInBits + 7) / 8
        guard (1...width).contains(signature.count) else { return false }
        // RFC 8332 permits accepting a signature that omitted one or more initial zero octets.
        let padded = Data(repeating: 0, count: width - signature.count) + signature
        let value = _RSA.Signing.RSASignature(rawRepresentation: padded)
        let padding = _RSA.Signing.Padding.insecurePKCS1v1_5
        return switch self {
        case .sha512: key.isValidSignature(value, for: SHA512.hash(data: message), padding: padding)
        case .sha256: key.isValidSignature(value, for: SHA256.hash(data: message), padding: padding)
        }
    }

    func requestAlgorithm(key: NIOSSHPublicKey) -> String {
        if case .certified = key.backingKey { return rawValue + "-cert-v01@openssh.com" }
        return rawValue
    }

    static func recognizesRequestName(_ name: String) -> Bool {
        allCases.contains { name == $0.rawValue || name == $0.rawValue + "-cert-v01@openssh.com" }
    }

    init?(requestAlgorithm: String, key: NIOSSHPublicKey) {
        guard key.isRSA, let matched = Self.allCases.first(where: { $0.requestAlgorithm(key: key) == requestAlgorithm }) else { return nil }
        self = matched
    }
}

struct NIOSSHRSAPublicKey: Hashable, Sendable {
    static let modulusBytes = 256...1024
    let backing: _RSA.Signing.PublicKey
    let primitives: _RSA.Signing.PublicKey.Primitives

    init(_ key: _RSA.Signing.PublicKey) throws {
        let values = try key.getKeyPrimitives()
        guard (2048...8192).contains(key.keySizeInBits), Self.supports(modulus: values.modulus, exponent: values.publicExponent) else {
            throw NIOSSHError.invalidSSHMessage(reason: "Unsupported RSA key parameters")
        }
        self.backing = key
        self.primitives = values
    }

    static func supports(modulus: Data, exponent: Data) -> Bool {
        Self.modulusBytes.contains(modulus.count) && (1...8).contains(exponent.count)
            && modulus.first != 0 && exponent.first != 0
            && modulus.last.map { $0 & 1 == 1 } == true && exponent.last.map { $0 & 1 == 1 } == true
            && !(exponent.count == 1 && exponent[exponent.startIndex] < 3)
    }

    static func == (lhs: Self, rhs: Self) -> Bool { lhs.primitives == rhs.primitives }
    func hash(into hasher: inout Hasher) { hasher.combine(primitives) }
}

struct NIOSSHRSAPrivateKey: Sendable, CustomStringConvertible {
    let backing: _RSA.Signing.PrivateKey
    let publicKey: NIOSSHRSAPublicKey
    var description: String { "NIOSSHRSAPrivateKey(<redacted>)" }

    init(_ key: _RSA.Signing.PrivateKey) throws {
        self.publicKey = try NIOSSHRSAPublicKey(key.publicKey)
        self.backing = key
    }
}

extension ByteBuffer {
    mutating func readRSAPublicKey() throws -> NIOSSHPublicKey? {
        guard let exponent = self.readRSAMPInt(maxBytes: 8), let modulus = self.readRSAMPInt(maxBytes: 1024),
              NIOSSHRSAPublicKey.supports(modulus: modulus, exponent: exponent) else { return nil }
        let key = try NIOSSHRSAPublicKey(_RSA.Signing.PublicKey(n: modulus, e: exponent))
        return NIOSSHPublicKey(backingKey: .rsa(key))
    }

    mutating func writeRSAPublicKey(_ key: NIOSSHRSAPublicKey) -> Int {
        var length = self.writePositiveMPInt(key.primitives.publicExponent)
        length += self.writePositiveMPInt(key.primitives.modulus)
        return length
    }

    private mutating func readRSAMPInt(maxBytes: Int) -> Data? {
        guard let bytes = self.readSSHString()?.readableBytesView, let first = bytes.first, first < 128 else { return nil }
        let magnitude = first == 0 ? bytes.dropFirst() : bytes
        guard (1...maxBytes).contains(magnitude.count), first != 0 || (magnitude.first ?? 0) >= 128 else { return nil }
        return Data(magnitude)
    }
}
