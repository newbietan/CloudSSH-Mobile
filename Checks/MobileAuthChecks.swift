import CloudSSHMobileCore
import CryptoKit
import Foundation

func checkMobileAuthContract() throws {
    let token = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8" // Public fixture, never a usable invite.
    let instance = try CloudSSHInstanceOrigin("HTTPS://[::FFFF:192.0.2.1]:8443/")
    try require(instance.value == "https://[::ffff:c000:201]:8443", "IPv6 instance must agree with Worker URL.origin")
    try requireError(InstanceDiscoveryError.invalidOrigin) { try CloudSSHInstanceOrigin("https://my-gateway.101") }
    let raw = MobilePairingInvite.link + "?origin=https%3A%2F%2F%5B%3A%3Affff%3Ac000%3A201%5D%3A8443&code=\(token)"
    let invite = try MobilePairingInvite(raw)
    try require(invite.instance == instance, "deep link opens only its canonical HTTPS instance")
    for bad in [raw + "&code=\(token)", raw + "#fragment", raw + "&host=https://other.example",
                raw.replacingOccurrences(of: "pair/v1", with: "pair/v0"),
                raw.replacingOccurrences(of: "https%3A", with: "http%3A"), raw + "=", raw + "\n"] {
        try requireError(MobileAuthContractError.invalidPairing) { try MobilePairingInvite(bad) }
    }

    let device = "UFFSU1RVVldYWVpbXF1eXw", nonce = "ICEiIyQlJicoKSorLC0uLw"
    let now: Int64 = 1_800_000_000_000
    let pk = "BLVv3lrrDN7xWX7UJiJ5BgMAErZ6icQhG6PCztFgtRT_1ViKkuuPPc_ZFOj7Z_G2CIlPv44vWnepDVzNibeTixM"
    let key = try P256.Signing.PublicKey(x963Representation: bytes(pk))
    let claim = try P256.Signing.ECDSASignature(rawRepresentation: bytes(
        "OrbRy-7qUBpAYMjUBvFTqp-Cr9aWgIojJZe-jMVMDB4HE_CMf7MX8KXOcN9qGnzpeXCJwVcWeyuFHaCgbEhkWA"))
    try require(key.isValidSignature(claim, for: invite.signingInput(publicKey: pk, deviceName: "iPhone")), "claim from WebCrypto")
    try require(!key.isValidSignature(claim, for: invite.signingInput(publicKey: pk, deviceName: "Other")), "claim is device-context bound")
    let signature = try P256.Signing.ECDSASignature(rawRepresentation: bytes(
        "_mA0tHJo_o-JkCEf6yQMXCbLbH40b8reyBgntD92BeoAz1jeZWVGeq39YHwFd5LI3kuFrN9C7_cUvZ5ddpgRsA"))
    let message = try MobileRequestProof.signingInput(instance: instance, method: "GET", target: "/api/mobile/v1/servers?after=42",
        deviceID: device, nowMS: now, nonce: nonce, body: Data())
    try require(key.isValidSignature(signature, for: message), "request from WebCrypto")
    let changed = try MobileRequestProof.signingInput(instance: instance, method: "GET", target: "/api/mobile/v1/servers?after=43",
        deviceID: device, nowMS: now, nonce: nonce, body: Data())
    try require(!key.isValidSignature(signature, for: changed), "request is exact path and query bound")

    let account = "AAECAwQFBgcICQoLDA0ODw"
    let record = try MobileBindingRecord(origin: instance, accountID: account, deviceID: device, wrappedKey: Data([1, 2, 3]))
    let firstInstall = Data(repeating: 17, count: 32), reinstall = Data(repeating: 25, count: 32)
    let sameKeychainItem = try record.seal(using: firstInstall)
    try require(try MobileBindingRecord.open(sameKeychainItem, using: firstInstall) == record, "update preserves installation identity")
    try requireError(MobileAuthContractError.invalidStoredSession) { try MobileBindingRecord.open(sameKeychainItem, using: nil) }
    try requireError(MobileAuthContractError.invalidStoredSession) { try MobileBindingRecord.open(sameKeychainItem, using: reinstall) }
    var tampered = sameKeychainItem
    tampered[tampered.index(before: tampered.endIndex)] ^= 1
    try requireError(MobileAuthContractError.invalidStoredSession) { try MobileBindingRecord.open(tampered, using: firstInstall) }
}

private func bytes(_ base64url: String) -> Data {
    Data(base64Encoded: base64url.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        + String(repeating: "=", count: (4 - base64url.count % 4) % 4))!
}
