import CloudSSHMobileCore
import Foundation

func checkLocalConfiguration() throws {
    try require(try SSHAddress(host: "[2001:0DB8:0:0:0:0:0:1]", port: "22").displayText == "[2001:db8::1]:22", "canonical IPv6")
    try require(try SSHAddress(host: "192.168.1.9", port: "2222").displayText == "192.168.1.9:2222", "private IPv4")
    try require(try SSHHost(" Gateway.Local ").value == "gateway.local", "relative DNS")
    try require(try SSHHost("Gateway.Local.").value == "gateway.local.", "absolute DNS")
    for input in ["", "https://example.com", "127.0.0.1:22", "[example.com]", "bad..name", "a\0.example",
                  "0x7f000001", "127.1", "192.168.01.8", "user@host", "a/b", "-host", "a\n"] {
        try requireError(LocalProfileError.invalidHost) { try SSHHost(input) }
    }
    for input in ["0", "-1", "22 ", "65536", "２２", ""] {
        try requireError(LocalProfileError.invalidPort) { try SSHAddress(host: "node", port: input) }
    }

    let fingerprint = SSHFingerprint(publicKeyBlob: Data("abc".utf8))
    try require(fingerprint.value == "SHA256:ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0", "OpenSSH SHA-256 encoding")
    try require(try SSHFingerprint(fingerprint.value) == fingerprint, "valid fingerprint round trip")
    try requireError(LocalProfileError.invalidFingerprint) { try SSHFingerprint(fingerprint.value + "=") }
    try requireError(LocalProfileError.invalidFingerprint) { try SSHFingerprint(String(fingerprint.value.dropLast()) + "1") }

    let address = try SSHAddress(host: "host.example", port: "22")
    let otherPort = try SSHAddress(host: "HOST.example", port: "2222")
    let profile = try LocalServerProfile(name: "Test", address: address, username: " exact value ", authentication: .none)
    var configuration = LocalConfiguration()
    try configuration.save(profile)
    try configuration.setFingerprint(fingerprint, for: address, replacing: nil)
    let encoded = try configuration.encoded()
    let serialized = String(decoding: encoded, as: UTF8.self)
    try require(!serialized.contains("credential"), "profile persisted a credential")
    try require(try LocalConfiguration(encoded: encoded) == configuration, "configuration round trip")
    try require(configuration.profiles.first?.username == " exact value ", "preserve username bytes")
    try require(configuration.fingerprint(for: otherPort) == nil, "separate port trust")
    configuration.removeProfile(id: profile.id)
    try require(configuration.profiles.isEmpty, "profile removed")
    try require(configuration.fingerprint(for: address) == fingerprint, "removing a profile must not unpin that host")

    let passwordProfile = try LocalServerProfile(name: "Offline", address: address, username: "alice", authentication: .password)
    try configuration.save(passwordProfile)
    try configuration.setPassword("", for: passwordProfile)
    let stored = try LocalConfiguration(encoded: configuration.encoded())
    try require(stored.password(for: passwordProfile) == "", "explicit empty password persists only in local configuration")
    let renamed = try LocalServerProfile(id: passwordProfile.id, name: "Renamed", address: address, username: "alice", authentication: .password)
    try configuration.save(renamed)
    try require(configuration.password(for: renamed) == "", "renaming preserves the local secret")
    let moved = try LocalServerProfile(id: passwordProfile.id, name: "Moved", address: otherPort, username: "alice", authentication: .password)
    try configuration.save(moved)
    try require(configuration.password(for: moved) == nil, "never inherit a local password when the target changes")

    let replacement = SSHFingerprint(publicKeyBlob: Data([0x02]))
    try requireError(LocalProfileError.trustConflict) {
        try configuration.setFingerprint(replacement, for: address, replacing: nil)
    }
    try require(configuration.fingerprint(for: address) == fingerprint, "stale trust write cannot overwrite")
    try configuration.setFingerprint(replacement, for: address, replacing: fingerprint)
    try require(configuration.fingerprint(for: address) == replacement, "replace matching trust record")

    for corrupted in [serialized.replacingOccurrences(of: #""port":22"#, with: #""port":0"#),
                      serialized.replacingOccurrences(of: #""version":1"#, with: #""version":2"#)] {
        try requireError(LocalProfileError.invalidConfiguration) { try LocalConfiguration(encoded: Data(corrupted.utf8)) }
    }
    try requireError(LocalProfileError.invalidConfiguration) {
        try LocalConfiguration(encoded: Data(count: LocalConfiguration.maximumEncodedBytes + 1))
    }
}
