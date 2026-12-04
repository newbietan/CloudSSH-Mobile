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
    try configuration.removeProfiles(ids: [profile.id])
    try require(configuration.profiles.isEmpty, "profile removed")
    try require(configuration.fingerprint(for: address) == fingerprint, "removing a profile must not unpin that host")

    let passwordProfile = try LocalServerProfile(name: "Offline", address: address, username: "alice", authentication: .password)
    try configuration.save(passwordProfile)
    try configuration.setPassword("", for: passwordProfile)
    let stored = try LocalConfiguration(encoded: configuration.encoded())
    try require(stored.password(for: passwordProfile) == "", "explicit empty password persists only in local configuration")
    var deleted = stored
    try deleted.removeProfiles(ids: [passwordProfile.id])
    try deleted.save(passwordProfile)
    try require(deleted.password(for: passwordProfile) == nil, "deleting a profile removes its saved password")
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

    try checkJumpConfiguration()
    try checkLocalDesktopConfiguration()
}

private func checkLocalDesktopConfiguration() throws {
    let id = UUID()
    let address = try SSHAddress(host: "windows.example", port: "3389")
    let pin = String(repeating: "a", count: 64)
    let profile = try LocalDesktopProfile(id: id, name: "Windows", address: address, username: "fixture", domain: "",
                                          fingerprint: pin, tags: [" QA ", "qa", "Windows  Lab"])
    try require(profile.tags == ["QA", "Windows Lab"], "desktop tags use the SSH normalization rules")
    try requireError(LocalProfileError.invalidTags) {
        try LocalDesktopProfile(name: "Windows", address: address, username: "fixture", domain: "", fingerprint: pin,
                                tags: [String(repeating: "a", count: 25)])
    }

    let legacy = """
        {"version":1,"profiles":[],"hosts":[],"desktops":[{"id":"\(id.uuidString)","name":"Windows",\
        "address":{"host":"windows.example","port":3389},"username":"fixture","domain":"","fingerprint":"\(pin)"}]}
        """
    var configuration = try LocalConfiguration(encoded: Data(legacy.utf8))
    try require(configuration.desktops.first?.tags == [] && configuration.lastDesktopConnectedAt(id) == nil,
                "legacy desktop records load without tags or history")
    let ssh = try LocalServerProfile(id: id, name: "SSH", address: address, username: "fixture", authentication: .none)
    try configuration.save(ssh)
    try require(configuration.recordOperatingSystem(.ubuntu, for: ssh), "record the detected OS")
    try configuration.saveDesktop(profile)
    try configuration.setDesktopPassword("fixture-password", for: profile)
    let sshDate = Date(timeIntervalSince1970: 100)
    let desktopDate = Date(timeIntervalSince1970: 200)
    try require(configuration.recordConnection(to: ssh, at: sshDate), "record SSH history")
    try require(configuration.recordDesktopConnection(to: profile, at: desktopDate), "record Windows history")
    try require(!configuration.recordDesktopConnection(to: profile, at: sshDate), "old Windows results cannot replace recent history")
    try require(try LocalConfiguration(encoded: configuration.encoded()) == configuration, "round trip both histories and desktop tags")

    let renamed = try LocalDesktopProfile(id: id, name: "Renamed", address: address, username: "fixture", domain: "",
                                          fingerprint: pin, tags: ["QA"])
    try configuration.saveDesktop(renamed)
    try require(configuration.lastDesktopConnectedAt(id) == desktopDate, "presentation edits keep Windows history")
    let copy = try LocalDesktopProfile(name: renamed.name, address: address, username: "fixture", domain: "",
                                       fingerprint: pin, tags: renamed.tags)
    try configuration.saveDesktop(copy)
    try require(configuration.lastDesktopConnectedAt(copy.id) == nil, "a copy starts without connection history")
    try require(configuration.desktopPassword(for: copy) == nil, "a copy does not inherit the password")
    let newIdentity = try LocalDesktopProfile(id: id, name: "Renamed", address: address, username: "fixture", domain: "LAB",
                                               fingerprint: pin, tags: renamed.tags)
    try configuration.saveDesktop(newIdentity)
    try require(configuration.desktopPassword(for: newIdentity) == nil, "changing the identity removes the old desktop password")
    try require(configuration.lastDesktopConnectedAt(id) == nil, "changing the Windows identity clears old history")
    try require(!configuration.recordDesktopConnection(to: renamed, at: desktopDate), "stale Windows connections cannot recreate history")
    try require(configuration.recordDesktopConnection(to: newIdentity, at: desktopDate), "record connection to the updated desktop")
    configuration.removeDesktop(id: id)
    try require(configuration.lastDesktopConnectedAt(id) == nil, "deleting a Windows profile removes history")
    try require(configuration.lastConnectedAt(id) == sshDate, "SSH history is independent of Windows profiles")

    let unverified = try LocalDesktopProfile(name: "First connection", address: address, username: "fixture", domain: "")
    try configuration.saveDesktop(unverified)
    try configuration.setDesktopPassword("fixture-password", for: unverified)
    configuration = try LocalConfiguration(encoded: configuration.encoded())
    try require(configuration.desktops.first(where: { $0.id == unverified.id })?.fingerprint == nil,
                "a desktop can be saved without a certificate")
    let verified = try configuration.setDesktopFingerprint(pin, replacing: nil, for: unverified)
    try require(verified.fingerprint == pin && configuration.desktopPassword(for: verified) == "fixture-password",
                "approving a certificate preserves the password for that login")
    try requireError(LocalProfileError.trustConflict) {
        try configuration.setDesktopFingerprint(String(repeating: "b", count: 64), replacing: nil, for: unverified)
    }
    try require(configuration.operatingSystem(for: ssh) == .ubuntu, "detected OS survives storage")
}

private func checkJumpConfiguration() throws {
    var configuration = LocalConfiguration()
    func make(_ name: String, jump: UUID? = nil, id: UUID = UUID()) throws -> LocalServerProfile {
        try .init(id: id, name: name, address: SSHAddress(host: name, port: "22"), username: "fixture",
                  authentication: .none, jumpServerID: jump)
    }
    let first = try make("first")
    let second = try make("second", jump: first.id)
    let third = try make("third", jump: second.id)
    let target = try make("target", jump: third.id)
    for profile in [first, second, third, target] { try configuration.save(profile) }
    let persisted = try LocalConfiguration(encoded: configuration.encoded())
    try require(try persisted.route(to: target.id) == [first, second, third, target], "legacy-compatible route persists in dial order")
    let tooLong = try make("fourth", jump: target.id)
    try requireError(LocalProfileError.invalidJumpRoute) { try configuration.save(tooLong) }
    let cyclic = try make("first", jump: third.id, id: first.id)
    try requireError(LocalProfileError.invalidJumpRoute) { try configuration.save(cyclic) }
    try requireError(LocalProfileError.jumpProfileInUse) { try configuration.removeProfiles(ids: [second.id]) }
    try require(configuration == persisted, "invalid edits preserve the configured route")
    try configuration.removeProfiles(ids: [target.id, third.id, second.id])
    try require(configuration.profiles == [first], "dependent profiles may be removed together")
}
