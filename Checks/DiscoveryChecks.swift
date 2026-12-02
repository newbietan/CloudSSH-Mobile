import CloudSSHMobileCore
import Foundation

func checkDiscoveryContract() throws {
    try require(try CloudSSHInstanceOrigin("HTTPS://CloudSSH.Example:443/").value == "https://cloudssh.example", "canonical default origin")
    try require(try CloudSSHInstanceOrigin("https://[2001:DB8::1]:8443").value == "https://[2001:db8::1]:8443", "IPv6 non-default origin")
    try require(try CloudSSHInstanceOrigin("https://192.168.12.15").value == "https://192.168.12.15", "trusted TLS on private LAN is allowed")
    for raw in ["http://cloudssh.example", "cloudssh.example", "https://user@host", "https://host/a", "https://host//",
                "https://host?", "https://host/#a", "https://%68ost", "https://host :443", "https://host:0",
                "https://host:", "https://host:65536", "https://[2001:db8::1]443", "https://local\n"] {
        try requireError(InstanceDiscoveryError.invalidOrigin) { try CloudSSHInstanceOrigin(raw) }
    }

    // Same contract as Worker mobile-discovery.test.ts; accepting the listing does not grant access.
    let body = #"{"version":1,"phase":"pairing","features":{"accountSync":true,"devicePairing":true}}"#
    try require(try CloudSSHDiscovery.decode(Data(body.utf8)).devicePairing, "pairing capability")
    for damaged in [
        body.replacingOccurrences(of: #""version":1"#, with: #""version":2"#),
        body.replacingOccurrences(of: "pairing", with: "demo"),
        body.replacingOccurrences(of: #""accountSync":true"#, with: #""accountSync":false"#),
        body.replacingOccurrences(of: #""devicePairing":true"#, with: #""devicePairing":false"#),
        "<html>old Worker SPA response</html>",
    ] {
        try requireError(InstanceDiscoveryError.incompatible) { try CloudSSHDiscovery.decode(Data(damaged.utf8)) }
    }
    try requireError(InstanceDiscoveryError.responseTooLarge) {
        try CloudSSHDiscovery.decode(Data(count: CloudSSHDiscovery.maximumResponseBytes + 1))
    }
}
