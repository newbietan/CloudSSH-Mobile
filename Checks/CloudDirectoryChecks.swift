import CloudSSHMobileCore
import Foundation

func checkCloudDirectoryContract() throws {
    let origin = try CloudSSHInstanceOrigin("https://example.test")
    let serverFixture = #"{"id":1,"name":"Demo","host":"node.example.com","port":22,"authMethod":"password","tags":[],"os":null,"status":"ready","revision":"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc","editRevision":"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc"}"#
    let server = try JSONDecoder().decode(CloudServer.self, from: Data(serverFixture.utf8))
    let boxFixture = #"{"version":1,"iv":"Zml4dHVyZS1kZW1v","senderKey":"BElDxM4gl7IxerE9SUV9CZ8x0Yubphupp6XmkBQv9qg8fmlje3ZMPzDAHofZpTol4SJ5Gf4h6ztPOAdf0yOPkZ4","ciphertext":"yypECr1yIbxYECtc8NT46Db-N1J3639ReeWkgOPYj9caeQeoT0QNf-PtXIRsJBV-DgGbMiTTcRMCWvXfNL8_SVS2KaiGfYAqjledozRvyYnZM3iNQMA5cyb6bVkyv5YCmLc_3w67DUnIK4rW4WiE0R6UbkB9V-i3b3WKp3b4YvJpkF5GhoEezacar0CYnOxZ0UkPWJZqJrVtAfhJDwQ4LTfanbRx6dswVoj0NLr83OB91JTAQZaJJKHR2g"}"#
    let box = try JSONDecoder().decode(MobileSSHEnvelope.self, from: Data(boxFixture.utf8))
    var privateFixture = Data(count: 32)
    privateFixture[31] = 2 // Public test vector; never an actual private key.
    let recipient = try MobileSSHRecipient(rawRepresentation: privateFixture)
    let expires: Int64 = 1_800_000_030_000
    let challenge = try MobileDeviceChallenge(instance: origin, operation: .sshConnect,
        deviceID: "UFFSU1RVVldYWVpbXF1eXw", nonce: "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8", expiresAtMS: expires)
    let account = "AAECAwQFBgcICQoLDA0ODw"
    let result = try recipient.open(box, accountId: account, server: server, challenge: challenge, nowMS: expires - 30_000)
    try require(result.password == "" && result.profile.username == "fixture", "WebCrypto-to-CryptoKit credential fixture and exact empty password")
    try requireError(MobileCloudError.invalidResponse) {
        try MobileSSHRecipient().open(box, accountId: account, server: server, challenge: challenge, nowMS: expires - 30_000)
    }
    try requireError(MobileCloudError.invalidResponse) {
        try recipient.open(box, accountId: challenge.deviceID, server: server, challenge: challenge, nowMS: expires - 30_000)
    }
    try requireError(MobileCloudError.invalidResponse) {
        try recipient.open(box, accountId: account, server: server, challenge: challenge, nowMS: expires)
    }

    let windowsFixture = #"{"id":"d86210ab-833a-406f-a002-2ee8983f8092","revision":2,"name":"Windows fixture","host":"win.example.com","port":3390,"route":"direct","hasLogin":true,"tags":[],"fingerprint":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#
    let windows = try JSONDecoder().decode(CloudWindowsServer.self, from: Data(windowsFixture.utf8))
    let windowsBox = #"{"nonce":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8","expiresAtMS":1800000030000,"box":{"version":1,"senderKey":"BF7L5NGmMwpEyPfvlR1L8WXmxrch762phftBZhvG5_1shzRkDEmY_343SwbOGmSi7NgqsDY4T7g9mnmxJ6J9UDI","iv":"QkJCQkJCQkJCQkJC","ciphertext":"rSMfmaxgdwTPUfAKQUNihL1nRThZFn-12A49jqfthfTGwlfTLQoLw0Yj_-XuB2VZgL0Y45gEywISSN6eAKwPRRCChIgL-2ZLfmblg3E2RBsrh6G1NambYOwy9IIOiRc-CREdD9Q36D1yVmPGcGeyYorKtTXbB6jjFtcsRTyZE-blPEEI7Ol0PLOs15Y4tIOZ12aaIMYlpAd3r5kXot2uWO-MB9zSOVG3GJWI6rt3igsTv-dA5yZMBVNTplGHLkm7ef8aOq8jXoBAQqc4DZL5wu9H96LuvNGnpAs7NWSG0g"}}"#
    let rdp = try JSONDecoder().decode(MobileRDPEnvelope.self, from: Data(windowsBox.utf8))
    let windowsRecipient = try MobileRDPRecipient(rawRepresentation: privateFixture)
    let login = try windowsRecipient.open(rdp, instance: origin, account: account, device: challenge.deviceID, server: windows, nowMS: expires - 30_000)
    try require(login.login.password == "synthetic RDP login" && login.port == 3390, "native RDP verifies the WebCrypto envelope")
    try requireError(MobileCloudError.invalidResponse) {
        try windowsRecipient.open(rdp, instance: origin, account: account, device: account, server: windows, nowMS: expires - 30_000)
    }
}
