import Foundation

public enum InstanceDiscoveryError: Error, Equatable, Sendable {
    case invalidOrigin
    case unavailable
    case redirected
    case accessRequired
    case incompatible
    case responseTooLarge
    case connectionFailed
}

public struct CloudSSHInstanceOrigin: Hashable, Sendable {
    public let value: String

    public init(_ value: String) throws {
        guard value.utf8.count <= 512 else { throw InstanceDiscoveryError.invalidOrigin }
        let input = value.trimmingCharacters(in: CharacterSet(charactersIn: " \t"))
        guard input.prefix(8).lowercased() == "https://" else { throw InstanceDiscoveryError.invalidOrigin }
        var authority = input.dropFirst(8)
        if authority.hasSuffix("/") { authority = authority.dropLast() }
        guard !authority.isEmpty, !authority.contains(where: { "/@?#%".contains($0) }) else {
            throw InstanceDiscoveryError.invalidOrigin
        }

        let hostString: Substring
        let portString: Substring?
        if authority.hasPrefix("[") {
            guard let close = authority.firstIndex(of: "]") else { throw InstanceDiscoveryError.invalidOrigin }
            hostString = authority[...close]
            let suffix = authority[authority.index(after: close)...]
            guard suffix.isEmpty || suffix.hasPrefix(":") else { throw InstanceDiscoveryError.invalidOrigin }
            portString = suffix.isEmpty ? nil : suffix.dropFirst()
        } else {
            let parts = authority.split(separator: ":", omittingEmptySubsequences: false)
            guard parts.count <= 2 else { throw InstanceDiscoveryError.invalidOrigin }
            hostString = parts[0]
            portString = parts.count == 2 ? parts[1] : nil
        }

        guard let host = try? SSHHost(String(hostString)), hostString == hostString.trimmingCharacters(in: .whitespaces) else {
            throw InstanceDiscoveryError.invalidOrigin
        }
        var port: UInt16 = 443
        if let portString {
            guard (1...5).contains(portString.utf8.count), portString.utf8.allSatisfy({ (48...57).contains($0) }),
                  let explicit = UInt16(portString), explicit != 0 else { throw InstanceDiscoveryError.invalidOrigin }
            port = explicit
        }
        let literal: String
        if let split = host.value.lastIndex(of: ":") {
            // inet_ntop may use a dotted tail for IPv4-mapped IPv6. URL.origin in
            // the Worker always serializes these two words as canonical hexadecimal.
            let tail = host.value[host.value.index(after: split)...]
            let octets = tail.split(separator: ".").compactMap { UInt8($0) }
            if octets.count == 4 {
                let high = UInt16(octets[0]) << 8 | UInt16(octets[1])
                let low = UInt16(octets[2]) << 8 | UInt16(octets[3])
                literal = "[\(host.value[...split])\(String(high, radix: 16)):\(String(low, radix: 16))]"
            } else { literal = "[\(host.value)]" }
        } else {
            let labels = host.value.split(separator: ".")
            if let last = labels.last, last.utf8.allSatisfy({ (48...57).contains($0) }) || last.hasPrefix("0x") &&
                last.dropFirst(2).utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }) {
                guard !host.value.hasSuffix("."), labels.count == 4, labels.allSatisfy({ UInt8($0) != nil }) else {
                    throw InstanceDiscoveryError.invalidOrigin
                }
            }
            literal = host.value
        }
        self.value = "https://\(literal)" + (port == 443 ? "" : ":\(port)")
    }

    func discoveryURL() throws -> URL {
        guard let url = URL(string: value + "/api/mobile/v1/capabilities"), url.host != nil else {
            throw InstanceDiscoveryError.invalidOrigin
        }
        return url
    }
}

public struct CloudSSHDiscovery: Equatable, Sendable {
    public let devicePairing: Bool
    public let accountSync: Bool

    public static let maximumResponseBytes = 4 * 1024

    public static func decode(_ body: Data) throws -> Self {
        guard body.count <= maximumResponseBytes else { throw InstanceDiscoveryError.responseTooLarge }
        guard let wire = try? JSONDecoder().decode(Wire.self, from: body), wire.version == 1,
              wire.phase == "pairing", wire.features.devicePairing, wire.features.accountSync else {
            throw InstanceDiscoveryError.incompatible
        }
        return Self(devicePairing: wire.features.devicePairing, accountSync: wire.features.accountSync)
    }

    private struct Wire: Decodable {
        struct Features: Decodable { let devicePairing: Bool; let accountSync: Bool }
        let version: Int
        let phase: String
        let features: Features
    }
}

/// HTTPS capability probe only. There is no cookie store, native token, or secret retrieval.
public enum InstanceDiscoveryClient {
    public static func probe(_ instance: CloudSSHInstanceOrigin) async throws -> CloudSSHDiscovery {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.httpShouldSetCookies = false
        configuration.httpCookieStorage = nil
        configuration.urlCredentialStorage = nil
        configuration.urlCache = nil
        configuration.requestCachePolicy = .reloadIgnoringLocalCacheData
        configuration.timeoutIntervalForRequest = 8
        configuration.timeoutIntervalForResource = 10
        let session = URLSession(configuration: configuration, delegate: RejectRedirects(), delegateQueue: nil)
        defer { session.invalidateAndCancel() }

        let endpoint = try instance.discoveryURL()
        var request = URLRequest(url: endpoint)
        request.httpMethod = "GET"
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        do {
            let (bytes, response) = try await session.bytes(for: request)
            guard let http = response as? HTTPURLResponse, http.url == endpoint else {
                throw InstanceDiscoveryError.incompatible
            }
            switch http.statusCode {
            case 200: break
            case 300..<400: throw InstanceDiscoveryError.redirected
            case 401, 403: throw InstanceDiscoveryError.accessRequired
            case 404: throw InstanceDiscoveryError.unavailable
            default: throw InstanceDiscoveryError.incompatible
            }
            guard http.mimeType == "application/json" else { throw InstanceDiscoveryError.incompatible }
            let cap = CloudSSHDiscovery.maximumResponseBytes
            guard http.expectedContentLength <= Int64(cap) else { throw InstanceDiscoveryError.responseTooLarge }
            var body = Data()
            for try await byte in bytes {
                guard body.count < cap else { throw InstanceDiscoveryError.responseTooLarge }
                body.append(byte)
            }
            return try CloudSSHDiscovery.decode(body)
        } catch let error as InstanceDiscoveryError {
            throw error
        } catch {
            try Task.checkCancellation()
            throw InstanceDiscoveryError.connectionFailed
        }
    }
}

final class RejectRedirects: NSObject, URLSessionTaskDelegate {
    func urlSession(
        _ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest, completionHandler: @escaping @Sendable (URLRequest?) -> Void
    ) {
        completionHandler(nil)
    }
}
