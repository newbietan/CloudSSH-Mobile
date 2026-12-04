#if canImport(CloudSSHRDPShim)
import CloudSSHMobileCore
import Darwin
import Foundation

/// Provides the RDP engine an exclusive byte stream over a certificate-verified WSS endpoint.
/// The socket pair is private to the process and does not listen on a local port.
@MainActor
final class RDPWebSocketTunnel {
    private static let frameBytes = 16 * 1024
    private let engineEndpoint: RDPStreamSocket
    private let bridge: RDPStreamSocket
    private let session: URLSession
    private let webSocket: URLSessionWebSocketTask
    private var reader: Task<Void, Never>?
    private var writer: Task<Void, Never>?

    var engineSocket: Int32 { engineEndpoint.descriptor }

    init(host: String, accessID: String?, accessSecret: String?, port: UInt16 = 443) throws {
        let origin = try CloudSSHInstanceOrigin("https://" + host)
        guard origin.value == "https://" + host, host.split(separator: ".").count > 1, port != 0,
              let url = URL(string: "wss://" + host + (port == 443 ? "" : ":\(port)") + "/"),
              (accessID == nil) == (accessSecret == nil),
              accessID.map(Self.validAccessField) ?? true, accessSecret.map(Self.validAccessField) ?? true else {
            throw TunnelError.invalidEndpoint
        }
        let (engine, bridge) = try RDPStreamSocket.makePair()
        engineEndpoint = engine
        self.bridge = bridge
        let configuration = URLSessionConfiguration.ephemeral
        configuration.httpShouldSetCookies = false
        configuration.httpCookieStorage = nil
        configuration.urlCredentialStorage = nil
        configuration.urlCache = nil
        configuration.timeoutIntervalForRequest = 15
        session = URLSession(configuration: configuration, delegate: TunnelRedirectPolicy(), delegateQueue: nil)
        var request = URLRequest(url: url)
        if let accessID, let accessSecret {
            request.setValue(accessID, forHTTPHeaderField: "CF-Access-Client-Id")
            request.setValue(accessSecret, forHTTPHeaderField: "CF-Access-Client-Secret")
        }
        webSocket = session.webSocketTask(with: request)
        webSocket.maximumMessageSize = Self.frameBytes
        webSocket.resume()
        reader = Task { @MainActor [weak self, webSocket, bridge] in
            do {
                while !Task.isCancelled {
                    switch try await webSocket.receive() {
                    case .data(let bytes):
                        if !bytes.isEmpty { try await bridge.deliver(bytes) }
                    case .string:
                        throw TunnelError.invalidStream
                    @unknown default:
                        throw TunnelError.invalidStream
                    }
                }
            } catch {}
            self?.stop()
        }
        writer = Task { @MainActor [weak self, webSocket, bridge] in
            do {
                while !Task.isCancelled, let bytes = try await bridge.read(maximumBytes: Self.frameBytes) {
                    try await webSocket.send(.data(bytes))
                }
            } catch {}
            self?.stop()
        }
    }

    func stop() {
        reader?.cancel()
        writer?.cancel()
        reader = nil
        writer = nil
        bridge.interrupt()
        webSocket.cancel(with: .goingAway, reason: nil)
        session.invalidateAndCancel()
    }

    deinit {
        reader?.cancel()
        writer?.cancel()
        bridge.interrupt()
        webSocket.cancel(with: .goingAway, reason: nil)
        session.invalidateAndCancel()
    }

    private static func validAccessField(_ value: String) -> Bool {
        (1...1024).contains(value.utf8.count) && value.utf8.allSatisfy { (33...126).contains($0) }
    }
}

private enum TunnelError: Error { case invalidEndpoint, invalidStream }

private final class TunnelRedirectPolicy: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping @Sendable (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}

/// Each direction permits just one waiting buffer, and shutdown interrupts either blocking syscall.
final class RDPStreamSocket: @unchecked Sendable {
    let descriptor: Int32
    private let incoming = DispatchQueue(label: "com.cloudssh.rdp.stream.read")
    private let outgoing = DispatchQueue(label: "com.cloudssh.rdp.stream.write")
    private enum Failure: Error { case socket }

    private init(_ descriptor: Int32) { self.descriptor = descriptor }

    static func makePair() throws -> (RDPStreamSocket, RDPStreamSocket) {
        var descriptors: [Int32] = [-1, -1]
        guard Darwin.socketpair(AF_UNIX, SOCK_STREAM, 0, &descriptors) == 0 else { throw Failure.socket }
        for descriptor in descriptors {
            var enabled: Int32 = 1
            if Darwin.setsockopt(descriptor, SOL_SOCKET, SO_NOSIGPIPE, &enabled, socklen_t(MemoryLayout<Int32>.size)) != 0
                || Darwin.fcntl(descriptor, F_SETFD, FD_CLOEXEC) == -1 {
                for fd in descriptors { _ = Darwin.close(fd) }
                throw Failure.socket
            }
        }
        return (RDPStreamSocket(descriptors[0]), RDPStreamSocket(descriptors[1]))
    }

    func interrupt() { _ = Darwin.shutdown(descriptor, SHUT_RDWR) }

    func read(maximumBytes: Int) async throws -> Data? {
        try await withCheckedThrowingContinuation { continuation in
            incoming.async { [self] in
                var bytes = Data(count: maximumBytes)
                var count = 0
                repeat {
                    count = bytes.withUnsafeMutableBytes { Darwin.read(descriptor, $0.baseAddress, $0.count) }
                } while count < 0 && errno == EINTR
                if count < 0 { continuation.resume(throwing: Failure.socket) }
                else if count == 0 { continuation.resume(returning: nil) }
                else {
                    bytes.count = count
                    continuation.resume(returning: bytes)
                }
            }
        }
    }

    func deliver(_ bytes: Data) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            outgoing.async { [self] in
                let success = bytes.withUnsafeBytes { raw in
                    guard let address = raw.baseAddress else { return bytes.isEmpty }
                    var offset = 0
                    while offset < raw.count {
                        let count = Darwin.write(descriptor, address.advanced(by: offset), raw.count - offset)
                        if count < 0 && errno == EINTR { continue }
                        guard count > 0 else { return false }
                        offset += count
                    }
                    return true
                }
                if success { continuation.resume() }
                else { continuation.resume(throwing: Failure.socket) }
            }
        }
    }

    deinit { _ = Darwin.close(descriptor) }
}
#endif
