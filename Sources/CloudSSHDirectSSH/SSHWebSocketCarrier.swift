import CloudSSHMobileCore
import Darwin
import Foundation
import NIOCore
import NIOPosix

/// Bridges ordered SSH bytes over a Cloudflare Tunnel using a private socket pair.
/// At most one WebSocket send and one socket write are outstanding at any time.
final class SSHWebSocketCarrier: @unchecked Sendable {
    private static let frameBytes = 16 * 1024
    private let loop: any EventLoop
    private let failed: @Sendable () -> Void
    private let peer: SSHCarrierPeer
    private var bridge: (any Channel)?
    private var reader: Task<Void, Never>?
    private var writer: Task<Void, Never>?
    private var stopped = false

    init(loop: any EventLoop, endpoint: SSHTunnelEndpoint, makePeer: SSHCarrierPeer.Factory,
         failed: @escaping @Sendable () -> Void) {
        self.loop = loop
        self.failed = failed
        var request = URLRequest(url: endpoint.url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 10)
        if let access = endpoint.access {
            request.setValue(access.clientID, forHTTPHeaderField: "CF-Access-Client-Id")
            request.setValue(access.clientSecret, forHTTPHeaderField: "CF-Access-Client-Secret")
        }
        peer = makePeer(request)
    }

    func connect() -> EventLoopFuture<any Channel> {
        loop.preconditionInEventLoop()
        var sockets: [Int32] = [-1, -1]
        guard Darwin.socketpair(AF_UNIX, SOCK_STREAM, 0, &sockets) == 0 else {
            return loop.makeFailedFuture(SSHSessionFailure.transportUnavailable)
        }
        for descriptor in sockets {
            var enabled: Int32 = 1
            guard Darwin.fcntl(descriptor, F_SETFD, FD_CLOEXEC) != -1,
                  Darwin.setsockopt(descriptor, SOL_SOCKET, SO_NOSIGPIPE, &enabled, socklen_t(MemoryLayout<Int32>.size)) == 0 else {
                for fd in sockets { _ = Darwin.close(fd) }
                return loop.makeFailedFuture(SSHSessionFailure.transportUnavailable)
            }
        }

        let bridgeFuture = ClientBootstrap(group: loop)
            .channelOption(.autoRead, value: false)
            .channelOption(.maxMessagesPerRead, value: 1)
            .channelOption(.recvAllocator, value: FixedSizeRecvByteBufferAllocator(capacity: Self.frameBytes))
            .channelInitializer { [self] channel in
                channel.eventLoop.makeCompletedFuture {
                    try channel.pipeline.syncOperations.addHandler(CarrierOutbound(carrier: self))
                }
            }
            .withConnectedSocket(sockets[0])
        let engineSocket = sockets[1]
        bridgeFuture.whenFailure { _ in _ = Darwin.close(engineSocket) }
        return bridgeFuture.flatMap { [self] channel in
            guard !stopped else {
                channel.close(promise: nil)
                _ = Darwin.close(engineSocket)
                return loop.makeFailedFuture(SSHSessionFailure.transportUnavailable)
            }
            bridge = channel
            return ClientBootstrap(group: loop)
                .channelOption(.autoRead, value: false)
                .withConnectedSocket(engineSocket).map { [self] engine in
                    if !stopped { startPumps(channel) }
                    return engine
                }
        }
    }

    private func startPumps(_ channel: any Channel) {
        peer.resume()
        reader = Task { [weak self, peer, loop] in
            do {
                while !Task.isCancelled {
                    let data = try await peer.receive()
                    if !data.isEmpty { try await channel.writeAndFlush(channel.allocator.buffer(bytes: data)).get() }
                }
            } catch { loop.execute { [weak self] in self?.transportEnded() } }
        }
        channel.read()
    }

    fileprivate func send(_ data: ByteBuffer, from channel: any Channel) {
        guard !stopped else { return }
        guard writer == nil, (1...Self.frameBytes).contains(data.readableBytes) else { transportEnded(); return }
        writer = Task { [weak self, peer, loop] in
            do {
                try await peer.send(Data(data.readableBytesView))
                loop.execute { [weak self] in
                    guard let self, !stopped else { return }
                    writer = nil
                    channel.read()
                }
            } catch { loop.execute { [weak self] in self?.transportEnded() } }
        }
    }

    fileprivate func transportEnded() {
        guard !stopped else { return }
        stop()
        failed()
    }

    func stop() {
        loop.preconditionInEventLoop()
        guard !stopped else { return }
        stopped = true
        reader?.cancel()
        writer?.cancel()
        reader = nil
        writer = nil
        let oldBridge = bridge
        bridge = nil
        loop.execute { oldBridge?.close(promise: nil) }
        peer.stop()
    }
}

private final class CarrierOutbound: ChannelInboundHandler {
    typealias InboundIn = ByteBuffer
    private weak var carrier: SSHWebSocketCarrier?

    init(carrier: SSHWebSocketCarrier) { self.carrier = carrier }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        carrier?.send(unwrapInboundIn(data), from: context.channel)
    }

    func channelInactive(context: ChannelHandlerContext) {
        carrier?.transportEnded()
        context.fireChannelInactive()
    }

    func errorCaught(context: ChannelHandlerContext, error: any Error) { carrier?.transportEnded() }
}

package struct SSHCarrierPeer: Sendable {
    package typealias Factory = @Sendable (URLRequest) -> SSHCarrierPeer
    package let resume: @Sendable () -> Void
    package let receive: @Sendable () async throws -> Data
    package let send: @Sendable (Data) async throws -> Void
    package let stop: @Sendable () -> Void

    package init(resume: @escaping @Sendable () -> Void, receive: @escaping @Sendable () async throws -> Data,
                 send: @escaping @Sendable (Data) async throws -> Void, stop: @escaping @Sendable () -> Void) {
        self.resume = resume
        self.receive = receive
        self.send = send
        self.stop = stop
    }

    static func webSocket(_ request: URLRequest) -> SSHCarrierPeer {
        webSocket(request, authenticateFixture: nil)
    }

    package static func webSocket(_ request: URLRequest,
                                   authenticateFixture: (@Sendable (URLAuthenticationChallenge) -> URLCredential?)?) -> SSHCarrierPeer {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.httpShouldSetCookies = false
        configuration.httpCookieStorage = nil
        configuration.urlCredentialStorage = nil
        configuration.urlCache = nil
        let session = URLSession(configuration: configuration,
                                 delegate: NoTunnelRedirects(authenticateFixture: authenticateFixture), delegateQueue: nil)
        let socket = session.webSocketTask(with: request)
        socket.maximumMessageSize = 64 * 1024
        return SSHCarrierPeer(resume: { socket.resume() }, receive: {
            guard case .data(let data) = try await socket.receive() else { throw SSHSessionFailure.transportUnavailable }
            return data
        }, send: { try await socket.send(.data($0)) }, stop: {
            socket.cancel(with: .goingAway, reason: nil)
            session.invalidateAndCancel()
        })
    }
}

private final class NoTunnelRedirects: NSObject, URLSessionTaskDelegate {
    private let authenticateFixture: (@Sendable (URLAuthenticationChallenge) -> URLCredential?)?

    init(authenticateFixture: (@Sendable (URLAuthenticationChallenge) -> URLCredential?)?) {
        self.authenticateFixture = authenticateFixture
    }

    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping @Sendable (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        if let authenticateFixture, let credential = authenticateFixture(challenge) { completionHandler(.useCredential, credential) }
        else { completionHandler(.performDefaultHandling, nil) }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping @Sendable (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}
