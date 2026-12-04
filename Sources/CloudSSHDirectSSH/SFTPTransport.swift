import NIOCore
import NIOSSH

/// Owns one child channel, one response and one timeout, all on the parent SSH event loop.
/// Closing this channel never closes the interactive shell.
final class SFTPTransport: @unchecked Sendable {
    let loop: any EventLoop
    private enum Phase { case new, opening, subsystem, version, ready, closed }
    private var phase = Phase.new
    private var channel: (any Channel)?
    private var opening: EventLoopPromise<Void>?
    private var pending: (id: UInt32, promise: EventLoopPromise<SFTPReply>)?
    private var deadline: Scheduled<Void>?
    private var release: (() -> Void)?
    private var nextID: UInt32 = 0
    private var inbound = ByteBuffer()
    private var supportsPOSIXRename = false
    private static let maximumPacket = 256 * 1024

    init(loop: any EventLoop) { self.loop = loop }

    func open(using ssh: NIOSSHHandler, promise: EventLoopPromise<Void>, release: @escaping () -> Void) {
        loop.preconditionInEventLoop()
        guard phase == .new else {
            release()
            promise.fail(DirectSFTPError.closed)
            return
        }
        self.release = release
        opening = promise
        phase = .opening
        armDeadline()
        let childOpened = loop.makePromise(of: (any Channel).self)
        ssh.createChannel(childOpened, channelType: .session) { [self] child, type in
            guard phase == .opening, type == .session else {
                return loop.makeFailedFuture(DirectSFTPError.closed)
            }
            channel = child
            return loop.makeCompletedFuture {
                try child.pipeline.syncOperations.addHandler(SFTPChannelEvents(state: self))
            }
        }
        childOpened.futureResult.whenFailure { [weak self] _ in self?.finish(.subsystemRejected) }
    }

    func exchange(_ kind: SFTPMessage, fields: ByteBuffer) async throws -> SFTPReply {
        try await withTaskCancellationHandler {
            try Task.checkCancellation()
            let promise = loop.makePromise(of: SFTPReply.self)
            loop.execute { [self] in
                guard phase == .ready, let channel else { promise.fail(DirectSFTPError.closed); return }
                guard pending == nil else { promise.fail(DirectSFTPError.busy); return }
                guard nextID < UInt32.max, channel.isWritable else {
                    finish(.closed)
                    promise.fail(DirectSFTPError.closed)
                    return
                }
                nextID += 1
                pending = (nextID, promise)
                armDeadline()
                var payload = channel.allocator.buffer(capacity: 5 + fields.readableBytes)
                payload.writeInteger(kind.rawValue)
                payload.writeInteger(nextID)
                payload.writeImmutableBuffer(fields)
                write(payload, to: channel)
            }
            let response = try await promise.futureResult.get()
            try Task.checkCancellation()
            return response
        } onCancel: {
            close()
        }
    }

    func close() { loop.execute { [self] in finish(.closed) } }

    func canReplaceFile() async throws -> Bool {
        try await loop.submit { [self] in
            guard phase == .ready else { throw DirectSFTPError.closed }
            return supportsPOSIXRename
        }.get()
    }

    func finish(_ error: DirectSFTPError) {
        loop.preconditionInEventLoop()
        guard phase != .closed else { return }
        phase = .closed
        clearDeadline()
        inbound = ByteBuffer()
        let parentRelease = release
        release = nil
        parentRelease?()
        let started = opening
        opening = nil
        let waiting = pending
        pending = nil
        let child = channel
        channel = nil
        started?.fail(error)
        waiting?.promise.fail(error)
        child?.close(promise: nil)
    }

    fileprivate func childActive(_ child: any Channel) {
        guard phase == .opening else { return }
        phase = .subsystem
        child.triggerUserOutboundEvent(SSHChannelRequestEvent.SubsystemRequest(subsystem: "sftp", wantReply: true))
            .whenFailure { [weak self] _ in self?.finish(.subsystemRejected) }
    }

    fileprivate func subsystemAccepted() {
        guard phase == .subsystem, let channel else {
            if phase != .closed { finish(.invalidResponse) }
            return
        }
        phase = .version
        var payload = channel.allocator.buffer(capacity: 5)
        payload.writeInteger(SFTPMessage.initialize.rawValue)
        payload.writeInteger(UInt32(3))
        write(payload, to: channel)
    }

    fileprivate func receive(_ data: ByteBuffer) {
        if phase == .closed { return }
        guard phase == .version || (phase == .ready && pending != nil), data.readableBytes > 0,
              data.readableBytes <= Self.maximumPacket + 4 - inbound.readableBytes else {
            finish(.invalidResponse)
            return
        }
        inbound.writeImmutableBuffer(data)
        guard let length: UInt32 = inbound.getInteger(at: inbound.readerIndex) else { return }
        guard (5...UInt32(Self.maximumPacket)).contains(length) else { finish(.invalidResponse); return }
        let frameLength = 4 + Int(length)
        guard inbound.readableBytes >= frameLength else { return }
        // A second response cannot legitimately arrive before the next request is sent.
        guard inbound.readableBytes == frameLength, var message = inbound.getSlice(at: 4, length: Int(length)),
              let rawType: UInt8 = message.readInteger(), let kind = SFTPMessage(rawValue: rawType) else {
            finish(.invalidResponse)
            return
        }
        inbound = ByteBuffer()
        do {
            if phase == .version {
                guard kind == .version else { throw DirectSFTPError.invalidResponse }
                let version: UInt32 = try message.readSFTPInteger()
                guard version == 3 else { throw DirectSFTPError.unsupportedVersion }
                var extensions = 0
                while message.readableBytes > 0 {
                    extensions += 1
                    guard extensions <= 32 else { throw DirectSFTPError.invalidResponse }
                    let name = try message.readSFTPField(limit: 256)
                    let version = try message.readSFTPField(limit: 4096)
                    if name.readableBytesView.elementsEqual("posix-rename@openssh.com".utf8),
                       version.readableBytesView.elementsEqual("1".utf8) {
                        supportsPOSIXRename = true
                    }
                }
                phase = .ready
                clearDeadline()
                let promise = opening
                opening = nil
                promise?.succeed(())
            } else {
                let id: UInt32 = try message.readSFTPInteger()
                guard let pending, pending.id == id, (101...105).contains(rawType) else {
                    throw DirectSFTPError.invalidResponse
                }
                self.pending = nil
                clearDeadline()
                pending.promise.succeed(SFTPReply(type: kind, payload: message))
            }
        } catch let error as DirectSFTPError { finish(error) }
        catch { finish(.invalidResponse) }
    }

    private func write(_ payload: ByteBuffer, to channel: any Channel) {
        var packet = channel.allocator.buffer(capacity: 4 + payload.readableBytes)
        packet.writeInteger(UInt32(payload.readableBytes))
        packet.writeImmutableBuffer(payload)
        channel.writeAndFlush(SSHChannelData(type: .channel, data: .byteBuffer(packet)))
            .whenFailure { [weak self] _ in self?.finish(.closed) }
    }

    private func armDeadline() {
        clearDeadline()
        deadline = loop.scheduleTask(in: .seconds(15)) { [weak self] in self?.finish(.timedOut) }
    }

    private func clearDeadline() { deadline?.cancel(); deadline = nil }
}

private final class SFTPChannelEvents: ChannelInboundHandler {
    typealias InboundIn = SSHChannelData
    private let state: SFTPTransport

    init(state: SFTPTransport) { self.state = state }

    func channelActive(context: ChannelHandlerContext) { state.childActive(context.channel) }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        let packet = unwrapInboundIn(data)
        if packet.type == .channel, case .byteBuffer(let bytes) = packet.data { state.receive(bytes) }
        // Remote stderr (e.g. failed subsystem start) must not be parsed as SFTP records.
    }

    func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
        if event is ChannelSuccessEvent { state.subsystemAccepted() }
        else if event is ChannelFailureEvent { state.finish(.subsystemRejected) }
        else { context.fireUserInboundEventTriggered(event) }
    }

    func errorCaught(context: ChannelHandlerContext, error: any Error) { state.finish(.closed) }
    func channelInactive(context: ChannelHandlerContext) { state.finish(.closed); context.fireChannelInactive() }
}
