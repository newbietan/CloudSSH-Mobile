import CloudSSHMobileCore
import NIOCore
import NIOSSH

/// Reads the same OS metadata as CloudSSH Web on a separate authenticated channel.
final class SSHOperatingSystemProbe: ChannelInboundHandler, @unchecked Sendable {
    typealias InboundIn = SSHChannelData

    private static let command =
        "cat /etc/os-release 2>/dev/null || cat /etc/redhat-release 2>/dev/null || uname -s 2>/dev/null"
    private var result: EventLoopPromise<ServerOperatingSystem?>?
    private var deadline: Scheduled<Void>?
    private var channel: (any Channel)?
    private var output: [UInt8] = []
    private var exitSucceeded = false

    init(result: EventLoopPromise<ServerOperatingSystem?>) { self.result = result }

    func start(using ssh: NIOSSHHandler, loop: any EventLoop) {
        deadline = loop.scheduleTask(in: .seconds(3)) { [self] in finish(nil) }
        let opened = loop.makePromise(of: (any Channel).self)
        ssh.createChannel(opened, channelType: .session) { [self] child, type in
            guard result != nil, type == .session else {
                return loop.makeFailedFuture(ChannelError.ioOnClosedChannel)
            }
            channel = child
            return loop.makeCompletedFuture { try child.pipeline.syncOperations.addHandler(self) }
        }
        opened.futureResult.whenFailure { [weak self] _ in self?.finish(nil) }
    }

    func channelActive(context: ChannelHandlerContext) {
        let reply = context.eventLoop.makePromise(of: Void.self)
        context.triggerUserOutboundEvent(
            SSHChannelRequestEvent.ExecRequest(command: Self.command, wantReply: true), promise: reply
        )
        reply.futureResult.whenFailure { [weak self] _ in self?.finish(nil) }
        context.fireChannelActive()
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        guard result != nil else { return }
        let payload = unwrapInboundIn(data)
        guard payload.type == .channel, case .byteBuffer(let buffer) = payload.data else { return }
        guard buffer.readableBytes <= 16 * 1024 - output.count else { finish(nil); return }
        output.append(contentsOf: buffer.readableBytesView)
    }

    func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
        if let exit = event as? SSHChannelRequestEvent.ExitStatus {
            // NIOSSH delivers requests immediately but may still be buffering stdout.
            exitSucceeded = exit.exitStatus == 0
        } else if event is ChannelFailureEvent {
            finish(nil)
        } else {
            context.fireUserInboundEventTriggered(event)
        }
    }

    func channelInactive(context: ChannelHandlerContext) {
        finish(exitSucceeded ? ServerOperatingSystem.detect(String(decoding: output, as: UTF8.self)) : nil)
        context.fireChannelInactive()
    }

    func errorCaught(context: ChannelHandlerContext, error: any Error) { finish(nil) }

    private func finish(_ system: ServerOperatingSystem?) {
        guard let result else { return }
        self.result = nil
        deadline?.cancel()
        deadline = nil
        let child = channel
        channel = nil
        child?.close(promise: nil)
        result.succeed(system)
    }
}
