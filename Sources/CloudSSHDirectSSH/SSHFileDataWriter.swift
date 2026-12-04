import Foundation
import NIOCore
import NIOSSH

public enum SSHFileDataError: Error, Equatable, Sendable {
    case sessionNotReady, busy, closed, chunkTooLarge, timedOut
}

/// Exclusive, backpressured writes to a shell while a file transfer protocol owns its input.
/// Create this writer through `DirectSSHSession.withFileDataWriter`.
public struct SSHFileDataWriter: Sendable {
    public static let maximumChunkBytes = 32 * 1024
    private let lane: SSHFileDataLane
    private let lease: UUID

    init(lane: SSHFileDataLane, lease: UUID) {
        self.lane = lane
        self.lease = lease
    }

    /// Send one bounded frame fragment. Completion means the SSH transport finished the write.
    /// The file protocol still determines when the remote peer has accepted the data.
    public func send(_ bytes: Data) async throws {
        guard bytes.count <= Self.maximumChunkBytes else { throw SSHFileDataError.chunkTooLarge }
        let ticket = try lane.reserveWrite(lease: lease)
        defer { lane.releaseWrite(ticket) }
        try await withTaskCancellationHandler {
            try Task.checkCancellation()
            guard !bytes.isEmpty else { return }
            try await lane.send(bytes, lease: lease, ticket: ticket)
            try Task.checkCancellation()
        } onCancel: { lane.cancelWrite(ticket) }
    }
}

/// A locked reservation prevents callers from queuing more than one chunk on the event loop.
/// The channel, write promise, and deadline are exclusively accessed from that loop.
final class SSHFileDataLane: @unchecked Sendable {
    private let loop: any EventLoop
    private let lock = NSLock()
    private var sessionEnded = false
    private var reservation: UUID?
    private var writeTicket: UUID?
    private var cancelledTicket: UUID?

    private var lease: UUID?
    private var channel: (any Channel)?
    private var pending: PendingWrite?
    private var deadline: Scheduled<Void>?
    private var sentBytes = false
    private var failShell: (() -> Void)?

    private struct PendingWrite {
        let ticket: UUID
        let promise: EventLoopPromise<Void>
        /// The bytes are released as soon as NIOSSH owns the write.
        var bytes: Data?
    }

    init(loop: any EventLoop) { self.loop = loop }

    func reserveLease() throws -> UUID {
        try lock.withLock {
            guard !sessionEnded else { throw SSHFileDataError.closed }
            guard reservation == nil else { throw SSHFileDataError.busy }
            let identifier = UUID()
            reservation = identifier
            return identifier
        }
    }

    func releaseLease(_ identifier: UUID) {
        lock.withLock {
            guard reservation == identifier else { return }
            reservation = nil
            writeTicket = nil
            cancelledTicket = nil
        }
    }

    func reserveWrite(lease identifier: UUID) throws -> UUID {
        try lock.withLock {
            guard !sessionEnded, reservation == identifier else { throw SSHFileDataError.closed }
            guard writeTicket == nil else { throw SSHFileDataError.busy }
            let ticket = UUID()
            writeTicket = ticket
            return ticket
        }
    }

    func releaseWrite(_ ticket: UUID) {
        lock.withLock {
            guard writeTicket == ticket else { return }
            writeTicket = nil
            cancelledTicket = nil
        }
    }

    func activate(_ identifier: UUID, on channel: any Channel, failShell: @escaping () -> Void) {
        loop.preconditionInEventLoop()
        lease = identifier
        sentBytes = false
        self.channel = channel
        self.failShell = failShell
    }

    func send(_ bytes: Data, lease identifier: UUID, ticket: UUID) async throws {
        let promise = loop.makePromise(of: Void.self)
        loop.execute { [self] in
            guard lease == identifier, pending == nil else {
                promise.fail(SSHFileDataError.closed)
                return
            }
            guard !cancelled(ticket) else {
                promise.fail(CancellationError())
                return
            }
            pending = PendingWrite(ticket: ticket, promise: promise, bytes: bytes)
            deadline = loop.scheduleTask(in: .seconds(15)) { [weak self] in
                self?.interrupt(ticket, with: SSHFileDataError.timedOut)
            }
            flushIfWritable()
        }
        try await promise.futureResult.get()
    }

    func flushIfWritable() {
        loop.preconditionInEventLoop()
        guard let channel, let pending, let bytes = pending.bytes, channel.isWritable else { return }
        if cancelled(pending.ticket) {
            interrupt(pending.ticket, with: CancellationError())
            return
        }
        self.pending?.bytes = nil
        sentBytes = true
        let payload = SSHChannelData(type: .channel, data: .byteBuffer(channel.allocator.buffer(bytes: bytes)))
        channel.writeAndFlush(payload).whenComplete { [weak self, ticket = pending.ticket] result in
            guard let self, self.pending?.ticket == ticket else { return }
            switch result {
            case .success:
                self.takePending()?.promise.succeed(())
            case .failure:
                self.interrupt(ticket, with: SSHFileDataError.closed)
            }
        }
    }

    func cancelWrite(_ ticket: UUID) {
        lock.withLock {
            if writeTicket == ticket { cancelledTicket = ticket }
        }
        loop.execute { [self] in interrupt(ticket, with: CancellationError()) }
    }

    /// Claim retained transfer bytes before reopening interactive input. An uncertain
    /// frame can still reach the peer until the shell's transport is closed.
    func finish(_ identifier: UUID, failed: Bool) -> Bool {
        loop.preconditionInEventLoop()
        guard lease == identifier else { return false }
        let pending = takePending()
        let uncertain = (pending.map { $0.bytes == nil } ?? false) || (failed && sentBytes)
        lease = nil
        sentBytes = false
        channel = nil
        failShell = nil
        pending?.promise.fail(SSHFileDataError.closed)
        return uncertain
    }

    func close() {
        loop.preconditionInEventLoop()
        lock.withLock { sessionEnded = true }
        if let lease { _ = finish(lease, failed: true) }
    }

    private func interrupt(_ ticket: UUID, with error: any Error) {
        loop.preconditionInEventLoop()
        guard pending?.ticket == ticket, let interrupted = takePending() else { return }
        if interrupted.bytes == nil { failShell?() }
        interrupted.promise.fail(error)
    }

    private func cancelled(_ ticket: UUID) -> Bool {
        lock.withLock { writeTicket != ticket || cancelledTicket == ticket }
    }

    private func takePending() -> PendingWrite? {
        let current = pending
        pending = nil
        deadline?.cancel()
        deadline = nil
        return current
    }
}
