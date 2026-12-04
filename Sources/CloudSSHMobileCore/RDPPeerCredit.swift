/// Cumulative credit for one direction of `cloudssh-rdp-peer-v2`.
public struct RDPPeerCredit: Sendable {
    public static let frameBytes = 16 * 1024
    public static let windowBytes = 1024 * 1024

    public private(set) var transferred: UInt64 = 0
    public private(set) var acknowledged: UInt64 = 0

    public init() {}

    public func canTransfer(_ bytes: Int) -> Bool {
        guard (1...Self.frameBytes).contains(bytes) else { return false }
        let count = UInt64(bytes)
        return transferred - acknowledged + count <= UInt64(Self.windowBytes) && count <= UInt64.max - transferred
    }

    @discardableResult public mutating func transfer(_ bytes: Int) -> Bool {
        guard canTransfer(bytes) else { return false }
        transferred += UInt64(bytes)
        return true
    }

    @discardableResult public mutating func acknowledge(_ bytes: UInt64) -> Bool {
        guard (acknowledged...transferred).contains(bytes) else { return false }
        acknowledged = bytes
        return true
    }

    /// The socket can already contain part of a write that has yet to complete.
    /// Count only completed transfers and never move the last ACK backwards.
    public func consumed(bufferedBytes: Int) -> UInt64? {
        guard bufferedBytes >= 0 else { return nil }
        let buffered = min(UInt64(bufferedBytes), transferred)
        return max(acknowledged, transferred - buffered)
    }
}
