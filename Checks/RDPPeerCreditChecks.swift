import CloudSSHMobileCore

func checkRDPPeerCredit() throws {
    var credit = RDPPeerCredit()
    let frame = RDPPeerCredit.frameBytes
    let window = UInt64(RDPPeerCredit.windowBytes)
    try require(!credit.canTransfer(0) && !credit.canTransfer(frame + 1), "RDP messages stay inside one frame")
    for _ in 0..<(Int(window) / frame) {
        try require(credit.transfer(frame), "valid RDP frame can occupy free credit")
    }
    try require(!credit.canTransfer(1), "one-byte receive beyond the full window is rejected")
    try require(!credit.acknowledge(window + 1), "a peer cannot create credit for unsent bytes")
    try require(credit.consumed(bufferedBytes: frame) == window - UInt64(frame), "unread socket bytes do not earn ACKs")
    try require(credit.consumed(bufferedBytes: -1) == nil, "failed socket inspection earns no credit")
    try require(credit.acknowledge(window - UInt64(frame)), "valid consumed credit is accepted")
    try require(credit.consumed(bufferedBytes: frame * 2) == credit.acknowledged, "a partially queued write cannot lower an ACK")
    try require(!credit.acknowledge(0), "a peer cannot reset the cumulative window")
    try require(credit.transfer(frame), "a completed frame reopens credit")
    try require(credit.consumed(bufferedBytes: 0) == window + UInt64(frame), "a drained socket earns all completed writes")
}
