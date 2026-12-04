import Foundation

/// Text-only terminal renderer boundary. Keep common display/mode controls, but never
/// deliver terminal control strings to the renderer (OSC, DCS, APC, PM, SOS).
/// An explicitly armed clipboard request can extract one bounded OSC 52 offer as text.
public struct TerminalOutputFilter {
    private enum State { case ground, escape, charset, csi, discardCSI, controlString, stringEscape }
    private var state: State = .ground
    private var stringEndsWithBell = false
    private var parameters: [UInt8] = []
    private var utf8: [UInt8] = []
    private var utf8Remaining = 0
    private var clipboardArmed = false
    private var clipboardBytes: [UInt8]?
    private var clipboardOffer: String?

    public init() {}

    public mutating func armClipboardOffer(_ armed: Bool) {
        clipboardArmed = armed
        clipboardBytes = nil
        clipboardOffer = nil
    }

    public mutating func takeClipboardOffer() -> String? {
        defer { clipboardOffer = nil }
        return clipboardOffer
    }

    public mutating func feed(_ data: Data) -> [UInt8] {
        var result: [UInt8] = []
        result.reserveCapacity(data.count)
        for byte in data { consume(byte, into: &result) }
        return result
    }

    private mutating func consume(_ byte: UInt8, into result: inout [UInt8]) {
        if utf8Remaining > 0 {
            if (0x80...0xbf).contains(byte) {
                utf8.append(byte)
                utf8Remaining -= 1
                if utf8Remaining == 0 {
                    // Reject overlong encodings, UTF-16 surrogates and out-of-range scalars.
                    if let scalar = String(bytes: utf8, encoding: .utf8)?.unicodeScalars.first {
                        if scalar.value >= 0xa0 { result.append(contentsOf: utf8) }
                    } else {
                        result.append(contentsOf: [0xef, 0xbf, 0xbd])
                    }
                    utf8.removeAll(keepingCapacity: true)
                }
                return
            }
            utf8Remaining = 0
            utf8.removeAll(keepingCapacity: true)
            result.append(contentsOf: [0xef, 0xbf, 0xbd])
        }

        switch state {
        case .ground:
            switch byte {
            case 0x1b: state = .escape
            case 0x98, 0x90, 0x9d, 0x9e, 0x9f: startControlString(endsWithBell: byte == 0x9d)
            case 0x9b: startCSI()
            case 8...13, 14, 15, 0x20...0x7e: result.append(byte)
            case 0xc2...0xdf: startUTF8(byte, remaining: 1)
            case 0xe0...0xef: startUTF8(byte, remaining: 2)
            case 0xf0...0xf4: startUTF8(byte, remaining: 3)
            default: break
            }
        case .escape:
            state = .ground
            switch byte {
            case 0x1b: state = .escape
            case 0x5b: startCSI() // ESC [
            case 0x50, 0x58, 0x5d, 0x5e, 0x5f: startControlString(endsWithBell: byte == 0x5d)
            case 0x28, 0x29:
                state = .charset
                parameters = [byte]
            case 0x37, 0x38, 0x3d, 0x3e, 0x44, 0x45, 0x48, 0x4d, 0x63:
                result.append(contentsOf: [0x1b, byte])
            default: break
            }
        case .charset:
            state = byte == 0x1b ? .escape : .ground
            if [0x30, 0x41, 0x42].contains(byte), let introducer = parameters.first {
                result.append(contentsOf: [0x1b, introducer, byte])
            }
            parameters.removeAll(keepingCapacity: true)
        case .csi, .discardCSI:
            if byte == 0x1b || byte == 0x18 || byte == 0x1a {
                state = byte == 0x1b ? .escape : .ground
                parameters.removeAll(keepingCapacity: true)
            } else if (0x40...0x7e).contains(byte) {
                if state == .csi, Self.allowedCSI(byte, parameters: parameters) {
                    result.append(contentsOf: [0x1b, 0x5b])
                    result.append(contentsOf: parameters)
                    result.append(byte)
                }
                state = .ground
                parameters.removeAll(keepingCapacity: true)
            } else if state == .csi {
                if (0x20...0x3f).contains(byte), parameters.count < 64 { parameters.append(byte) }
                else { state = .discardCSI }
            }
        case .controlString, .stringEscape:
            if byte == 0x18 || byte == 0x1a {
                clipboardBytes = nil
                state = .ground
            } else if byte == 0x9c || (stringEndsWithBell && byte == 7) || (state == .stringEscape && byte == 0x5c) {
                finishClipboardOffer()
                state = .ground
            } else {
                if state == .stringEscape { clipboardBytes = nil }
                if byte != 0x1b { captureClipboardByte(byte) }
                state = byte == 0x1b ? .stringEscape : .controlString
            }
        }
    }

    private mutating func startUTF8(_ initial: UInt8, remaining: Int) {
        utf8 = [initial]
        utf8Remaining = remaining
    }

    private mutating func startCSI() {
        parameters.removeAll(keepingCapacity: true)
        state = .csi
    }

    private mutating func startControlString(endsWithBell: Bool) {
        stringEndsWithBell = endsWithBell
        state = .controlString
        clipboardBytes = endsWithBell && clipboardArmed ? [] : nil
    }

    private mutating func captureClipboardByte(_ byte: UInt8) {
        guard let count = clipboardBytes?.count else { return }
        let prefix: [UInt8] = [0x35, 0x32, 0x3b] // 52;
        guard count < 16 * 1024, (0x20...0x7e).contains(byte),
              count >= prefix.count || byte == prefix[count] else {
            clipboardBytes = nil
            return
        }
        clipboardBytes?.append(byte)
    }

    private mutating func finishClipboardOffer() {
        defer { clipboardBytes = nil }
        guard clipboardArmed, let bytes = clipboardBytes, bytes.count > 4 else { return }
        let fields = String(decoding: bytes, as: UTF8.self).split(separator: ";", maxSplits: 2, omittingEmptySubsequences: false)
        guard fields.count == 3, fields[0] == "52", fields[1].isEmpty || fields[1] == "c",
              let decoded = Data(base64Encoded: String(fields[2])), !decoded.isEmpty,
              let text = String(data: decoded, encoding: .utf8), text.unicodeScalars.allSatisfy({
                  $0 == "\n" || $0 == "\r" || $0 == "\t" || !CharacterSet.controlCharacters.contains($0)
              }) else { return }
        clipboardArmed = false
        clipboardOffer = text
    }

    private static func allowedCSI(_ final: UInt8, parameters: [UInt8]) -> Bool {
        // Exclude host window manipulation (`t`), repeat (`b`) and unknown controls.
        guard allowedFinals.contains(final) else { return false }
        var digits = 0
        for (index, byte) in parameters.enumerated() {
            switch byte {
            case 48...57:
                digits += 1
                if digits > 4 { return false }
            case 0x3b, 0x3a: digits = 0 // ; or :
            case 0x3c...0x3f where index == 0: break // private prefixes
            case 0x20 where final == 0x71 && index == parameters.count - 1: break // cursor shape
            default: return false
            }
        }
        return true
    }

    private static let allowedFinals = Set("@ABCDEFGHIJKLMPSTXZ`acdefghlmnqrsu".utf8)
}
