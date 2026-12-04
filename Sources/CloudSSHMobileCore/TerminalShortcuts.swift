import Foundation

public struct TerminalShortcut: Codable, Equatable, Sendable {
    public let id: String
    public let label: String
    public let type: String
    public let value: String?

    private init(id: String, label: String, type: String, value: String? = nil) {
        self.id = id
        self.label = label
        self.type = type
        self.value = value
    }

    public static func custom(label: String, text: String) throws -> Self {
        let label = label.trimmingCharacters(in: .whitespacesAndNewlines)
        guard (1...8).contains(label.unicodeScalars.count), (1...64).contains(text.unicodeScalars.count),
              SnippetTemplate.canSend(label, execute: false), SnippetTemplate.canSend(text, execute: false) else {
            throw LocalProfileError.invalidConfiguration
        }
        return Self(id: "custom_" + UUID().uuidString.lowercased(), label: label, type: "text", value: text)
    }

    public var canInsert: Bool {
        if type != "text" { return Self.presets.contains(where: { $0.id == id }) }
        return value.map { SnippetTemplate.canSend($0, execute: false) } ?? false
    }

    public static let presets: [Self] = [
        .init(id: "escape", label: "Esc", type: "key"), .init(id: "tab", label: "Tab", type: "key"),
        .init(id: "ctrl", label: "Ctrl", type: "modifier"), .init(id: "alt", label: "Alt", type: "modifier"),
        .init(id: "shift", label: "Shift", type: "modifier"), .init(id: "backtab", label: "Backtab", type: "key"),
        .init(id: "copy", label: "Copy", type: "action"), .init(id: "paste", label: "Paste", type: "action"),
        .init(id: "keyboard_hide", label: "Hide", type: "action"),
        .init(id: "arrow_left", label: "←", type: "key"), .init(id: "arrow_up", label: "↑", type: "key"),
        .init(id: "arrow_down", label: "↓", type: "key"), .init(id: "arrow_right", label: "→", type: "key"),
        .init(id: "home", label: "Home", type: "key"), .init(id: "end", label: "End", type: "key"),
        .init(id: "page_up", label: "PgUp", type: "key"), .init(id: "page_down", label: "PgDn", type: "key"),
        .init(id: "insert", label: "Ins", type: "key"), .init(id: "delete", label: "Del", type: "key"),
        .init(id: "ctrl_c", label: "^C", type: "key"), .init(id: "ctrl_d", label: "^D", type: "key"),
        .init(id: "ctrl_z", label: "^Z", type: "key"), .init(id: "ctrl_l", label: "^L", type: "key"),
    ] + (1...12).map { .init(id: "f\($0)", label: "F\($0)", type: "key") }
      + ["/", "-", "_", "|", "~", ":", "*", "&"].map { .init(id: $0, label: $0, type: "key") }

    public static let defaults = [
        "escape", "tab", "ctrl", "alt", "copy", "paste", "keyboard_hide", "arrow_left", "arrow_up", "arrow_down", "arrow_right",
        "home", "end", "page_up", "page_down", "/", "-", "_", "|", "~",
    ].compactMap { id in presets.first(where: { $0.id == id }) }

    public func keys(applicationCursor: Bool, shifted: Bool) -> String? {
        let cursor = applicationCursor ? "\u{1B}O" : "\u{1B}["
        switch id {
        case "escape": return "\u{1B}"
        case "tab": return shifted ? "\u{1B}[Z" : "\t"
        case "backtab": return "\u{1B}[Z"
        case "arrow_up", "arrow_down", "arrow_right", "arrow_left", "home", "end":
            let suffix = ["arrow_up": "A", "arrow_down": "B", "arrow_right": "C", "arrow_left": "D", "home": "H", "end": "F"][id] ?? ""
            return (shifted ? "\u{1B}[1;2" : cursor) + suffix
        case "insert": return "\u{1B}[2~"
        case "delete": return "\u{1B}[3~"
        case "page_up": return "\u{1B}[5~"
        case "page_down": return "\u{1B}[6~"
        case "ctrl_c": return "\u{03}"
        case "ctrl_d": return "\u{04}"
        case "ctrl_z": return "\u{1A}"
        case "ctrl_l": return "\u{0C}"
        case "f1", "f2", "f3", "f4":
            return "\u{1B}O" + (["f1": "P", "f2": "Q", "f3": "R", "f4": "S"][id] ?? "")
        case "f5", "f6", "f7", "f8", "f9", "f10", "f11", "f12":
            let code = ["f5": 15, "f6": 17, "f7": 18, "f8": 19, "f9": 20, "f10": 21, "f11": 23, "f12": 24][id] ?? 15
            return "\u{1B}[\(code)~"
        case "/", "-", "_", "|", "~", ":", "*", "&": return id
        default: return nil
        }
    }
}

public struct TerminalShortcutSettings: Codable, Sendable {
    public static let preferenceKey = "cloudssh.terminal.shortcuts"
    public static let capacity = 40
    public static let maxBytes = 16 * 1024
    public var enabled: Bool
    public var shortcuts: [TerminalShortcut]

    public init(enabled: Bool = false, shortcuts: [TerminalShortcut] = TerminalShortcut.defaults) {
        self.enabled = enabled
        self.shortcuts = shortcuts
    }

    public static func restore(_ data: Data) -> Self {
        guard data.count <= maxBytes, let value = try? JSONDecoder().decode(Self.self, from: data),
              valid(value.shortcuts) else { return Self() }
        return value
    }

    static func valid(_ values: [TerminalShortcut]) -> Bool {
        (1...capacity).contains(values.count) && values.allSatisfy { item in
            (1...96).contains(item.id.utf8.count) && (1...8).contains(item.label.unicodeScalars.count)
              && SnippetTemplate.canSend(item.label, execute: false)
              && (item.type == "text" ? (1...64).contains(item.value?.unicodeScalars.count ?? 0)
                  : TerminalShortcut.presets.contains(where: { $0.id == item.id && $0.type == item.type }))
        }
    }
}

public struct CloudTerminalShortcuts: Decodable, Sendable {
    public let shortcuts: [TerminalShortcut]?
    public let revision: String?
}

extension CloudMobileAPI {
    public func terminalShortcuts(device: MobileDeviceIdentity) async throws -> CloudTerminalShortcuts {
        let result: CloudTerminalShortcuts = try await request("data/mobile-shortcuts", method: "GET", device: device, body: nil,
            limit: TerminalShortcutSettings.maxBytes + 1024)
        guard result.shortcuts.map(TerminalShortcutSettings.valid) ?? true,
              result.revision.map({ MobileBase64.decode($0, length: 32) != nil }) ?? true else { throw MobileCloudError.invalidResponse }
        return result
    }

    public func saveTerminalShortcuts(device: MobileDeviceIdentity, shortcuts: [TerminalShortcut], revision: String) async throws {
        guard TerminalShortcutSettings.valid(shortcuts), MobileBase64.decode(revision, length: 32) != nil else {
            throw MobileCloudError.invalidResponse
        }
        let body = try JSONEncoder().encode(Edit(revision: revision, shortcuts: shortcuts))
        guard body.count <= TerminalShortcutSettings.maxBytes + 1024 else { throw MobileCloudError.invalidResponse }
        let _: Empty = try await request("data/mobile-shortcuts", method: "PUT", device: device, body: body, limit: 4096)
    }

    private struct Edit: Encodable { let revision: String; let shortcuts: [TerminalShortcut] }
    private struct Empty: Decodable {}
}
