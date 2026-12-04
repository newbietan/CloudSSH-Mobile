import Foundation

public struct TerminalThemeColor: Codable, Equatable, Sendable {
    public let red, green, blue, alpha: UInt8

    fileprivate init(_ value: UInt32, alpha: UInt8 = 255) {
        red = UInt8(truncatingIfNeeded: value >> 16)
        green = UInt8(truncatingIfNeeded: value >> 8)
        blue = UInt8(truncatingIfNeeded: value)
        self.alpha = alpha
    }

    private init(red: UInt8, green: UInt8, blue: UInt8, alpha: UInt8) {
        self.red = red
        self.green = green
        self.blue = blue
        self.alpha = alpha
    }

    public func over(_ background: Self) -> Self {
        guard alpha < 255 else { return self }
        let weight = Int(alpha)
        func blend(_ value: UInt8, with other: UInt8) -> UInt8 {
            UInt8((Int(value) * weight + Int(other) * (255 - weight) + 127) / 255)
        }
        return Self(red: blend(red, with: background.red), green: blend(green, with: background.green),
                    blue: blend(blue, with: background.blue), alpha: 255)
    }

    /// Accepts the colors emitted by the CloudSSH editor without evaluating stylesheet syntax.
    init?(css: String) {
        guard css.utf8.count <= 96 else { return nil }
        let value = css.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if value == "transparent" { self.init(0, alpha: 0); return }
        if value.hasPrefix("#") {
            let digits = value.dropFirst()
            let expanded = digits.count <= 4 ? digits.map { String(repeating: $0, count: 2) }.joined() : String(digits)
            guard [6, 8].contains(expanded.utf8.count), expanded.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }),
                  let number = UInt32(expanded, radix: 16) else { return nil }
            self.init(expanded.count == 8 ? number >> 8 : number,
                      alpha: expanded.count == 8 ? UInt8(truncatingIfNeeded: number) : 255)
            return
        }
        guard value.hasSuffix(")"), let open = value.firstIndex(of: "(") else { return nil }
        let function = value[..<open]
        let fields = value[value.index(after: open)..<value.index(before: value.endIndex)]
            .split { $0.isWhitespace || $0 == "," || $0 == "/" }
        guard fields.count == 3 || fields.count == 4 else { return nil }
        let alpha = fields.count == 4 ? Self.component(fields[3], scale: 1) : 1
        guard let alpha else { return nil }
        let rgb: [Double]
        switch function {
        case "rgb", "rgba":
            let components = fields.prefix(3).compactMap { Self.component($0, scale: 255) }
            guard components.count == 3 else { return nil }
            rgb = components
        case "hsl", "hsla":
            guard let hue = Self.hue(fields[0]), fields[1].hasSuffix("%"), fields[2].hasSuffix("%"),
                  let saturation = Self.component(fields[1], scale: 100),
                  let lightness = Self.component(fields[2], scale: 100) else { return nil }
            let chroma = saturation * min(lightness, 1 - lightness)
            rgb = [0.0, 8.0, 4.0].map { offset in
                let segment = (offset + hue * 12).truncatingRemainder(dividingBy: 12)
                return lightness - chroma * max(-1, min(segment - 3, 9 - segment, 1))
            }
        default: return nil
        }
        self.init(red: Self.channel(rgb[0]), green: Self.channel(rgb[1]), blue: Self.channel(rgb[2]), alpha: Self.channel(alpha))
    }

    private static func component(_ field: Substring, scale: Double) -> Double? {
        let percent = field.hasSuffix("%")
        guard let value = Double(percent ? field.dropLast() : field), value.isFinite else { return nil }
        return min(max(value / (percent ? 100 : scale), 0), 1)
    }

    private static func hue(_ field: Substring) -> Double? {
        let degrees: Double
        if field.hasSuffix("deg"), let value = Double(field.dropLast(3)) { degrees = value }
        else if field.hasSuffix("rad"), let value = Double(field.dropLast(3)) { degrees = value / .pi * 180 }
        else if field.hasSuffix("turn"), let value = Double(field.dropLast(4)) { degrees = value * 360 }
        else if let value = Double(field) { degrees = value }
        else { return nil }
        guard degrees.isFinite else { return nil }
        return (degrees.truncatingRemainder(dividingBy: 360) + 360).truncatingRemainder(dividingBy: 360) / 360
    }

    private static func channel(_ value: Double) -> UInt8 { UInt8((min(max(value, 0), 1) * 255).rounded()) }

    fileprivate var cssValue: String {
        let rgb = String(format: "#%02x%02x%02x", Int(red), Int(green), Int(blue))
        return alpha == 255 ? rgb : rgb + String(format: "%02x", Int(alpha))
    }
}

public struct TerminalPalette: Codable, Equatable, Sendable {
    public let background, foreground, cursor, cursorAccent, selectionBackground, selectionForeground: TerminalThemeColor
    public let ansi: [TerminalThemeColor]

    private static let ansiNames = ["black", "red", "green", "yellow", "blue", "magenta", "cyan", "white",
                                    "brightBlack", "brightRed", "brightGreen", "brightYellow", "brightBlue",
                                    "brightMagenta", "brightCyan", "brightWhite"]

    fileprivate init(background: UInt32, foreground: UInt32, cursor: UInt32, cursorAccent: UInt32,
                     selectionBackground: UInt32, selectionForeground: UInt32? = nil, ansi: [UInt32]) {
        self.background = TerminalThemeColor(background)
        self.foreground = TerminalThemeColor(foreground)
        self.cursor = TerminalThemeColor(cursor)
        self.cursorAccent = TerminalThemeColor(cursorAccent)
        self.selectionBackground = TerminalThemeColor(selectionBackground)
        self.selectionForeground = TerminalThemeColor(selectionForeground ?? foreground)
        self.ansi = ansi.map { TerminalThemeColor($0) }
    }

    fileprivate init(base: Self, overrides: [String: String]) {
        func color(_ name: String, fallback: TerminalThemeColor) -> TerminalThemeColor {
            overrides[name].flatMap(TerminalThemeColor.init(css:)) ?? fallback
        }
        let resolvedBackground = color("background", fallback: base.background).over(base.background)
        background = resolvedBackground
        foreground = color("foreground", fallback: base.foreground).over(background)
        cursor = color("cursor", fallback: base.cursor).over(background)
        cursorAccent = color("cursorAccent", fallback: base.cursorAccent).over(cursor)
        selectionBackground = color("selectionBackground", fallback: base.selectionBackground)
        let selectionFallback = base.selectionForeground == base.foreground ? foreground : base.selectionForeground
        selectionForeground = color("selectionForeground", fallback: selectionFallback).over(selectionBackground.over(background))
        ansi = zip(Self.ansiNames, base.ansi).map { name, fallback in color(name, fallback: fallback).over(resolvedBackground) }
    }

    fileprivate var terminalWire: [String: String] {
        var values = ["background": background.cssValue, "foreground": foreground.cssValue, "cursor": cursor.cssValue,
                      "cursorAccent": cursorAccent.cssValue, "selectionBackground": selectionBackground.cssValue,
                      "selectionForeground": selectionForeground.cssValue]
        for (name, color) in zip(Self.ansiNames, ansi) { values[name] = color.cssValue }
        return values
    }
}

public enum TerminalBuiltinTheme: String, CaseIterable, Codable, Identifiable, Sendable {
    case standardDark = "standard-dark"
    case standardLight = "standard-light"
    case cyberpunk
    case liquidGlass = "liquid-glass"

    public var id: Self { self }

    // CloudSSH frontend/src/theme.ts, with xterm's default ANSI palette for Cyberpunk.
    public var palette: TerminalPalette {
        switch self {
        case .standardDark:
            TerminalPalette(background: 0x0b0e14, foreground: 0xd6deeb, cursor: 0x58a6ff, cursorAccent: 0x0b0e14,
                            selectionBackground: 0x264f78,
                            ansi: [0x0d1117, 0xff7b72, 0x3fb950, 0xd29922, 0x58a6ff, 0xbc8cff, 0x39c5cf, 0xb1bac4,
                                   0x6e7681, 0xffa198, 0x56d364, 0xe3b341, 0x79c0ff, 0xd2a8ff, 0x56d4dd, 0xf0f6fc])
        case .standardLight:
            TerminalPalette(background: 0xffffff, foreground: 0x24292f, cursor: 0x0969da, cursorAccent: 0xffffff,
                            selectionBackground: 0xb6d7ff, selectionForeground: 0x1f2328,
                            ansi: [0x24292f, 0xcf222e, 0x1a7f37, 0x9a6700, 0x0969da, 0x8250df, 0x1b7c83, 0x6e7781,
                                   0x57606a, 0xa40e26, 0x116329, 0x7d4e00, 0x0550ae, 0x6639ba, 0x0a6c74, 0x1f2328])
        case .cyberpunk:
            TerminalPalette(background: 0x0a0a0a, foreground: 0x4af626, cursor: 0x14d1ff, cursorAccent: 0x0a0a0a,
                            selectionBackground: 0x273747,
                            ansi: [0x2e3436, 0xcc0000, 0x4e9a06, 0xc4a000, 0x3465a4, 0x75507b, 0x06989a, 0xd3d7cf,
                                   0x555753, 0xef2929, 0x8ae234, 0xfce94f, 0x729fcf, 0xad7fa8, 0x34e2e2, 0xeeeeec])
        case .liquidGlass:
            TerminalPalette(background: 0xfbfbfd, foreground: 0x1d1d1f, cursor: 0x0071e3, cursorAccent: 0xffffff,
                            selectionBackground: 0xb3d7ff,
                            ansi: [0x1d1d1f, 0xff3b30, 0x34c759, 0xff9500, 0x0071e3, 0xaf52de, 0x55bef0, 0x8e8e93,
                                   0x636366, 0xff453a, 0x30d158, 0xffd60a, 0x409cff, 0xbf5af2, 0x64d2ff, 0x1d1d1f])
        }
    }
}

public enum TerminalThemeError: Error, Equatable, Sendable { case invalidFile, fileTooLarge, libraryFull }

public struct TerminalCustomTheme: Codable, Equatable, Identifiable, Sendable {
    public static let maximumFileBytes = 64 * 1024
    public let id: UUID
    public let name: String?
    public let palette: TerminalPalette

    public static func decodeFile(_ data: Data) throws -> Self {
        guard data.count <= maximumFileBytes else { throw TerminalThemeError.fileTooLarge }
        guard let document = try? JSONDecoder().decode(Document.self, from: data) else { throw TerminalThemeError.invalidFile }
        return try Self(document)
    }

    fileprivate init(_ document: Document, activeName: String? = nil) throws {
        let terminal = document.terminal ?? [:]
        guard document.schemaVersion == 4, !terminal.isEmpty || document.baseTheme != nil || document.colorScheme != nil else {
            throw TerminalThemeError.invalidFile
        }
        let base = document.builtin ?? (document.isLight ? .standardLight : .cyberpunk)
        id = UUID()
        name = [activeName, document.name].compactMap(Self.cleanName).first
        palette = TerminalPalette(base: base.palette, overrides: terminal)
    }

    private static func cleanName(_ value: String?) -> String? {
        guard let value else { return nil }
        let visible = String(value.unicodeScalars.filter { !CharacterSet.controlCharacters.contains($0) })
        let trimmed = visible.trimmingCharacters(in: .whitespacesAndNewlines)
        var result = ""
        var count = 0
        for character in trimmed {
            count += character.utf16.count
            if count > 80 { break }
            result.append(character)
        }
        let name = result.trimmingCharacters(in: .whitespacesAndNewlines)
        return name.isEmpty ? nil : name
    }

    fileprivate struct Document: Decodable {
        let schemaVersion: Int
        let name, baseTheme, colorScheme: String?
        let terminal, ui: [String: String]?

        var builtin: TerminalBuiltinTheme? {
            guard let baseTheme else { return nil }
            switch baseTheme {
            case "apple", "glass": return .liquidGlass
            case "gruvbox": return .standardDark
            case "crt": return .cyberpunk
            default: return TerminalBuiltinTheme(rawValue: baseTheme)
            }
        }

        var isLight: Bool {
            if colorScheme == "light" || colorScheme == "dark" { return colorScheme == "light" }
            guard let fill = ui?["--bg"] ?? terminal?["background"], fill.utf8.count == 7,
                  fill.hasPrefix("#"), let color = TerminalThemeColor(css: fill) else { return false }
            let channels = [color.red, color.green, color.blue].map { byte in
                let value = Double(byte) / 255
                return value <= 0.04045 ? value / 12.92 : pow((value + 0.055) / 1.055, 2.4)
            }
            return channels[0] * 0.2126 + channels[1] * 0.7152 + channels[2] * 0.0722 > 0.5
        }
    }
}

public struct TerminalThemeLibrary: Codable, Sendable {
    public static let preferenceKey = "CloudSSH.Terminal.ThemeLibrary"
    public static let maximumImports = 20
    public private(set) var builtin: TerminalBuiltinTheme = .standardDark
    public private(set) var selectedImport: UUID?
    public private(set) var imports: [TerminalCustomTheme] = []

    public var palette: TerminalPalette { imports.first { $0.id == selectedImport }?.palette ?? builtin.palette }
    public var mobilePreset: TerminalBuiltinTheme { builtin == .cyberpunk ? .cyberpunk : .standardDark }

    public static func restore(_ data: Data) -> Self {
        guard data.count <= TerminalCustomTheme.maximumFileBytes,
              var library = try? JSONDecoder().decode(Self.self, from: data),
              library.imports.count <= maximumImports,
              Set(library.imports.map(\.id)).count == library.imports.count,
              library.imports.allSatisfy({ $0.palette.ansi.count == 16 }) else { return Self() }
        if !library.imports.contains(where: { $0.id == library.selectedImport }) { library.selectedImport = nil }
        return library
    }

    public mutating func select(_ theme: TerminalBuiltinTheme) {
        builtin = theme
        selectedImport = nil
    }

    public mutating func selectImport(_ id: UUID) {
        if imports.contains(where: { $0.id == id }) { selectedImport = id }
    }

    public mutating func add(_ theme: TerminalCustomTheme) throws {
        guard !imports.contains(where: { $0.id == theme.id }) else { return }
        guard imports.count < Self.maximumImports else { throw TerminalThemeError.libraryFull }
        imports.append(theme)
    }

    public mutating func delete(_ id: UUID) {
        imports.removeAll { $0.id == id }
        if selectedImport == id { selectedImport = nil }
    }

    public func encoded() throws -> Data { try JSONEncoder().encode(self) }
}

public extension CloudMobileAPI {
    func terminalTheme(device: MobileDeviceIdentity) async throws -> TerminalCustomTheme? {
        try await terminalThemeLibrary(device: device).active?.theme
    }

    func terminalThemeLibrary(device: MobileDeviceIdentity) async throws -> CloudTerminalThemeLibrary {
        let response: CloudTerminalTheme = try await request("data/theme", method: "GET", device: device,
                                                             body: nil, limit: 256 * 1024)
        let entries = response.themes
        guard entries.count <= TerminalThemeLibrary.maximumImports, Set(entries.map(\.id)).count == entries.count,
              entries.allSatisfy({ !$0.id.isEmpty && $0.id.utf16.count <= 64 }),
              response.revision.map({ MobileBase64.decode($0, length: 32) != nil }) ?? true,
              response.activeId.map({ id in entries.contains { $0.id == id } }) ?? entries.isEmpty else {
            throw MobileCloudError.invalidResponse
        }
        do {
            return try CloudTerminalThemeLibrary(revision: response.revision, activeID: response.activeId,
                entries: entries.map { entry in
                    CloudTerminalThemeLibrary.Entry(id: entry.id, theme: try TerminalCustomTheme(entry.data, activeName: entry.name))
                })
        }
        catch { throw MobileCloudError.invalidResponse }
    }

    func editTerminalTheme(device: MobileDeviceIdentity, edit: CloudTerminalThemeEdit) async throws {
        guard MobileBase64.decode(edit.revision, length: 32) != nil else { throw MobileCloudError.invalidResponse }
        let body = try JSONEncoder().encode(edit.wire)
        let result: CloudTerminalThemeRevision = try await request("data/theme", method: "PUT", device: device, body: body, limit: 4096)
        guard MobileBase64.decode(result.revision, length: 32) != nil else { throw MobileCloudError.invalidResponse }
    }
}

public struct CloudTerminalThemeLibrary: Sendable {
    public struct Entry: Identifiable, Sendable {
        public let id: String
        public let theme: TerminalCustomTheme
    }

    public let revision: String?
    public let activeID: String?
    public let entries: [Entry]
    public var active: Entry? { entries.first { $0.id == activeID } }
}

public struct CloudTerminalThemeEdit: Sendable {
    public enum Operation: Sendable {
        case create(theme: TerminalCustomTheme, name: String)
        case replace(id: String, theme: TerminalCustomTheme, name: String)
        case select(id: String)
        case delete(id: String)
    }

    public let revision: String
    public let operation: Operation

    public init(revision: String, operation: Operation) {
        self.revision = revision
        self.operation = operation
    }

    fileprivate var wire: Wire {
        switch operation {
        case .create(let theme, let name):
            Wire(revision: revision, action: "create", id: UUID().uuidString.lowercased(), name: name, terminal: theme.palette.terminalWire)
        case .replace(let id, let theme, let name):
            Wire(revision: revision, action: "replace", id: id, name: name, terminal: theme.palette.terminalWire)
        case .select(let id): Wire(revision: revision, action: "select", id: id, name: nil, terminal: nil)
        case .delete(let id): Wire(revision: revision, action: "delete", id: id, name: nil, terminal: nil)
        }
    }

    fileprivate struct Wire: Encodable {
        let revision, action, id: String
        let name: String?
        let terminal: [String: String]?
    }
}

private struct CloudTerminalTheme: Decodable {
    struct Item: Decodable {
        let id, name: String
        let data: TerminalCustomTheme.Document
    }
    let themes: [Item]
    let activeId, revision: String?
}

private struct CloudTerminalThemeRevision: Decodable { let revision: String }
