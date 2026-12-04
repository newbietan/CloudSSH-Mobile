import Foundation

public struct CommandSnippet: Codable, Equatable, Identifiable, Sendable {
    public let id: UUID
    public let name: String
    public let command: String
    public let category: String?

    public init(id: UUID = UUID(), name: String, command: String, category: String?) throws {
        let name = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let category = category?.trimmingCharacters(in: .whitespacesAndNewlines)
        guard (1...50).contains(name.utf16.count), (category?.utf16.count ?? 0) <= 50,
              (1...2000).contains(command.utf16.count),
              !command.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw LocalProfileError.invalidConfiguration
        }
        self.id = id
        self.name = name
        self.command = command
        self.category = category?.isEmpty == false ? category : nil
    }

    public init(from decoder: any Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        try self.init(id: values.decode(UUID.self, forKey: .id), name: values.decode(String.self, forKey: .name),
                      command: values.decode(String.self, forKey: .command),
                      category: values.decodeIfPresent(String.self, forKey: .category))
    }
}

public struct SnippetTemplate: Sendable {
    private static var placeholder: Regex<(Substring, Substring)> { /\{\{\s*([^}]+?)\s*\}\}/ }
    public let command: String

    public init(_ command: String) { self.command = command }

    public var variables: [String] {
        var seen = Set<String>()
        return command.matches(of: Self.placeholder).compactMap { match in
            let name = match.1.trimmingCharacters(in: .whitespacesAndNewlines)
            return !name.isEmpty && seen.insert(name).inserted ? name : nil
        }
    }

    public func resolved(with values: [String: String]) -> String {
        var result = ""
        var end = command.startIndex
        for match in command.matches(of: Self.placeholder) {
            result += command[end..<match.range.lowerBound]
            let name = match.1.trimmingCharacters(in: .whitespacesAndNewlines)
            result += values[name] ?? String(command[match.range])
            end = match.range.upperBound
        }
        result += command[end...]
        return result
    }

    /// Pasted controls could submit input or make a terminal interpret escaped keystrokes.
    public static func canSend(_ text: String, execute: Bool) -> Bool {
        guard !text.isEmpty, text.utf8.count <= 16 * 1024 else { return false }
        return text.unicodeScalars.allSatisfy { scalar in
            (execute && scalar == "\n") || !CharacterSet.controlCharacters.contains(scalar)
        }
    }
}
