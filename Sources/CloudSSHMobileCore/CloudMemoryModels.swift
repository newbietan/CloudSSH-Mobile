import Foundation

public struct CloudServerWorkLog: Decodable, Identifiable, Sendable {
    public let id: Int
    public let title, summary: String?
    public let createdAt, updatedAt: Int64

    private enum CodingKeys: String, CodingKey {
        case id, title, summary
        case createdAt = "created_at", updatedAt = "updated_at"
    }
}

public struct CloudServerKnowledge: Decodable, Identifiable, Sendable {
    public enum Category: String, Codable, Sendable, CaseIterable {
        case note, config, rule, credential
    }

    public let id: Int
    public let category: Category
    public let key, value: String?
    public let createdAt, updatedAt: Int64

    public var isHidden: Bool { value == nil }

    private enum CodingKeys: String, CodingKey {
        case id, category, key, value
        case createdAt = "created_at", updatedAt = "updated_at"
    }
}

public struct CloudServerMemoryPage: Decodable, Sendable {
    public static let pageSize = 20
    public static let maximumKnowledge = 500
    public static let maximumLogTitle = 64
    public static let maximumLogSummary = 300
    public static let maximumKnowledgeKey = 64
    public static let maximumKnowledgeValue = 16_384
    fileprivate static let maximumRevision = 9_007_199_254_740_991

    private let format: String
    public let revision: Int
    public let workLogs: [CloudServerWorkLog]
    public let knowledge: [CloudServerKnowledge]
    public let nextOffset: Int?

    package func validated(offset: Int, expectedRevision: Int?) throws -> Self {
        guard format == "mobile-v1", (0...Self.maximumRevision).contains(revision),
              expectedRevision.map({ $0 == revision }) ?? true,
              workLogs.count <= 10, offset == 0 || workLogs.isEmpty,
              !workLogs.contains(where: { $0.id <= 0 || $0.createdAt < 0 || $0.updatedAt < $0.createdAt }),
              Set(workLogs.map(\.id)).count == workLogs.count,
              knowledge.count <= Self.pageSize, Set(knowledge.map(\.id)).count == knowledge.count,
              knowledge.allSatisfy({ row in
                  row.id > 0 && row.createdAt >= 0 && row.updatedAt >= 0 &&
                      (row.category != .credential || row.isHidden) &&
                      (row.key.map({ $0.unicodeScalars.count <= Self.maximumKnowledgeKey }) ?? true) &&
                      (row.value.map({ $0.unicodeScalars.count <= Self.maximumKnowledgeValue }) ?? true)
              }),
              nextOffset.map({ $0 == offset + Self.pageSize && $0 < Self.maximumKnowledge && knowledge.count == Self.pageSize }) ?? true else {
            throw MobileCloudError.invalidResponse
        }
        return self
    }
}

public struct CloudMemoryEdit: Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    public enum Operation: Sendable {
        case createWorkLog(title: String, summary: String)
        case editWorkLog(id: Int, title: String, summary: String)
        case deleteWorkLog(id: Int)
        case createKnowledge(category: CloudServerKnowledge.Category, key: String, value: String)
        case editKnowledge(id: Int, category: CloudServerKnowledge.Category, value: String)
        case deleteKnowledge(id: Int)
    }

    public let revision: Int
    private let operation: Operation

    public init(revision: Int, operation: Operation) {
        self.revision = revision
        self.operation = operation
    }

    public var description: String { "CloudMemoryEdit(<redacted>)" }
    public var debugDescription: String { description }

    fileprivate var body: Wire {
        switch operation {
        case .createWorkLog(let title, let summary):
            Wire(revision: revision, action: "create_work_log", title: title, summary: summary)
        case .editWorkLog(let id, let title, let summary):
            Wire(revision: revision, action: "edit_work_log", id: id, title: title, summary: summary)
        case .deleteWorkLog(let id):
            Wire(revision: revision, action: "delete_work_log", id: id)
        case .createKnowledge(let category, let key, let value):
            Wire(revision: revision, action: "create_knowledge", key: key, category: category, value: value)
        case .editKnowledge(let id, let category, let value):
            Wire(revision: revision, action: "edit_knowledge", id: id, category: category, value: value)
        case .deleteKnowledge(let id):
            Wire(revision: revision, action: "delete_knowledge", id: id)
        }
    }

    fileprivate struct Wire: Encodable {
        let revision: Int
        let action: String
        var id: Int? = nil
        var title: String? = nil
        var summary: String? = nil
        var key: String? = nil
        var category: CloudServerKnowledge.Category? = nil
        var value: String? = nil
    }
}

public extension CloudMobileAPI {
    func serverMemory(device: MobileDeviceIdentity, server: CloudServer,
                      offset: Int = 0, revision: Int? = nil) async throws -> CloudServerMemoryPage {
        guard server.id > 0, (0..<CloudServerMemoryPage.maximumKnowledge).contains(offset),
              offset % CloudServerMemoryPage.pageSize == 0, (offset == 0) == (revision == nil),
              revision.map({ (0...CloudServerMemoryPage.maximumRevision).contains($0) }) ?? true else {
            throw MobileCloudError.invalidResponse
        }
        // Older workers reject the view parameter. The unqualified legacy route may include decrypted credentials.
        let query = "?view=mobile" + (revision.map { "&offset=\(offset)&revision=\($0)" } ?? "")
        let page: CloudServerMemoryPage = try await request("data/servers/\(server.id)/memory" + query, method: "GET",
                                                            device: device, body: nil, limit: 3 * 1024 * 1024)
        return try page.validated(offset: offset, expectedRevision: revision)
    }

    func editServerMemory(device: MobileDeviceIdentity, server: CloudServer, edit: CloudMemoryEdit) async throws {
        guard server.id > 0, (0..<CloudServerMemoryPage.maximumRevision).contains(edit.revision) else {
            throw MobileCloudError.invalidResponse
        }
        let body = try JSONEncoder().encode(edit.body)
        guard body.count <= 128 * 1024 else { throw MobileCloudError.invalidResponse }
        let receipt: CloudMemoryReceipt = try await request("data/servers/\(server.id)/memory", method: "PUT",
                                                           device: device, body: body, limit: 4096)
        guard receipt.revision == edit.revision + 1 else { throw MobileCloudError.invalidResponse }
    }
}

private struct CloudMemoryReceipt: Decodable { let revision: Int }
