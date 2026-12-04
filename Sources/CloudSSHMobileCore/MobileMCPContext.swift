import Foundation

public struct MobileMCPContext: Decodable, Sendable {
    public let contextID: String
    public let expiresAt: Int64

    public var deadline: Date { Date(timeIntervalSince1970: Double(expiresAt) / 1_000) }

    public func toolArguments(serverID: Int) -> String {
        "{\"server_id\":\(serverID),\"context_id\":\"\(contextID)\"}"
    }

    fileprivate var valid: Bool {
        let prefix = "mobile:"
        guard contextID.count == prefix.count + 36, contextID.hasPrefix(prefix) else { return false }
        let id = String(contextID.dropFirst(prefix.count))
        guard UUID(uuidString: id)?.uuidString.lowercased() == id else { return false }
        let bytes = Array(id.utf8)
        return bytes[14] == 52 && [56, 57, 97, 98].contains(bytes[19]) && expiresAt > 0 && expiresAt <= 9_007_199_254_740_991
    }

    fileprivate func isActive(now: Date) -> Bool {
        valid && deadline > now && deadline.timeIntervalSince(now) <= 31 * 60
    }

    public static let outputLineLimit = 200
    public static let outputByteLimit = 16_000

    public static func boundedOutput(_ lines: [String]) -> String {
        guard let last = lines.lastIndex(where: { !$0.isEmpty }) else { return "" }
        let cleaned = lines[...last].suffix(outputLineLimit).joined(separator: "\n")
        let text = String(String.UnicodeScalarView(cleaned.unicodeScalars.filter {
            $0 == "\n" || $0 == "\t" || ($0.value >= 32 && !(127...159).contains($0.value))
        }))
        let bytes = text.utf8.suffix(outputByteLimit).drop(while: { $0 & 0xc0 == 0x80 })
        return String(decoding: bytes, as: UTF8.self)
    }
}

extension CloudMobileAPI {
    public func openMCPContext(device: MobileDeviceIdentity, serverID: Int) async throws -> MobileMCPContext {
        guard (1...9_007_199_254_740_991).contains(serverID) else { throw MobileCloudError.invalidResponse }
        let context: MobileMCPContext = try await request("data/mcp/context/\(serverID)", method: "POST", device: device,
                                                          body: nil, limit: 4096, requestTimeout: 5)
        guard context.isActive(now: Date()) else { throw MobileCloudError.invalidResponse }
        return context
    }

    public func updateMCPContext(device: MobileDeviceIdentity, serverID: Int, context: MobileMCPContext,
                                 output: String) async throws {
        guard (1...9_007_199_254_740_991).contains(serverID), context.isActive(now: Date()),
              output.utf8.count <= MobileMCPContext.outputByteLimit else {
            throw MobileCloudError.invalidResponse
        }
        let body = try JSONEncoder().encode(ContextOutput(output: output))
        let result: ContextDeadline = try await request("data/mcp/context/\(serverID)/\(context.contextID)",
                                                         method: "PUT", device: device, body: body, limit: 4096, requestTimeout: 5)
        guard result.expiresAt == context.expiresAt else { throw MobileCloudError.invalidResponse }
    }

    public func stopMCPContext(device: MobileDeviceIdentity, serverID: Int, context: MobileMCPContext) async throws {
        guard (1...9_007_199_254_740_991).contains(serverID), context.valid else { throw MobileCloudError.invalidResponse }
        let result: ContextDeadline = try await request("data/mcp/context/\(serverID)/\(context.contextID)",
                                                         method: "DELETE", device: device, body: nil, limit: 4096, requestTimeout: 5)
        guard result.expiresAt == 0 else { throw MobileCloudError.invalidResponse }
    }

    private struct ContextOutput: Encodable { let output: String }
    private struct ContextDeadline: Decodable { let expiresAt: Int64 }
}
