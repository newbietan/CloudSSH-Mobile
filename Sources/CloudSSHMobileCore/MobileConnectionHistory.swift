import Foundation

extension CloudMobileAPI {
    public static let sshDirectoryQueryLimit = 64

    public func searchSSHDirectory(device: MobileDeviceIdentity, query: String, recent: Bool,
                                   after: String? = nil) async throws -> CloudServerPage {
        let unreserved = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
        guard query.utf8.count <= Self.sshDirectoryQueryLimit,
              let queryValue = query.addingPercentEncoding(withAllowedCharacters: unreserved) else {
            throw MobileCloudError.invalidResponse
        }
        let recentCursor = after.flatMap(CloudSSHConnectionHistory.Cursor.init)
        if let after {
            if recent {
                guard recentCursor != nil else { throw MobileCloudError.invalidResponse }
            } else {
                guard let id = Int(after), (1...9_007_199_254_740_991).contains(id), after == String(id) else {
                    throw MobileCloudError.invalidResponse
                }
            }
        }
        var target = recent ? "servers?order=recent" : "servers?order=name"
        if !queryValue.isEmpty { target += "&q=" + queryValue }
        if let after { target += "&after=" + after }
        let page: CloudServerPage = try await request(target, method: "GET", device: device, body: nil, limit: 128 * 1024)
        if recent {
            guard page.validRecentPage(after: recentCursor) else { throw MobileCloudError.invalidResponse }
        } else {
            guard page.validDirectoryRows, page.nextRecentCursor == nil,
                  page.servers.allSatisfy({ String($0.id) != after }),
                  page.nextCursor.map({ page.servers.count == 40 && $0 == page.servers.last?.id }) ?? true else {
                throw MobileCloudError.invalidResponse
            }
        }
        return page
    }

    public func recentSSHDirectory(device: MobileDeviceIdentity, after: String? = nil) async throws -> CloudServerPage {
        let cursor = after.flatMap(CloudSSHConnectionHistory.Cursor.init)
        guard after == nil || cursor != nil else { throw MobileCloudError.invalidResponse }
        let page: CloudServerPage = try await request("servers?order=recent" + (after.map { "&after=\($0)" } ?? ""),
                                                     method: "GET", device: device, body: nil, limit: 128 * 1024)
        guard page.validRecentPage(after: cursor) else { throw MobileCloudError.invalidResponse }
        return page
    }

    public func recordSSHConnection(device: MobileDeviceIdentity, server: CloudServer) async throws {
        guard server.id > 0, server.connectionStatus == .ready, MobileBase64.decode(server.revision, length: 32) != nil else {
            throw MobileCloudError.invalidResponse
        }
        try await recordConnection(device: device, path: "servers/\(server.id)/connected", revision: server.revision)
    }

    public func recordWindowsConnection(device: MobileDeviceIdentity, server: CloudWindowsServer) async throws {
        guard MobileWindowsProfileContract.validID(server.id), server.supportsNativeConnection,
              server.verifiedFingerprint != nil, server.hasLogin, (1...9_007_199_254_740_991).contains(server.revision) else {
            throw MobileCloudError.invalidResponse
        }
        try await recordConnection(device: device, path: "rdp/\(server.id)/connected", revision: server.revision)
    }

    private func recordConnection<Revision: Encodable>(device: MobileDeviceIdentity, path: String, revision: Revision) async throws {
        let body = try JSONEncoder().encode(ConnectionRevision(revision: revision))
        let reply: RecordedConnection = try await request(path, method: "POST", device: device, body: body, limit: 4096)
        guard CloudSSHConnectionHistory.date(reply.lastConnectedAtMS) != nil else { throw MobileCloudError.invalidResponse }
    }

    private struct ConnectionRevision<Revision: Encodable>: Encodable { let revision: Revision }
    private struct RecordedConnection: Decodable { let lastConnectedAtMS: Int64 }
}

package enum CloudSSHConnectionHistory {
    static func date(_ milliseconds: Int64) -> Date? {
        guard (1...9_007_199_254_740_991).contains(milliseconds) else { return nil }
        return Date(timeIntervalSince1970: Double(milliseconds) / 1_000)
    }

    package struct Cursor: Comparable {
        let time: Int64
        let id: Int

        init(row: CloudServer) { time = row.lastConnectedAtMS ?? 0; id = row.id }

        package init?(_ input: String) {
            let fields = input.split(separator: ".", omittingEmptySubsequences: false)
            guard fields.count == 2, let time = Int64(fields[0]), let id = Int(fields[1]),
                  (0...9_007_199_254_740_991).contains(time), (1...9_007_199_254_740_991).contains(id),
                  input == "\(time).\(id)" else { return nil }
            self.time = time
            self.id = id
        }

        package static func < (lhs: Self, rhs: Self) -> Bool {
            (lhs.time, lhs.id) < (rhs.time, rhs.id)
        }
    }
}

extension CloudServerPage {
    var validDirectoryRows: Bool {
        servers.count <= 40 && Set(servers.map(\.id)).count == servers.count && servers.allSatisfy { row in
            (1...9_007_199_254_740_991).contains(row.id) && (1...65535).contains(row.port) &&
                (row.lastConnectedAtMS == nil || row.lastConnected != nil) &&
                MobileBase64.decode(row.revision, length: 32) != nil && MobileBase64.decode(row.editRevision, length: 32) != nil
        }
    }

    package func validRecentPage(after: CloudSSHConnectionHistory.Cursor?) -> Bool {
        guard validDirectoryRows, nextCursor == nil else { return false }
        let order = servers.map(CloudSSHConnectionHistory.Cursor.init(row:))
        var previous = after
        for entry in order {
            guard previous.map({ entry < $0 }) ?? true else { return false }
            previous = entry
        }
        if let nextRecentCursor {
            guard servers.count == 40, let cursor = CloudSSHConnectionHistory.Cursor(nextRecentCursor), cursor == order.last else {
                return false
            }
        }
        return true
    }
}
