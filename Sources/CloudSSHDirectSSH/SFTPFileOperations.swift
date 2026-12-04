import NIOCore

extension DirectSFTPClient {
    public static let maximumDeletionRoots = 64

    public func createDirectory(_ path: SFTPPath) async throws {
        try await operation {
            let target = try await resolveEntry(path)
            try await requireAbsent(target)
            try await pathCommand(.mkdir, target, additionalFields: { $0.writeInteger(UInt32(0)) })
        }
    }

    public func createFile(_ path: SFTPPath) async throws {
        try await operation {
            let target = try await resolveEntry(path)
            try await requireAbsent(target)
            let handle = try await openFile(target, flags: [.write, .create, .exclusive])
            try await withHandle(handle) { _ in }
        }
    }

    public func rename(_ path: SFTPPath, to name: String) async throws {
        try await operation {
            let source = try await resolveEntry(path)
            guard let parent = source.parent else { throw DirectSFTPError.invalidPath }
            let destination = try parent.child(name)
            guard source != destination else { return }
            try await requireAbsent(destination)
            // SFTP v3 RENAME must fail if the new path exists.
            try await pathCommand(.rename, source, additionalFields: { $0.writeSFTPText(destination.value) })
        }
    }

    /// Delete an explicitly selected set. An unresolved link is removed as a link.
    /// The whole bounded tree is listed successfully before the first mutation.
    public func remove(_ paths: [SFTPPath], recursively: Bool = false) async throws {
        try await remove(paths.map { ($0, nil) }, recursively: recursively)
    }

    /// Use listing metadata to detect a selected entry that changed before deletion began.
    public func remove(_ entries: [SFTPDirectoryEntry], recursively: Bool = false) async throws {
        try await remove(entries.map { ($0.path, $0.info) }, recursively: recursively)
    }

    private func remove(_ targets: [(SFTPPath, SFTPFileInfo?)], recursively: Bool) async throws {
        try await operation {
            guard targets.count <= Self.maximumDeletionRoots else { throw DirectSFTPError.deletionLimit }
            let budget = SFTPDeletionBudget()
            var plan: [SFTPDirectoryEntry] = []
            var visited = Set<SFTPPath>()
            for (path, previousInfo) in targets {
                try budget.takeRequest()
                let target = try await resolveEntry(path)
                try await planDeletion(target, expected: previousInfo, recursively: recursively, depth: 0, budget: budget,
                                       visited: &visited, plan: &plan)
            }
            try budget.reserveRequests(3 * plan.count)
            for entry in plan {
                try budget.checkDeadline()
                let target = entry.path
                guard try await resolveEntry(target) == target else { throw DirectSFTPError.fileChanged }
                let current = try await readInfo(for: target, followLinks: false)
                guard current.kind == entry.info.kind else { throw DirectSFTPError.fileChanged }
                if current.kind == .directory { try await pathCommand(.rmdir, target) }
                else {
                    try Self.checkUnchanged(entry.info, current)
                    try await pathCommand(.remove, target)
                }
            }
        }
    }

    private func planDeletion(
        _ path: SFTPPath, expected: SFTPFileInfo?, recursively: Bool, depth: Int, budget: SFTPDeletionBudget,
        visited: inout Set<SFTPPath>, plan: inout [SFTPDirectoryEntry]
    ) async throws {
        guard !visited.contains(path) else { return }
        try budget.addEntry(path, depth: depth)
        visited.insert(path)
        try budget.takeRequest()
        let info = try await readInfo(for: path, followLinks: false)
        if let expected { try Self.checkUnchanged(expected, info) }
        if info.kind == .directory && recursively {
            try budget.takeRequest()
            guard try await resolvePath(path.value) == path else { throw DirectSFTPError.fileChanged }
            let listing = try await readDirectory(path) { try budget.takeRequest() }
            guard !listing.truncated else { throw DirectSFTPError.deletionLimit }
            for entry in listing.entries {
                try budget.takeRequest()
                guard try await resolveEntry(entry.path) == entry.path else { throw DirectSFTPError.fileChanged }
                try await planDeletion(entry.path, expected: entry.info, recursively: true, depth: depth + 1, budget: budget,
                                       visited: &visited, plan: &plan)
            }
        }
        plan.append(.init(path: path, info: info))
    }

    func pathCommand(
        _ message: SFTPMessage, _ path: SFTPPath, additionalFields: (inout ByteBuffer) -> Void = { _ in }
    ) async throws {
        var fields = ByteBuffer()
        fields.writeSFTPText(path.value)
        additionalFields(&fields)
        var reply = try await transfer.exchange(message, fields: fields)
        try reply.requireOK()
    }
}

private final class SFTPDeletionBudget {
    private let deadline = ContinuousClock.now + .seconds(120)
    private var requests = 0
    private var entries = 0
    private var bytes = 0

    func checkDeadline() throws {
        guard ContinuousClock.now < deadline else { throw DirectSFTPError.timedOut }
    }

    func takeRequest() throws { try reserveRequests(1) }

    func reserveRequests(_ count: Int) throws {
        try checkDeadline()
        requests += count
        guard requests <= 28_000 else { throw DirectSFTPError.deletionLimit }
    }

    func addEntry(_ path: SFTPPath, depth: Int) throws {
        entries += 1
        bytes += path.value.utf8.count + 128
        guard depth < 32, entries <= 4_000, bytes <= 4 * 1024 * 1024 else {
            throw DirectSFTPError.deletionLimit
        }
    }
}
