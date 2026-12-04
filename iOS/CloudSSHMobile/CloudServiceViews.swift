import CloudSSHMobileCore
import SwiftUI
import UIKit

enum CloudServiceText {
    static let mcp = key("mcp.title")
    static let shares = key("share.title")

    static func key(_ value: String) -> LocalizedStringResource {
        LocalizedStringResource(String.LocalizationValue(value), table: "CloudServices")
    }

    static func server(_ id: Int) -> LocalizedStringResource {
        LocalizedStringResource("Server #\(id)", table: "CloudServices")
    }
}

struct CloudMCPView: View {
    let session: MobileDeviceSession
    let servers: [CloudServer]
    let onUnauthorized: @MainActor () -> Void

    @Environment(\.scenePhase) private var phase
    @StateObject private var query = CloudServiceQuery<Snapshot>()
    @State private var rotateCandidate: UUID?
    @State private var actionID: UUID?
    @State private var operation: Task<Void, Never>?
    @State private var notice: LocalizedStringResource?
    @State private var editor: Editor?
    @State private var editedServerNames: [Int: String] = [:]

    private enum ManagementAction {
        case copy(UUID), rotate(UUID), initialize
        case grant(CloudServer, UUID, Set<CloudMCPConfiguration.Grant.Scope>, Set<CloudMCPConfiguration.Grant.Scope>)
        case access(String?, CloudMCPAccessCredentials)

        var failureKey: String {
            switch self {
            case .copy: "mcp.copyFailed"
            case .rotate: "mcp.rotationUnconfirmed"
            case .initialize, .grant, .access: "mcp.saveUnconfirmed"
            }
        }

        var reloadAfterFailure: Bool {
            if case .copy = self { return false }
            return true
        }
    }

    private enum Editor: Identifiable {
        case grants(CloudMCPConfiguration, UUID)
        case access(CloudMCPConfiguration)

        var id: String {
            switch self {
            case .grants: "grants"
            case .access: "access"
            }
        }
    }

    private struct Snapshot {
        let config: CloudMCPConfiguration
        let activity: [CloudMCPActivity]
    }

    var body: some View {
        List {
            if let notice { Text(notice).font(.footnote).foregroundStyle(.secondary) }
            if let current = query.value {
                Section {
                    if current.config.configured {
                        Label { Text(CloudServiceText.key("mcp.configured")) } icon: { Image(systemName: "checkmark.circle") }
                        if current.config.hasAccessCredentials {
                            Text(CloudServiceText.key("mcp.accessCredentials")).foregroundStyle(.secondary)
                        }
                    } else {
                        Text(CloudServiceText.key(current.config.legacy ? "mcp.legacy" : "mcp.notConfigured"))
                            .foregroundStyle(.secondary)
                    }
                    if let url = URL(string: session.instance.value) {
                        Link(destination: url) {
                            Label { Text(CloudServiceText.key("service.openWeb")) } icon: { Image(systemName: "safari") }
                        }
                    }
                }

                if current.config.canManage, let id = current.config.id {
                    Section {
                        Button { perform(.copy(id)) } label: {
                            Label(CloudServiceText.key("mcp.copyConfiguration"), systemImage: "doc.on.doc")
                        }
                        Button(role: .destructive) { rotateCandidate = id } label: {
                            Label(CloudServiceText.key("mcp.rotateKey"), systemImage: "arrow.triangle.2.circlepath")
                        }
                        if current.config.canEditGrants && session.identity.access != nil {
                            Button { editor = .access(current.config) } label: {
                                Label(CloudServiceText.key("mcp.editAccess"), systemImage: "lock.shield")
                            }
                        }
                    }
                    .disabled(actionID != nil)
                } else if current.config.canEditGrants {
                    Button {
                        if session.identity.access == nil { perform(.initialize) }
                        else { editor = .access(current.config) }
                    } label: { Label(CloudServiceText.key("mcp.initialize"), systemImage: "plus.circle") }
                        .disabled(actionID != nil)
                }
                if actionID != nil { ProgressView { Text(CloudServiceText.key("mcp.working")) } }

                if current.config.configured {
                    Section {
                        if current.config.canEditGrants, let id = current.config.id {
                            Button { editor = .grants(current.config, id) } label: {
                                Label(CloudServiceText.key("mcp.editGrants"), systemImage: "slider.horizontal.3")
                            }
                            .disabled(actionID != nil)
                        }
                        if current.config.grants.isEmpty {
                            Text(CloudServiceText.key("mcp.noGrants")).foregroundStyle(.secondary)
                        }
                        ForEach(current.config.grants) { grant in
                            VStack(alignment: .leading, spacing: 5) {
                                serverName(grant.serverId).font(.headline)
                                Text(grant.scopes.map { String(localized: CloudServiceText.key("mcp.scope.\($0.rawValue)")) }, format: .list(type: .and))
                                    .font(.subheadline).foregroundStyle(.secondary)
                            }
                        }
                    } header: { Text(CloudServiceText.key("mcp.permissions")) }
                }

                Section {
                    if current.activity.isEmpty {
                        Text(CloudServiceText.key("mcp.noActivity")).foregroundStyle(.secondary)
                    }
                    ForEach(current.activity) { activity in
                        VStack(alignment: .leading, spacing: 5) {
                            Text(verbatim: activity.tool).font(.headline)
                            serverName(activity.serverId).font(.subheadline)
                            if !activity.client.isEmpty {
                                Text(verbatim: activity.client).font(.subheadline).foregroundStyle(.secondary)
                            }
                            Text(CloudServiceText.key("mcp.status.\(activity.status.rawValue)")).font(.subheadline)
                            if let failure = activity.failureReason {
                                Text(verbatim: failure).font(.caption.monospaced()).foregroundStyle(.secondary)
                            }
                            activityDate(activity.startedAt)
                        }
                        .accessibilityElement(children: .combine)
                    }
                } header: { Text(CloudServiceText.key("mcp.activity")) }
            } else {
                CloudServiceNotice(error: query.error, retry: load)
            }
        }
        .navigationTitle(Text(CloudServiceText.mcp))
        .refreshable { await load() }
        .task(id: phase) { await load() }
        .confirmationDialog(Text(CloudServiceText.key("mcp.rotateKey")), isPresented: Binding(
            get: { rotateCandidate != nil }, set: { if !$0 { rotateCandidate = nil } }
        ), titleVisibility: .visible, presenting: rotateCandidate) { id in
            Button(role: .destructive) { perform(.rotate(id)) } label: { Text(CloudServiceText.key("mcp.rotateKey")) }
            Button("common.cancel", role: .cancel) { rotateCandidate = nil }
        } message: { _ in
            Text(CloudServiceText.key("mcp.rotatePrompt"))
        }
        .sheet(item: $editor) { active in
            switch active {
            case .grants(let config, let id):
                CloudMCPGrantPicker(session: session, configuration: config, onUnauthorized: onUnauthorized) { server, scopes in
                    editedServerNames[server.id] = server.name
                    editor = nil
                    perform(.grant(server, id, config.scopes(for: server.id), scopes))
                }
            case .access(let config):
                CloudMCPAccessEditor(configured: config.configured) { credentials in
                    editor = nil
                    perform(.access(config.settingsRevision, credentials))
                }
            }
        }
        .onChange(of: phase) { _, phase in if phase != .active { cancelAction() } }
        .onDisappear(perform: cancelAction)
    }

    private func serverName(_ id: Int) -> Text {
        if let name = servers.first(where: { $0.id == id })?.name ?? editedServerNames[id] { return Text(verbatim: name) }
        return Text(CloudServiceText.server(id))
    }

    private func load() async {
        guard phase == .active else { query.clear(); return }
        let api = CloudMobileAPI(instance: session.instance)
        await query.load(onUnauthorized: onUnauthorized) {
            async let config = api.mcpConfiguration(device: session.identity)
            async let activity = api.mcpActivity(device: session.identity)
            return try await Snapshot(config: config, activity: activity)
        }
    }

    private func perform(_ action: ManagementAction) {
        guard phase == .active, actionID == nil else { return }
        let id = UUID()
        let api = CloudMobileAPI(instance: session.instance)
        actionID = id
        notice = nil
        operation = Task { @MainActor in
            defer {
                if actionID == id { actionID = nil; operation = nil }
            }
            do {
                switch action {
                case .copy(let expectedID):
                    let config = try await api.mcpClientConfiguration(device: session.identity, expectedID: expectedID)
                    guard actionID == id, !Task.isCancelled else { return }
                    let text = try config.clipboardText()
                    UIPasteboard.general.setItems([["public.utf8-plain-text": text]], options: [
                        .localOnly: true, .expirationDate: Date.now.addingTimeInterval(300),
                    ])
                    notice = CloudServiceText.key("mcp.configurationCopied")
                case .rotate(let expectedID):
                    try await api.rotateMCPKey(device: session.identity, expectedID: expectedID)
                    guard actionID == id, !Task.isCancelled else { return }
                    notice = CloudServiceText.key("mcp.keyRotated")
                    await load()
                case .initialize:
                    try await api.createMCPConfiguration(device: session.identity)
                    guard actionID == id, !Task.isCancelled else { return }
                    notice = CloudServiceText.key("mcp.configured")
                    await load()
                case .grant(let server, let expectedID, let expected, let scopes):
                    try await api.updateMCPGrant(device: session.identity, serverID: server.id, expectedID: expectedID,
                                                 expected: expected, scopes: scopes)
                    guard actionID == id, !Task.isCancelled else { return }
                    notice = CloudServiceText.key("mcp.permissionsSaved")
                    await load()
                case .access(let revision, let credentials):
                    if let revision {
                        try await api.updateMCPAccess(device: session.identity, expectedRevision: revision, access: credentials)
                    } else {
                        try await api.createMCPConfiguration(device: session.identity, access: credentials)
                    }
                    guard actionID == id, !Task.isCancelled else { return }
                    notice = CloudServiceText.key("mcp.accessSaved")
                    await load()
                }
            } catch {
                guard actionID == id, !Task.isCancelled else { return }
                switch error as? MobileCloudError {
                case .unauthorized: onUnauthorized()
                case .mcpConfigurationChanged, .mcpNotConfigured:
                    notice = CloudServiceText.key("mcp.configurationChanged")
                    await load()
                default:
                    notice = CloudServiceText.key(action.failureKey)
                    if action.reloadAfterFailure { await load() }
                }
            }
        }
    }

    private func cancelAction() {
        rotateCandidate = nil
        editor = nil
        actionID = nil
        operation?.cancel()
        operation = nil
    }
}

private struct CloudMCPGrantPicker: View {
    let session: MobileDeviceSession
    let configuration: CloudMCPConfiguration
    let onUnauthorized: @MainActor () -> Void
    let save: (CloudServer, Set<CloudMCPConfiguration.Grant.Scope>) -> Void

    @Environment(\.dismiss) private var dismiss
    @State private var servers: [CloudServer] = []
    @State private var loading = false
    @State private var error: MobileCloudError?
    @State private var search = ""
    @State private var target: CloudServer?

    var body: some View {
        NavigationStack {
            List {
                ForEach(matches) { server in
                    Button {
                        target = server
                    } label: {
                        HStack {
                            Text(verbatim: server.name)
                            Spacer()
                            if !configuration.scopes(for: server.id).isEmpty {
                                Image(systemName: "checkmark").accessibilityLabel(Text(CloudServiceText.key("mcp.permissions")))
                            }
                        }
                    }
                }
                if let error { CloudServiceNotice(error: error, retry: load) }
                else if loading { ProgressView { Text(CloudServiceText.key("service.loading")) } }
                else if matches.isEmpty { Text(CloudServiceText.key("mcp.noServers")).foregroundStyle(.secondary) }
            }
            .searchable(text: $search)
            .navigationTitle(Text(CloudServiceText.key("mcp.editGrants")))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("common.close") { dismiss() } } }
            .navigationDestination(isPresented: Binding(get: { target != nil }, set: { if !$0 { target = nil } })) {
                if let target {
                    CloudMCPGrantForm(name: target.name, scopes: configuration.scopes(for: target.id)) { save(target, $0) }
                }
            }
            .task { await load() }
            .refreshable { await load() }
        }
    }

    private var matches: [CloudServer] {
        let term = search.trimmingCharacters(in: .whitespacesAndNewlines)
        return servers.filter { server in
            term.isEmpty || server.name.localizedStandardContains(term) || server.tags.contains { $0.localizedStandardContains(term) }
        }
    }

    private func load() async {
        guard !loading else { return }
        loading = true
        error = nil
        servers = []
        defer { loading = false }
        let api = CloudMobileAPI(instance: session.instance)
        var after: Int?
        do {
            repeat {
                let page = try await api.directory(device: session.identity, after: after)
                try Task.checkCancellation()
                servers += page.servers
                after = page.nextCursor
            } while after != nil
        } catch {
            guard !Task.isCancelled else { return }
            self.error = error as? MobileCloudError ?? .rejected
            if self.error == .unauthorized { onUnauthorized() }
        }
    }
}

struct CloudMCPGrantForm: View {
    private let name: String
    private let original: Set<CloudMCPConfiguration.Grant.Scope>
    private let save: (Set<CloudMCPConfiguration.Grant.Scope>) -> Void
    @State private var selected: Set<CloudMCPConfiguration.Grant.Scope>

    init(name: String, scopes: Set<CloudMCPConfiguration.Grant.Scope>,
         save: @escaping (Set<CloudMCPConfiguration.Grant.Scope>) -> Void) {
        self.name = name
        original = scopes
        self.save = save
        _selected = State(initialValue: scopes)
    }

    var body: some View {
        Form {
            Section {
                ForEach(CloudMCPConfiguration.Grant.Scope.allCases, id: \.self) { scope in
                    Toggle(isOn: Binding(get: { selected.contains(scope) }, set: { enabled in
                        if enabled { selected.insert(scope) } else { selected.remove(scope) }
                    })) {
                        Text(CloudServiceText.key("mcp.scope.\(scope.rawValue)"))
                    }
                }
            } footer: { Text(CloudServiceText.key("mcp.grantDetails")) }
            Button("common.save") { save(selected) }.disabled(original == selected)
        }
        .navigationTitle(Text(verbatim: name))
        .navigationBarTitleDisplayMode(.inline)
    }
}

struct CloudMCPAccessEditor: View {
    let configured: Bool
    let save: (CloudMCPAccessCredentials) -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var clientID = ""
    @State private var clientSecret = ""

    var body: some View {
        let credentials = CloudMCPAccessCredentials(clientID: clientID, clientSecret: clientSecret)
        NavigationStack {
            Form {
                Section {
                    TextField(text: $clientID) { Text(CloudServiceText.key("mcp.clientID")) }
                        .autocorrectionDisabled().textInputAutocapitalization(.never)
                    SecureField(text: $clientSecret) { Text(CloudServiceText.key("mcp.clientSecret")) }
                        .autocorrectionDisabled().textInputAutocapitalization(.never)
                } footer: { Text(CloudServiceText.key("mcp.accessDetails")) }
                Button("common.save") {
                    clientSecret = ""
                    save(credentials)
                }
                .disabled(!credentials.isValid)
            }
            .navigationTitle(Text(CloudServiceText.key(configured ? "mcp.editAccess" : "mcp.initialize")))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("common.close") { dismiss() } } }
            .onDisappear { clientSecret = "" }
        }
    }
}

struct CloudSharesView: View {
    let session: MobileDeviceSession
    let server: CloudServer
    let canManage: Bool
    let onUnauthorized: @MainActor () -> Void

    @Environment(\.scenePhase) private var phase
    @StateObject private var query = CloudServiceQuery<[CloudSSHShare]>()
    @State private var creating = false
    @State private var revoking: CloudSSHShare?
    @State private var busy = false
    @State private var actionFailed = false

    var body: some View {
        List {
            if let shares = query.value {
                Section {
                    if shares.isEmpty {
                        Text(CloudServiceText.key("share.none")).foregroundStyle(.secondary)
                    }
                    ForEach(shares) { share in
                        NavigationLink {
                            CloudShareAuditView(session: session, share: share, canManage: canManage, onUnauthorized: onUnauthorized)
                        } label: {
                            VStack(alignment: .leading, spacing: 5) {
                                Text(CloudServiceText.key("share.status.\(share.status.rawValue)")).font(.headline)
                                HStack {
                                    Text(CloudServiceText.key("share.created"))
                                    Text(serviceDate(share.createdAt), format: .dateTime)
                                }
                                HStack {
                                    Text(CloudServiceText.key("share.linkExpiry"))
                                    Text(serviceDate(share.expiresAt), format: .dateTime)
                                }
                                if let purgedAt = share.auditPurgedAt {
                                    HStack {
                                        Text(CloudServiceText.key("share.auditPurged"))
                                        Text(serviceDate(purgedAt), format: .dateTime)
                                    }
                                }
                            }
                            .font(.subheadline)
                            .accessibilityElement(children: .combine)
                        }
                        .contextMenu {
                            if canManage && [.unused, .claimed, .active].contains(share.status) {
                                Button(role: .destructive) { revoking = share } label: {
                                    Label(CloudServiceText.key("share.revoke"), systemImage: "xmark.circle")
                                }
                                .disabled(busy)
                            }
                        }
                    }
                } header: { Text(verbatim: server.name) }
            } else {
                CloudServiceNotice(error: query.error, retry: load)
            }
        }
        .navigationTitle(Text(CloudServiceText.shares))
        .toolbar {
            if canManage {
                ToolbarItem(placement: .primaryAction) {
                    Button { creating = true } label: {
                        Label(CloudServiceText.key("share.new"), systemImage: "plus")
                    }
                    .disabled(busy || phase != .active)
                }
            }
        }
        .sheet(isPresented: $creating, onDismiss: { Task { await load() } }) {
            CloudShareCreateView(session: session, server: server, onUnauthorized: onUnauthorized)
        }
        .confirmationDialog(Text(CloudServiceText.key("share.revokeConfirm")),
                            isPresented: Binding(get: { revoking != nil }, set: { if !$0 { revoking = nil } }),
                            titleVisibility: .visible) {
            if let revoking {
                Button(role: .destructive) { Task { await revoke(revoking) } } label: { Text(CloudServiceText.key("share.revoke")) }
            }
        }
        .alert("cloud.failed", isPresented: $actionFailed) { Button("common.ok", role: .cancel) {} }
        .refreshable { await load() }
        .task { await load() }
    }

    private func load() async {
        guard phase == .active else { return }
        await query.load(onUnauthorized: onUnauthorized) {
            try await CloudMobileAPI(instance: session.instance).shares(device: session.identity, server: server)
        }
    }

    private func revoke(_ share: CloudSSHShare) async {
        guard canManage, !busy, phase == .active else { return }
        busy = true
        defer { busy = false }
        do { try await CloudMobileAPI(instance: session.instance).revokeShare(device: session.identity, id: share.id) }
        catch MobileCloudError.unauthorized { onUnauthorized(); return }
        catch { if !Task.isCancelled { actionFailed = true } }
        await load()
    }
}

private struct CloudShareCreateView: View {
    let session: MobileDeviceSession
    let server: CloudServer
    let onUnauthorized: @MainActor () -> Void
    @Environment(\.scenePhase) private var phase
    @Environment(\.dismiss) private var dismiss
    @State private var expiry = 15
    @State private var duration = 30
    @State private var retention = 90
    @State private var result: CreatedCloudShare?
    @State private var busy = false
    @State private var failed = false

    var body: some View {
        NavigationStack {
            Form {
                if let result {
                    LabeledContent {
                        Text(serviceDate(result.expiresAt), format: .dateTime)
                    } label: { Text(CloudServiceText.key("share.linkExpiry")) }
                    ShareLink(item: result.url) {
                        Label(CloudServiceText.key("share.send"), systemImage: "square.and.arrow.up")
                    }
                    Text(CloudServiceText.key("share.oneTimeHint")).foregroundStyle(.secondary)
                } else {
                    Section {
                        Picker(selection: $expiry) {
                            ForEach(CloudShareOptions.linkMinutes, id: \.self) { value in
                                Text(Duration.seconds(value * 60), format: .units(allowed: [.minutes], width: .wide)).tag(value)
                            }
                        } label: { Text(CloudServiceText.key("share.linkExpiry")) }
                        Picker(selection: $duration) {
                            ForEach(CloudShareOptions.sessionMinutes, id: \.self) { value in
                                Text(Duration.seconds(value * 60), format: .units(allowed: [.minutes], width: .wide)).tag(value)
                            }
                        } label: { Text(CloudServiceText.key("share.duration")) }
                        Picker(selection: $retention) {
                            ForEach(CloudShareOptions.retentionDays, id: \.self) { value in
                                Text(Duration.seconds(value * 86_400), format: .units(allowed: [.days], width: .wide)).tag(value)
                            }
                        } label: { Text(CloudServiceText.key("share.retention")) }
                    } header: { Text(verbatim: server.name) }
                    if busy { ProgressView().frame(maxWidth: .infinity) }
                    else if failed {
                        Text(CloudServiceText.key("share.createFailed")).foregroundStyle(.secondary)
                    } else {
                        Button { Task { await create() } } label: { Text(CloudServiceText.key("share.create")) }
                            .disabled(phase != .active)
                    }
                }
            }
            .navigationTitle(Text(CloudServiceText.key("share.new")))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("common.close") { dismiss() }.disabled(busy)
                }
            }
        }
        .interactiveDismissDisabled(busy)
    }

    private func create() async {
        guard !busy, phase == .active else { return }
        busy = true
        defer { busy = false }
        do {
            let options = CloudShareOptions(expiresInMinutes: expiry, maxSessionMinutes: duration, auditRetentionDays: retention)
            result = try await CloudMobileAPI(instance: session.instance).createShare(device: session.identity, server: server, options: options)
        } catch MobileCloudError.unauthorized { onUnauthorized() }
        catch { if !Task.isCancelled { failed = true } }
    }
}

private struct CloudShareAuditView: View {
    let session: MobileDeviceSession
    let share: CloudSSHShare
    let canManage: Bool
    let onUnauthorized: @MainActor () -> Void

    @Environment(\.scenePhase) private var phase
    @State private var pageStarts: [Int] = []
    @State private var confirmingPurge = false
    @State private var purging = false
    @State private var purgeFailed = false
    @StateObject private var query = CloudServiceQuery<CloudShareAuditPage>()

    private struct PageRequest: Equatable {
        let after: Int?
        let phase: ScenePhase
    }

    var body: some View {
        List {
            if let page = query.value {
                audit(page)
            } else {
                CloudServiceNotice(error: query.error, retry: load)
            }
            pagination
        }
        .privacySensitive()
        .navigationTitle(Text(CloudServiceText.key("share.audit")))
        .toolbar {
            if canManage, let page = query.value, [.closed, .revoked, .expired].contains(page.share.status),
               page.share.auditBytes > 0, page.removals.isEmpty {
                ToolbarItem(placement: .primaryAction) {
                    Button(role: .destructive) { confirmingPurge = true } label: {
                        Label(CloudServiceText.key("share.purge"), systemImage: "trash")
                    }
                    .disabled(purging || phase != .active)
                }
            }
        }
        .confirmationDialog(Text(CloudServiceText.key("share.purgeConfirm")), isPresented: $confirmingPurge, titleVisibility: .visible) {
            Button(role: .destructive) { Task { await purge() } } label: { Text(CloudServiceText.key("share.purge")) }
        }
        .alert("cloud.failed", isPresented: $purgeFailed) { Button("common.ok", role: .cancel) {} }
        .refreshable { await load() }
        .task(id: PageRequest(after: pageStarts.last, phase: phase)) { await load() }
    }

    @ViewBuilder
    private func audit(_ page: CloudShareAuditPage) -> some View {
        Section {
            Text(CloudServiceText.key("share.status.\(page.share.status.rawValue)"))
            Text(Int64(page.share.auditBytes), format: .byteCount(style: .file)).foregroundStyle(.secondary)
        } header: { Text(verbatim: page.share.serverName) }

        Section {
            if page.events.isEmpty {
                Text(CloudServiceText.key("share.noEvents")).foregroundStyle(.secondary)
            }
            ForEach(page.events) { event in
                ShareAuditEventRow(event: event)
            }
        } header: { Text(CloudServiceText.key("share.events")) }

        if pageStarts.isEmpty, let removal = page.removals.first {
            Section {
                Text(CloudServiceText.key(removal.eventType == "share.audit_auto_purged" ? "share.autoPurged" : "share.auditPurged"))
                activityDate(removal.occurredAt)
            }
        }
    }

    @ViewBuilder
    private var pagination: some View {
        if !pageStarts.isEmpty || query.value?.hasMore == true {
            Section {
                if !pageStarts.isEmpty {
                    Button {
                        query.clear()
                        pageStarts.removeLast()
                    } label: {
                        Label { Text(CloudServiceText.key("share.previous")) } icon: { Image(systemName: "chevron.left") }
                    }
                }
                if let page = query.value, page.hasMore {
                    Button {
                        query.clear()
                        pageStarts.append(page.nextAfter)
                    } label: {
                        Label { Text(CloudServiceText.key("share.next")) } icon: { Image(systemName: "chevron.right") }
                    }
                }
            }
            .disabled(query.busy)
        }
    }

    private func load() async {
        guard phase == .active else { query.clear(); return }
        let after = pageStarts.last
        await query.load(onUnauthorized: onUnauthorized) {
            try await CloudMobileAPI(instance: session.instance).shareAudit(device: session.identity, shareID: share.id, after: after)
        }
    }

    private func purge() async {
        guard canManage, !purging, phase == .active else { return }
        purging = true
        defer { purging = false }
        do {
            try await CloudMobileAPI(instance: session.instance).purgeShareAudit(device: session.identity, id: share.id)
            if pageStarts.isEmpty { await load() }
            else { query.clear(); pageStarts = [] }
        } catch MobileCloudError.unauthorized { onUnauthorized() }
        catch { if !Task.isCancelled { purgeFailed = true } }
    }
}

private struct ShareAuditEventRow: View {
    let event: CloudShareAuditPage.Event

    var body: some View {
        if event.eventType == "terminal.output", let text = event.details.text {
            DisclosureGroup {
                Text(verbatim: Self.plainTranscript(text))
                    .font(.caption.monospaced())
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
            } label: {
                VStack(alignment: .leading, spacing: 5) {
                    Text(CloudServiceText.key("share.terminalOutput"))
                    activityDate(event.occurredAt)
                }
            }
        } else {
            VStack(alignment: .leading, spacing: 5) {
                if let operation = event.details.operation, ["sftp.request", "sftp.result"].contains(event.eventType) {
                    Text(verbatim: "SFTP · \(operation)")
                    if let path = event.details.path ?? event.details.oldPath {
                        Text(verbatim: path).font(.caption.monospaced())
                    }
                    if let destination = event.details.newPath {
                        Text(verbatim: "→ \(destination)").font(.caption.monospaced())
                    }
                    Text(CloudServiceText.key(sftpResult)).font(.subheadline)
                } else {
                    Text(CloudServiceText.key("share.event.\(event.eventType)"))
                }
                activityDate(event.occurredAt)
            }
            .accessibilityElement(children: .combine)
        }
    }

    private var sftpResult: String {
        if event.details.cancelled == true { return "share.cancelled" }
        guard let success = event.details.success else { return "share.requested" }
        return success ? "share.success" : "share.failure"
    }

    private static func plainTranscript(_ text: String) -> String {
        // The transcript is selectable plain text, with terminal controls and stray C0/C1 bytes removed.
        text.replacingOccurrences(of: #"\x1B[\]PX^_][\s\S]*?(?:\x07|\x1B\\|\x9C|$)|\x1B\[[0-?]*[ -/]*[@-~]|\x1B[ -/]*[@-~]|[\x00-\x08\x0B-\x1F\x7F-\x9F]"#,
                                  with: "", options: .regularExpression)
    }
}

@MainActor
private final class CloudServiceQuery<Value>: ObservableObject {
    @Published private(set) var value: Value?
    @Published private(set) var error: MobileCloudError?
    @Published private(set) var busy = false
    private var generation = UUID()

    func clear() {
        generation = UUID()
        value = nil
        error = nil
        busy = false
    }

    func load(onUnauthorized: @MainActor () -> Void, _ operation: () async throws -> Value) async {
        clear()
        let request = generation
        busy = true
        defer { if generation == request { busy = false } }
        do {
            let response = try await operation()
            if generation == request, !Task.isCancelled { value = response }
        } catch {
            guard generation == request, !Task.isCancelled else { return }
            self.error = error as? MobileCloudError ?? .rejected
            if self.error == .unauthorized { onUnauthorized() }
        }
    }
}

private struct CloudServiceNotice: View {
    let error: MobileCloudError?
    let retry: @MainActor () async -> Void

    var body: some View {
        if let error {
            VStack(alignment: .leading, spacing: 10) {
                Text(LocalizedStringKey(message(error))).foregroundStyle(.secondary)
                Button("common.retry") { Task { await retry() } }
            }
        } else {
            ProgressView { Text(CloudServiceText.key("service.loading")) }
        }
    }

    private func message(_ error: MobileCloudError) -> String {
        switch error {
        case .unauthorized: "cloud.unauthorized"
        case .unavailable: "cloud.unavailable"
        case .invalidProof: "cloud.checkClock"
        case .serverChanged: "cloud.serverChanged"
        default: "cloud.failed"
        }
    }
}

private func serviceDate(_ milliseconds: Int64) -> Date {
    Date(timeIntervalSince1970: Double(milliseconds) / 1_000)
}

private func activityDate(_ milliseconds: Int64) -> some View {
    Text(serviceDate(milliseconds), format: .dateTime)
        .font(.caption)
        .foregroundStyle(.secondary)
}
