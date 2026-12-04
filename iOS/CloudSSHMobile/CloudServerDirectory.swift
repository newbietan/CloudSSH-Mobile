import CloudSSHMobileCore
import SwiftUI
import UniformTypeIdentifiers

struct CloudServerDirectory: View {
    struct DesktopActions {
        let edit: (CloudWindowsServer) -> Void
        let duplicate: (CloudWindowsServer) -> Void
        let verify: (CloudWindowsServer) -> Void
        let delete: (CloudWindowsServer) -> Void
    }

    @Binding var kind: ServerProtocol
    let servers: [CloudServer]
    let windows: [CloudWindowsServer]
    let busy: Bool
    let loadedSSH: Bool
    let loadedWindows: Bool
    let message: LocalizedStringKey?
    let hasNextPage: Bool
    let loadMore: () -> Void
    let refresh: @MainActor () async -> Void
    let edit: (CloudServer) -> Void
    var serverSearch: Binding<String>? = nil
    var searchingSSH = false
    var canManageProfiles = false
    var canManageSSHRoutes = false
    var canManageSSHCA = false
    var ordersByRecent = false
    var duplicateProfile: ((CloudServer) -> Void)? = nil
    var deleteProfile: ((CloudServer) -> Void)? = nil
    var verify: ((CloudServer) -> Void)? = nil
    var openDesktop: ((CloudWindowsServer) -> Void)? = nil
    var desktopActions: DesktopActions?
    let connect: (CloudServer) -> Void
    @State private var search = ""

    var body: some View {
        let searchInput = kind == .ssh ? serverSearch ?? $search : $search
        let query = searchInput.wrappedValue.trimmingCharacters(in: .whitespacesAndNewlines)
        let loaded = kind == .ssh ? loadedSSH : loadedWindows
        VStack(spacing: 0) {
            ServerProtocolHeader(kind: $kind)

            List {
                if let message {
                    Section { Text(message).multilineTextAlignment(.center).frame(maxWidth: .infinity) }
                }
                if (kind == .ssh && searchingSSH) || (!loaded && busy) {
                    CenteredProgress(title: "cloud.loadingDirectory").listRowBackground(Color.clear)
                } else if loaded {
                    Section {
                        switch kind {
                        case .ssh: sshRows(query)
                        case .windows: windowsRows(query)
                        }
                    } footer: {
                        if kind == .windows && openDesktop == nil { Text("cloud.windowsPreview") }
                    }
                }
            }
            .listStyle(.insetGrouped)
            .contentMargins(.top, 10, for: .scrollContent)
            .workspaceSearch(text: searchInput, prompt: "cloud.search")
            .refreshable { await refresh() }
        }
    }

    @ViewBuilder
    private func sshRows(_ query: String) -> some View {
        let rows = serverSearch == nil ? servers.filter { matches(query, name: $0.name, host: $0.host, tags: $0.tags) } : servers
        if rows.isEmpty { empty(query, title: "cloud.empty", symbol: ServerProtocol.ssh.symbol) }
        ForEach(rows) { row in
            let canEdit = canManageProfiles && row.canEditCloudProfile(routes: canManageSSHRoutes, certificates: canManageSSHCA)
            let editTitle = LocalizedStringKey(canEdit ? "profile.edit" : "cloud.editServer")
            Group {
                if row.connectionStatus == .ready {
                    Button { connect(row) } label: {
                        HStack {
                            sshRow(row)
                            Image(systemName: "chevron.right").font(.caption.weight(.semibold)).foregroundStyle(.tertiary)
                        }
                    }
                    .buttonStyle(.plain)
                    .disabled(busy)
                } else if (row.canInspectSavedHost || row.canVerifyDirectHost), let verify {
                    Button { verify(row) } label: {
                        HStack {
                            sshRow(row)
                            Image(systemName: "checkmark.shield").foregroundStyle(Color.accentColor)
                                .accessibilityHidden(true)
                        }
                    }
                    .buttonStyle(.plain)
                    .accessibilityHint(Text("cloud.verifyHost"))
                    .disabled(busy)
                } else { sshRow(row) }
            }
            .contextMenu {
                Button(editTitle, systemImage: "pencil") { edit(row) }.disabled(busy)
                if row.connectionStatus == .ready, row.canInspectSavedHost, let verify {
                    Button("cloud.verifyHost", systemImage: "checkmark.shield") { verify(row) }.disabled(busy)
                }
                if canEdit, let duplicateProfile {
                    Button("cloud.profileDuplicate", systemImage: "plus.square.on.square") { duplicateProfile(row) }.disabled(busy)
                }
                if canManageProfiles, row.profileRevision != nil, let deleteProfile {
                    Button("cloud.profileDelete", systemImage: "trash", role: .destructive) { deleteProfile(row) }.disabled(busy)
                }
            }
            .swipeActions(allowsFullSwipe: false) {
                if canManageProfiles, row.profileRevision != nil, let deleteProfile {
                    Button("cloud.profileDelete", systemImage: "trash") { deleteProfile(row) }
                        .tint(.red)
                        .disabled(busy)
                }
                Button(editTitle, systemImage: "pencil") { edit(row) }.disabled(busy)
            }
        }
        if hasNextPage {
            Button(action: loadMore) {
                if busy { CenteredProgress(title: "cloud.loadingDirectory") }
                else { CenteredActionLabel(title: "cloud.more") }
            }
            .buttonStyle(.borderless)
            .disabled(busy)
        }
    }

    @ViewBuilder
    private func windowsRows(_ query: String) -> some View {
        let matching = windows.filter { matches(query, name: $0.name, host: $0.host, tags: $0.tags) }
        let rows = ordersByRecent ? matching.sorted { lhs, rhs in
            if lhs.lastConnectedAtMS != rhs.lastConnectedAtMS { return (lhs.lastConnectedAtMS ?? 0) > (rhs.lastConnectedAtMS ?? 0) }
            if lhs.name != rhs.name { return lhs.name.localizedStandardCompare(rhs.name) == .orderedAscending }
            return lhs.id < rhs.id
        } : matching.sorted { lhs, rhs in
            let order = lhs.name.localizedStandardCompare(rhs.name)
            return order == .orderedSame ? lhs.id < rhs.id : order == .orderedAscending
        }
        if rows.isEmpty { empty(query, title: "cloud.emptyWindows", symbol: ServerProtocol.windows.symbol) }
        ForEach(rows) { row in
            Group {
                if let openDesktop, permitsDesktop(row), row.hasLogin, row.fingerprint != nil {
                    desktopButton(row, symbol: "chevron.right") { openDesktop(row) }
                } else if let desktopActions {
                    if row.hasLogin && row.fingerprint == nil {
                        desktopButton(row, symbol: "checkmark.shield") { desktopActions.verify(row) }
                            .accessibilityHint(Text("rdp.verifyPin"))
                    } else {
                        desktopButton(row, symbol: "pencil") { desktopActions.edit(row) }
                            .accessibilityHint(Text("profile.edit"))
                    }
                } else {
                    desktopRow(row)
                }
            }
            .contextMenu {
                if let desktopActions {
                    Button("profile.edit", systemImage: "pencil") { desktopActions.edit(row) }.disabled(busy)
                    Button("cloud.profileDuplicate", systemImage: "plus.square.on.square") { desktopActions.duplicate(row) }.disabled(busy)
                    Button("rdp.verifyPin", systemImage: "checkmark.shield") { desktopActions.verify(row) }.disabled(busy)
                    Button("cloud.profileDelete", systemImage: "trash", role: .destructive) { desktopActions.delete(row) }.disabled(busy)
                }
            }
            .swipeActions(allowsFullSwipe: false) {
                if let desktopActions {
                    Button("cloud.profileDelete", systemImage: "trash") { desktopActions.delete(row) }.tint(.red).disabled(busy)
                    Button("profile.edit", systemImage: "pencil") { desktopActions.edit(row) }.disabled(busy)
                }
            }
        }
    }

    private func desktopButton(_ row: CloudWindowsServer, symbol: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack {
                desktopRow(row)
                Image(systemName: symbol).font(.caption.weight(.semibold)).foregroundStyle(.tertiary).accessibilityHidden(true)
            }
        }
        .buttonStyle(.plain).disabled(busy)
    }

    private func desktopRow(_ row: CloudWindowsServer) -> some View {
        let note: LocalizedStringKey? = if openDesktop == nil && desktopActions == nil { nil }
            else if !permitsDesktop(row) && desktopActions == nil { "rdp.routeUnavailable" }
            else if !row.hasLogin { "rdp.needsLogin" }
            else if row.fingerprint == nil { "rdp.needsPin" }
            else if openDesktop != nil && !permitsDesktop(row) { "rdp.routeUnavailable" }
            else { nil }
        return ServerDirectoryRow(kind: .windows, name: row.name,
                                  address: row.route == .connector ? nil : displayEndpoint(row.host, port: row.port),
                                  tags: row.tags, note: note, lastConnected: row.lastConnected)
    }

    private func permitsDesktop(_ row: CloudWindowsServer) -> Bool {
        row.supportsNativeConnection || row.supportsNativeConnector
    }

    @ViewBuilder
    private func empty(_ query: String, title: LocalizedStringKey, symbol: String) -> some View {
        if query.isEmpty {
            ContentUnavailableView(title, systemImage: symbol,
                                   description: (kind == .ssh ? canManageProfiles : desktopActions != nil) ? nil : Text("cloud.manageServersNote"))
                .listRowBackground(Color.clear)
        } else {
            ContentUnavailableView.search(text: query).listRowBackground(Color.clear)
        }
    }

    private func sshRow(_ row: CloudServer) -> some View {
        let note: LocalizedStringKey? = switch row.connectionStatus {
        case .ready: nil
        case .hostUnverified: (row.canInspectSavedHost || row.canVerifyDirectHost) && verify != nil ? "cloud.verifyHost" : "cloud.hostUnverified"
        case .unsupported: "cloud.unsupported"
        }
        return ServerDirectoryRow(kind: .ssh, name: row.name, address: row.tunnelHost ?? displayEndpoint(row.host, port: row.port),
                                  tags: row.tags, note: note, lastConnected: row.lastConnected,
                                  operatingSystem: row.os.flatMap(ServerOperatingSystem.init(rawValue:)))
    }

    private func matches(_ query: String, name: String, host: String, tags: [String]) -> Bool {
        query.isEmpty || name.localizedStandardContains(query) || host.localizedStandardContains(query)
            || tags.contains(where: { $0.localizedStandardContains(query) })
    }
}

extension CloudServer {
    func canEditCloudProfile(routes: Bool, certificates: Bool) -> Bool {
        profileEditable == true || (routes && profileRouteEditable == true) ||
            (certificates && profileSSHCAEditable == true)
    }
}

struct CloudSSHProfileEditor: View {
    enum Mode: Identifiable {
        case add
        case edit(CloudServer)
        case duplicate(CloudServer)

        var id: String {
            switch self {
            case .add: "add"
            case .edit(let row): "edit-\(row.id)"
            case .duplicate(let row): "duplicate-\(row.id)"
            }
        }

        var source: CloudServer? {
            switch self {
            case .add: nil
            case .edit(let row), .duplicate(let row): row
            }
        }

        var title: LocalizedStringKey {
            switch self {
            case .add: "cloud.profileAdd"
            case .edit: "profile.edit"
            case .duplicate: "cloud.profileDuplicate"
            }
        }
    }

    let mode: Mode
    let load: @MainActor (CloudServer) async throws -> CloudSSHProfileDetails
    let save: @MainActor (CloudSSHProfileDetails?, CloudSSHProfileDraft) async throws -> Void
    var canManageRoutes = false
    var canManageSSHCA = false
    var loadJumpCandidates: @MainActor () async throws -> [CloudServer] = { [] }

    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var phase
    @State private var original: CloudSSHProfileDetails?
    @State private var name = ""
    @State private var host = ""
    @State private var port = "22"
    @State private var username = ""
    @State private var tags = ""
    @State private var loginChoice = LoginChoice.password
    @State private var credential = ""
    @State private var replaceCredential = false
    @State private var explicitlyEmpty = false
    @State private var importingCredential = false
    @State private var failure: LocalizedStringKey?
    @State private var waiting = false
    @State private var saveTask: Task<Void, Never>?
    @State private var loadGeneration = UUID()
    @State private var stale = false
    @State private var transport = CloudSSHProfileTransport.direct
    @State private var jumpServerID: Int?
    @State private var jumpCandidates: [CloudServer]?
    @State private var jumpFailure: LocalizedStringKey?
    @State private var jumpQuery = UUID()
    @State private var tunnelHost = ""
    @State private var accessEdit = AccessEdit.clear
    @State private var accessClientID = ""
    @State private var accessSecret = ""

    private enum AccessEdit: Hashable { case keep, clear, replace }

    private enum LoginChoice: Hashable {
        case password, none, publicKey, cloudflareCA

        var method: LocalSSHAuthentication {
            switch self {
            case .password: .password
            case .none: .none
            case .publicKey, .cloudflareCA: .publicKey
            }
        }
    }

    private var authentication: LocalSSHAuthentication { loginChoice.method }

    var body: some View {
        NavigationStack {
            Form {
                if mode.source == nil || original != nil {
                    Section {
                        TextField("profile.name", text: $name)
                        if canManageRoutes {
                            Picker("cloud.profileTransport", selection: $transport) {
                                Text("terminal.direct").tag(CloudSSHProfileTransport.direct)
                                Text("terminal.jumpRoute").tag(CloudSSHProfileTransport.jump)
                                Text("terminal.cloudflareTunnel").tag(CloudSSHProfileTransport.tunnel)
                            }
                        }
                        if transport == .tunnel {
                            TextField("cloud.profileTunnelHost", text: $tunnelHost)
                                .autocorrectionDisabled().textInputAutocapitalization(.never).keyboardType(.URL)
                        } else {
                            TextField("profile.host", text: $host)
                                .autocorrectionDisabled().textInputAutocapitalization(.never)
                            TextField("profile.port", text: $port).keyboardType(.numberPad)
                        }
                        TextField("profile.username", text: $username)
                            .autocorrectionDisabled().textInputAutocapitalization(.never).privacySensitive()
                        TextField("cloud.tags", text: $tags)
                    }
                    if transport == .jump { jumpFields }
                    if transport == .tunnel { accessFields }
                    Section {
                        Picker("profile.authentication", selection: $loginChoice) {
                            Text("auth.password").tag(LoginChoice.password)
                            Text("auth.none").tag(LoginChoice.none)
                            Text("auth.privateKey").tag(LoginChoice.publicKey)
                            if canManageSSHCA { Text("cloud.sshCertificate").tag(LoginChoice.cloudflareCA) }
                        }
                        if loginChoice != .none && loginChoice != .cloudflareCA {
                            if mayKeepCredential {
                                Toggle("cloud.profileReplaceCredential", isOn: $replaceCredential)
                            }
                            if suppliesCredential { credentialFields }
                        }
                    } footer: { Text(LocalizedStringKey(loginChoice == .cloudflareCA ? "cloud.sshCertificateNote" : "cloud.profileStorageNote")) }
                } else if waiting {
                    CenteredProgress(title: "cloud.loadingDirectory")
                } else if mode.source != nil {
                    Button("common.retry") { loadGeneration = UUID() }
                }
                if let failure { Text(failure).foregroundStyle(.red) }
                if saveTask != nil { CenteredProgress(title: "cloud.profileSaving") }
            }
            .disabled(saveTask != nil)
            .navigationTitle(mode.title)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("common.cancel") { dismiss() }.disabled(saveTask != nil) }
                ToolbarItem(placement: .confirmationAction) {
                    Button("common.save", action: commit)
                        .disabled(waiting || saveTask != nil || stale || !canSave)
                }
            }
            .task(id: loadGeneration) { await loadInitialFields() }
            .task(id: transport == .jump && canManageRoutes ? jumpQuery : nil) { await readJumpCandidates() }
            .fileImporter(isPresented: $importingCredential, allowedContentTypes: [.item]) { result in
                do {
                    let url = try result.get()
                    let access = url.startAccessingSecurityScopedResource()
                    defer { if access { url.stopAccessingSecurityScopedResource() } }
                    let values = try url.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey])
                    guard values.isRegularFile == true, let size = values.fileSize, (1...65_536).contains(size) else {
                        throw LocalProfileError.invalidConfiguration
                    }
                    let file = try FileHandle(forReadingFrom: url)
                    defer { try? file.close() }
                    guard let bytes = try file.read(upToCount: 65_537), (1...65_536).contains(bytes.count),
                          let text = String(data: bytes, encoding: .utf8) else { throw LocalProfileError.invalidConfiguration }
                    credential = text
                    failure = nil
                } catch { failure = "terminal.keyImportFailed" }
            }
        }
        .interactiveDismissDisabled(saveTask != nil)
        .onDisappear { saveTask?.cancel(); clearCredential(); clearAccess() }
        .onChange(of: loginChoice) { _, _ in clearCredential() }
        .onChange(of: transport) { _, _ in
            clearCredential()
            clearAccess()
            if accessEdit == .keep && !mayKeepAccess { accessEdit = .clear }
        }
        .onChange(of: canonicalTunnelHost) { _, _ in
            clearAccess()
            if accessEdit == .keep && !mayKeepAccess { accessEdit = .clear }
        }
        .onChange(of: accessEdit) { _, _ in clearAccess() }
        .onChange(of: phase) { _, value in if value == .background { clearCredential(); clearAccess() } }
    }

    private var jumpFields: some View {
        Section("terminal.jumpRoute") {
            if let jumpCandidates {
                let candidates = jumpCandidates.filter { $0.id != previous?.id }
                Picker("cloud.profileJumpHost", selection: $jumpServerID) {
                    Text("cloud.profileChooseJumpHost").tag(Int?.none)
                    if let jumpServerID, !candidates.contains(where: { $0.id == jumpServerID }) {
                        Text("cloud.profileJumpMissing").tag(Optional(jumpServerID))
                    }
                    ForEach(candidates) { row in
                        Text(verbatim: "\(row.name) · \(displayEndpoint(row.host, port: row.port))").tag(Optional(row.id))
                    }
                }
            } else if let jumpFailure {
                Text(jumpFailure).foregroundStyle(.secondary)
                Button("common.retry") { jumpQuery = UUID() }
            } else {
                CenteredProgress(title: "cloud.loadingDirectory")
            }
        }
    }

    private var accessFields: some View {
        Section("rdp.accessServiceToken") {
            Picker("rdp.accessServiceToken", selection: $accessEdit) {
                if mayKeepAccess { Text("rdp.keepSaved").tag(AccessEdit.keep) }
                Text("rdp.replaceSaved").tag(AccessEdit.replace)
                Text("rdp.accessNone").tag(AccessEdit.clear)
            }
            if accessEdit == .replace {
                TextField("rdp.accessClientID", text: $accessClientID)
                    .textInputAutocapitalization(.never).autocorrectionDisabled().privacySensitive()
                SecureField("rdp.accessClientSecret", text: $accessSecret).privacySensitive()
            }
        }
    }

    private func readJumpCandidates() async {
        guard canManageRoutes, transport == .jump, jumpCandidates == nil else { return }
        jumpFailure = nil
        do {
            let result = try await loadJumpCandidates()
            try Task.checkCancellation()
            jumpCandidates = result.sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
        } catch { if !Task.isCancelled { jumpFailure = cloudProfileIssue(error) } }
    }

    @ViewBuilder
    private var credentialFields: some View {
        if authentication == .password {
            SecureField("cloud.profilePassword", text: $credential)
                .textContentType(.password).privacySensitive().disabled(explicitlyEmpty)
            Toggle("cloud.profileEmptyPassword", isOn: $explicitlyEmpty)
        }
        if authentication == .publicKey {
            TextEditor(text: $credential)
                .font(.footnote.monospaced()).frame(minHeight: 96)
                .autocorrectionDisabled().textInputAutocapitalization(.never).privacySensitive()
                .accessibilityLabel(Text("auth.privateKey"))
            Button("cloud.profileImportCredential", systemImage: "doc") { importingCredential = true }
        }
    }

    private var previous: CloudSSHProfileDetails? {
        if case .edit = mode { original } else { nil }
    }

    private var mayKeepCredential: Bool {
        guard let previous, !previous.usesCloudflareCA, previous.authMethod == authentication, previous.username == username,
              (previous.transport ?? .direct) == transport else { return false }
        if transport == .tunnel {
            return canonicalTunnelHost != nil && previous.tunnelHost == canonicalTunnelHost
        }
        guard let address = try? SSHAddress(host: host, port: port), previous.host == address.host.value,
              previous.port == address.port else { return false }
        return transport != .jump || previous.jumpServerID == jumpServerID
    }

    private var canonicalTunnelHost: String? {
        guard let normalized = try? SSHHost(tunnelHost).value else { return nil }
        return (try? SSHTunnelEndpoint(host: normalized))?.host
    }

    private var mayKeepAccess: Bool {
        guard let previous, previous.transport == .tunnel, previous.hasAccessSecret == true,
              let gateway = canonicalTunnelHost else { return false }
        return previous.tunnelHost == gateway
    }

    private var draftRoute: CloudSSHProfileRoute? {
        guard canManageRoutes else { return nil }
        switch transport {
        case .direct: return .direct
        case .jump: return jumpServerID.map { .jump(serverID: $0) }
        case .tunnel:
            guard let gateway = canonicalTunnelHost else { return nil }
            let access: CloudSSHTunnelAccessChange = switch accessEdit {
            case .keep: .keep
            case .clear: .clear
            case .replace: .replace(clientID: accessClientID, clientSecret: accessSecret)
            }
            return .tunnel(host: gateway, access: access)
        }
    }

    private var suppliesCredential: Bool { loginChoice != .none && loginChoice != .cloudflareCA && (replaceCredential || !mayKeepCredential) }

    private var canSave: Bool {
        if mode.source != nil && original == nil { return false }
        guard !name.isEmpty, !username.isEmpty, transport == .tunnel || !host.isEmpty,
              !canManageRoutes || draftRoute != nil, loginChoice != .cloudflareCA || canManageSSHCA else { return false }
        if transport == .jump {
            guard let jumpServerID, jumpCandidates?.contains(where: { $0.id == jumpServerID && $0.id != previous?.id }) == true else {
                return false
            }
        }
        if transport == .tunnel && accessEdit == .replace && (accessClientID.isEmpty || accessSecret.isEmpty) { return false }
        if suppliesCredential && !(authentication == .password && explicitlyEmpty) {
            return !credential.isEmpty
        }
        return true
    }

    private func loadInitialFields() async {
        guard original == nil, let row = mode.source else { return }
        waiting = true
        failure = nil
        defer { waiting = false }
        do {
            let details = try await load(row)
            try Task.checkCancellation()
            let displayName: String
            if case .duplicate = mode {
                displayName = String(format: String(localized: "cloud.profileCopyName"), details.name)
            } else {
                displayName = details.name
            }
            name = displayName
            host = details.host
            port = String(details.port)
            username = details.username
            tags = details.tags.joined(separator: ", ")
            loginChoice = if details.usesCloudflareCA { .cloudflareCA } else {
                switch details.authMethod {
                case .password: .password
                case .none: .none
                case .publicKey: .publicKey
                case .keyboardInteractive: .none
                }
            }
            transport = details.transport ?? .direct
            jumpServerID = details.jumpServerID
            tunnelHost = details.tunnelHost ?? ""
            original = details
            accessEdit = mayKeepAccess ? .keep : .clear
        } catch is CancellationError {
        } catch { failure = cloudProfileIssue(error) }
    }

    private func commit() {
        guard canSave, saveTask == nil else { return }
        failure = nil
        let nextTags = tags.split(whereSeparator: { $0 == "," || $0 == "，" })
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }
        let password = authentication == .password && explicitlyEmpty ? "" : credential
        do {
            let targetHost = transport == .tunnel ? (canonicalTunnelHost ?? "") : host
            let targetPort = transport == .tunnel ? (previous?.transport == .tunnel ? String(previous?.port ?? 22) : "22") : port
            let draft = try CloudSSHProfileDraft(name: name, host: targetHost, port: targetPort, username: username, tags: nextTags,
                                                authentication: authentication, credential: suppliesCredential ? password : nil,
                                                route: draftRoute, usesCloudflareCA: loginChoice == .cloudflareCA)
            let previous = self.previous
            saveTask = Task { @MainActor in
                defer { saveTask = nil }
                do {
                    try await save(previous, draft)
                    clearCredential()
                    clearAccess()
                    dismiss()
                } catch is CancellationError {
                } catch let error {
                    if (error as? MobileCloudError) == .serverChanged { stale = true }
                    failure = cloudProfileIssue(error)
                }
            }
        } catch { failure = cloudProfileIssue(error) }
    }

    private func clearCredential() {
        credential = ""
        replaceCredential = false
        explicitlyEmpty = false
    }

    private func clearAccess() {
        accessClientID = ""
        accessSecret = ""
    }
}

func cloudProfileIssue(_ error: Error) -> LocalizedStringKey {
    if error is LocalProfileError { return "cloud.profileInvalid" }
    switch error as? MobileCloudError {
    case .serverChanged: return "cloud.serverChanged"
    case .serverInUse: return "cloud.profileInUse"
    case .credentialRequired: return "cloud.profileCredentialRequired"
    case .unsupportedServer: return "cloud.unsupported"
    default: return "cloud.failed"
    }
}
