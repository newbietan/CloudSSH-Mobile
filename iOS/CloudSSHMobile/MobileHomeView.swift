import CloudSSHMobileCore
import SwiftUI

struct MobileHomeView: View {
    @StateObject private var cloudDirectory = CloudDirectoryModel()
    @State private var configuration: LocalConfiguration?
    @State private var loadingFailed = false
    @State private var loadAttempt = UUID()
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var editing: ProfileEditorRequest?
    @State private var writingFailed = false
    @State private var jumpProfileInUse = false
    @State private var source: WorkspaceSource = .local
    @State private var navigationID = UUID()
    @State private var clearData = false
    @State private var sessionStack = SessionStack()
    @State private var sessionLimitReached = false
    @State private var showLocalSnippets = false
    @State private var showThemes = false
    @State private var showKeyboardSettings = false
    @State private var showAssistantSettings = false
    #if canImport(CloudSSHRDPShim)
    @State private var localKind = ServerProtocol.ssh
    @State private var localDesktop: LocalDesktopProfile?
    @State private var editingDesktop: LocalDesktopEditorRequest?
    @State private var removingDesktop: LocalDesktopProfile?
    #endif
    @AppStorage(serverAddressPrivacyKey) private var hideServerAddresses = false

    private let storage = KeychainLocalConfiguration()
    private var loading: Bool { configuration == nil && !loadingFailed }

    var body: some View {
        ZStack {
            directory
                .opacity(sessionStack.showingTerminals ? 0 : 1)
                .allowsHitTesting(!sessionStack.showingTerminals)
                .accessibilityHidden(sessionStack.showingTerminals)
            TerminalWorkspace(stack: $sessionStack, open: openSession, destination: terminal)
                .allowsHitTesting(sessionStack.showingTerminals)
                .accessibilityHidden(!sessionStack.showingTerminals)
        }
        .alert("sessions.limit", isPresented: $sessionLimitReached) { Button("common.ok", role: .cancel) {} }
        .onChange(of: cloudDirectory.bound) { _, bound in
            if !bound { sessionStack.closeCloudSessions() }
        }
        .onOpenURL { url in
            guard url.absoluteString.hasPrefix(MobilePairingInvite.link + "?") else { return }
            editing = nil
            clearData = false
            showLocalSnippets = false
            showThemes = false
            showKeyboardSettings = false
            showAssistantSettings = false
            sessionStack.showingTerminals = false
            cloudDirectory.offer(url.absoluteString)
            source = .cloud
            navigationID = UUID()
        }
    }

    private var directory: some View {
        NavigationStack {
            ZStack {
                if let configuration {
                    ServerWorkspace(source: $source) { selection in
                        switch selection {
                        case .local: localWorkspace(configuration)
                        case .cloud: InstanceDiscoveryView(model: cloudDirectory, connect: { openSession(.cloud($0)) })
                        }
                    }
                } else if loadingFailed {
                    CenteredPage {
                        WorkspaceHeading(title: Text("storage.unavailable"), symbol: "lock")
                        Button(action: retryLoad) { CenteredActionLabel(title: "common.retry") }
                            .workspaceAction(prominent: true)
                    }
                } else {
                    LaunchCover(loading: true).transition(.opacity)
                }
            }
            .toolbar(loading ? .hidden : .automatic, for: .navigationBar)
            .navigationTitle(Text(verbatim: "CloudSSH"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                if configuration != nil && source == .local {
                    ToolbarItem(placement: .topBarTrailing) {
                        Button(addLabel, systemImage: "plus", action: addLocalServer)
                    }
                }
                ToolbarItem(placement: .topBarLeading) {
                    Menu {
                        if configuration != nil {
                            Button("cloud.snippets", systemImage: "list.bullet.rectangle") { showLocalSnippets = true }
                        }
                        Button { showThemes = true } label: { Label(TerminalThemeText.title, systemImage: "paintpalette") }
                        Button("shortcuts.title", systemImage: "keyboard") { showKeyboardSettings = true }
                        Button("analysis.configure", systemImage: "text.bubble") { showAssistantSettings = true }
                        Toggle(isOn: $hideServerAddresses) {
                            Label("profile.hideAddresses", systemImage: "eye.slash")
                        }
                        .accessibilityHint(Text("profile.privacyModeHint"))
                        Button("profile.clearData", systemImage: "trash", role: .destructive) { clearData = true }
                    } label: { Label("profile.settings", systemImage: "gearshape") }
                }
                if sessionStack.selection != nil {
                    ToolbarItem(placement: .topBarLeading) {
                        Button {
                            sessionStack.showingTerminals = true
                        } label: { Label("sessions.title", systemImage: "square.stack") }
                    }
                }
            }
            .navigationDestination(isPresented: $showLocalSnippets) { SnippetLibraryView(library: localSnippets) }
            .navigationDestination(isPresented: $showThemes) {
                TerminalPresetView()
            }
            .navigationDestination(isPresented: $showKeyboardSettings) {
                TerminalShortcutEditor(accountLayout: .constant(nil))
            }
            .sheet(isPresented: $showAssistantSettings) { TerminalAnalysisSettingsView() }
            #if canImport(CloudSSHRDPShim)
            .fullScreenCover(item: $localDesktop) { profile in
                RemoteDesktopView(profile: profile, readPassword: { configuration?.desktopPassword(for: profile) },
                                  saveFingerprint: { previous, fingerprint in
                    try saveDesktopFingerprint(fingerprint, previous: previous, profile: profile)
                }, firstFrame: { recordLocalDesktopConnection(to: profile) })
            }
            .sheet(item: $editingDesktop) { request in
                LocalDesktopEditor(profile: request.profile, duplicate: request.duplicate,
                                   hasSavedPassword: !request.duplicate && request.profile.flatMap { configuration?.desktopPassword(for: $0) } != nil,
                                   save: saveDesktop)
            }
            .confirmationDialog("common.delete",
                                isPresented: Binding(get: { removingDesktop != nil }, set: { if !$0 { removingDesktop = nil } }),
                                titleVisibility: .visible) {
                if let removingDesktop {
                    Button("common.delete", role: .destructive) { removeDesktop(removingDesktop) }
                }
            } message: {
                if let removingDesktop { Text(verbatim: removingDesktop.name) }
            }
            #endif
            .sheet(item: $editing) { request in
                let hasPassword = !request.duplicate && request.profile.flatMap { configuration?.password(for: $0) } != nil
                ProfileEditor(profile: request.profile, hasSavedPassword: hasPassword,
                              jumpCandidates: configuration?.profiles ?? [], duplicate: request.duplicate, onSave: save)
            }
            .confirmationDialog("profile.clearData", isPresented: $clearData, titleVisibility: .visible) {
                Button("profile.clearData", role: .destructive, action: reset)
                Button("common.cancel", role: .cancel) {}
            } message: { Text("profile.clearDataNote") }
            .alert("storage.saveFailed", isPresented: $writingFailed) {
                Button("common.ok", role: .cancel) {}
            }
            .alert("profile.jumpInUse", isPresented: $jumpProfileInUse) {
                Button("common.ok", role: .cancel) {}
            }
            .task(id: loadAttempt) {
                if loading { await load(attempt: loadAttempt) }
            }
        }
        .id(navigationID)
    }

    private func openSession(_ target: TerminalTarget) {
        let latest: TerminalTarget
        switch target {
        case .local(let profile):
            guard let saved = configuration?.profiles.first(where: { $0.id == profile.id }) else { return }
            latest = .local(saved)
        case .cloud(let row):
            guard cloudDirectory.bound else { return }
            latest = .cloud(cloudDirectory.servers.first(where: { $0.id == row.id }) ?? row)
        }
        if !sessionStack.open(latest) { sessionLimitReached = true }
    }

    private var localSnippets: SnippetLibrary {
        .local(entries: configuration?.snippets ?? [], save: { snippet in
            guard var updated = configuration else { throw LocalProfileError.storageUnavailable }
            try updated.saveSnippet(snippet)
            try persist(updated)
        }, remove: { id in
            guard var updated = configuration else { throw LocalProfileError.storageUnavailable }
            updated.removeSnippet(id: id)
            try persist(updated)
        })
    }

    private func localDirectory(_ current: LocalConfiguration) -> some View {
        LocalServerDirectory(profiles: current.profiles, add: addProfile, edit: { profile in
            editing = ProfileEditorRequest(profile: profile)
        }, remove: removeProfiles, duplicate: { editing = ProfileEditorRequest(profile: $0, duplicate: true) },
                             lastConnected: current.lastConnectedAt, operatingSystem: current.operatingSystem,
                             connect: { openSession(.local($0)) })
    }

    @ViewBuilder
    private func localWorkspace(_ current: LocalConfiguration) -> some View {
        #if canImport(CloudSSHRDPShim)
        VStack(spacing: 0) {
            ServerProtocolHeader(kind: $localKind)
            switch localKind {
            case .ssh: localDirectory(current)
            case .windows:
                LocalServerDirectory(profiles: current.desktops, kind: .windows,
                    add: { editingDesktop = LocalDesktopEditorRequest(profile: nil) },
                    edit: { editingDesktop = LocalDesktopEditorRequest(profile: $0) }, requestRemoval: { removingDesktop = $0 },
                    duplicate: { editingDesktop = LocalDesktopEditorRequest(profile: $0, duplicate: true) },
                    lastConnected: current.lastDesktopConnectedAt, connect: { localDesktop = $0 })
            }
        }
        #else
        localDirectory(current)
        #endif
    }

    private var addLabel: LocalizedStringKey {
        #if canImport(CloudSSHRDPShim)
        if localKind == .windows { return "rdp.add" }
        #endif
        return "profile.add"
    }

    private func addLocalServer() {
        #if canImport(CloudSSHRDPShim)
        if localKind == .windows {
            editingDesktop = LocalDesktopEditorRequest(profile: nil)
            return
        }
        #endif
        addProfile()
    }

    #if canImport(CloudSSHRDPShim)
    private func saveDesktop(_ profile: LocalDesktopProfile, _ password: LocalPasswordUpdate) throws {
        guard var updated = configuration else { throw LocalProfileError.storageUnavailable }
        try updated.saveDesktop(profile)
        switch password {
        case .keep: break
        case .remove: try updated.setDesktopPassword(nil, for: profile)
        case .save(let value): try updated.setDesktopPassword(value, for: profile)
        }
        try persist(updated)
    }

    private func saveDesktopFingerprint(_ fingerprint: String, previous: String?, profile: LocalDesktopProfile) throws {
        guard var updated = configuration else { throw LocalProfileError.storageUnavailable }
        _ = try updated.setDesktopFingerprint(fingerprint, replacing: previous, for: profile)
        try persist(updated)
    }

    private func removeDesktop(_ profile: LocalDesktopProfile) {
        guard var updated = configuration else { return }
        updated.removeDesktop(id: profile.id)
        do { try persist(updated) } catch { writingFailed = true }
    }

    private func recordLocalDesktopConnection(to profile: LocalDesktopProfile) {
        guard var updated = configuration,
              let saved = updated.desktops.first(where: { $0.id == profile.id && $0.address == profile.address
                  && $0.username == profile.username && $0.domain == profile.domain }),
              updated.recordDesktopConnection(to: saved) else { return }
        try? persist(updated)
    }
    #endif

    @ViewBuilder
    private func terminal(_ target: TerminalTarget) -> some View {
        switch target {
        case .local(let profile):
            LocalTerminalView(
                profile: profile,
                readRoute: {
                    guard let configuration else { throw LocalProfileError.storageUnavailable }
                    let route = try configuration.route(to: profile.id)
                    guard route.last == profile else { throw LocalProfileError.invalidJumpRoute }
                    return route
                },
                readPassword: { configuration?.password(for: $0) },
                readPin: { configuration?.fingerprint(for: $0) },
                savePin: { address, fingerprint, previous in
                    guard var updated = configuration else { throw LocalProfileError.storageUnavailable }
                    try updated.setFingerprint(fingerprint, for: address, replacing: previous)
                    try persist(updated)
                },
                didConnect: { passwords in recordLocalConnection(to: profile, passwords: passwords) },
                didDetectOS: { system in
                    guard var updated = configuration, updated.recordOperatingSystem(system, for: profile) else { return }
                    try? persist(updated)
                }
            )
            .environment(\.terminalSnippets, localSnippets)
        case .cloud(let row):
            let deviceID = cloudDirectory.serviceSession?.deviceID
            LocalTerminalView(cloud: row, loadJumps: { try await cloudDirectory.readCloudJumpChain(for: row) },
                              recoverCloud: { signIn in
                                  source = .cloud
                                  sessionStack.showingTerminals = false
                                  if signIn && cloudDirectory.usesManagedAccess { cloudDirectory.renewAccess() }
                                  else if cloudDirectory.bound { cloudDirectory.reload() }
                              },
                              didConnect: { cloudDirectory.recordSSHConnection(row, deviceID: deviceID) }) { publicKey in
                try await cloudDirectory.loadCredential(row, deviceID: deviceID, ephemeralPublicKey: publicKey)
            }
                .environment(\.terminalSnippets, cloudDirectory.snippetLibrary)
                .environment(\.terminalShortcutAccount, TerminalShortcutAccountAccess(load: cloudDirectory.loadTerminalShortcuts,
                                                                                       save: cloudDirectory.saveTerminalShortcuts))
        }
    }

    private func addProfile() { editing = ProfileEditorRequest(profile: nil) }

    private func removeProfiles(_ ids: [UUID]) {
        guard var updated = configuration else { return }
        do {
            try updated.removeProfiles(ids: Set(ids))
            try persist(updated)
        } catch LocalProfileError.jumpProfileInUse {
            jumpProfileInUse = true
        } catch {
            writingFailed = true
        }
    }

    private func retryLoad() {
        loadAttempt = UUID()
        loadingFailed = false
    }

    private func load(attempt: UUID) async {
        // Security.framework is synchronous; even a small Keychain read can block on its service.
        let reader = Task.detached(priority: .userInitiated) {
            try Task.checkCancellation()
            return try KeychainLocalConfiguration().load()
        }
        let result = await withTaskCancellationHandler {
            await reader.result
        } onCancel: {
            reader.cancel()
        }
        guard !Task.isCancelled, attempt == loadAttempt, loading else { return }
        withAnimation(reduceMotion ? nil : .easeOut(duration: 0.24)) {
            switch result {
            case .success(let value): configuration = value
            case .failure: loadingFailed = true
            }
        }
    }

    private func save(_ profile: LocalServerProfile, _ update: LocalPasswordUpdate) throws {
        guard var updated = configuration else { throw LocalProfileError.storageUnavailable }
        try updated.save(profile)
        switch update {
        case .keep: break // LocalConfiguration independently checks target and identity.
        case .remove: try updated.setPassword(nil, for: profile)
        case .save(let value): try updated.setPassword(value, for: profile)
        }
        try persist(updated)
    }

    private func reset() {
        sessionStack = SessionStack()
        source = .local
        editing = nil
        showLocalSnippets = false
        showThemes = false
        showKeyboardSettings = false
        showAssistantSettings = false
        #if canImport(CloudSSHRDPShim)
        localDesktop = nil
        editingDesktop = nil
        removingDesktop = nil
        localKind = .ssh
        #endif
        var failed = false
        do { try cloudDirectory.clearLocalBinding() } catch { failed = true }
        do { try KeychainTerminalAnalysis().remove() } catch { failed = true }
        do {
            try storage.remove()
            UserDefaults.standard.removeObject(forKey: TerminalFontSize.preferenceKey)
            UserDefaults.standard.removeObject(forKey: TerminalThemeLibrary.preferenceKey)
            UserDefaults.standard.removeObject(forKey: TerminalShortcutSettings.preferenceKey)
            UserDefaults.standard.removeObject(forKey: localServerSortKey)
            hideServerAddresses = false
            loadAttempt = UUID()
            configuration = LocalConfiguration()
            loadingFailed = false
        } catch { failed = true }
        if failed { writingFailed = true }
    }

    private func persist(_ updated: LocalConfiguration) throws {
        try storage.save(updated)
        configuration = updated
    }

    private func recordLocalConnection(to profile: LocalServerProfile, passwords: [(LocalServerProfile, String)]) {
        guard var updated = configuration else { return }
        do {
            for (hop, password) in passwords where updated.profiles.contains(hop) && updated.password(for: hop) == nil {
                try updated.setPassword(password, for: hop)
            }
            _ = updated.recordConnection(to: profile)
            if updated != configuration { try persist(updated) }
        } catch {
            writingFailed = true
        }
    }
}

private struct ProfileEditorRequest: Identifiable {
    let id = UUID()
    let profile: LocalServerProfile?
    var duplicate = false
}

#if canImport(CloudSSHRDPShim)
private struct LocalDesktopEditorRequest: Identifiable {
    let id = UUID()
    let profile: LocalDesktopProfile?
    var duplicate = false
}
#endif

enum LocalPasswordUpdate { case keep, remove, save(String) }

private struct ProfileEditor: View {
    @Environment(\.dismiss) private var dismiss
    @State private var name: String
    @State private var host: String
    @State private var port: String
    @State private var username: String
    @State private var authentication: LocalSSHAuthentication
    @State private var jumpServerID: UUID?
    @State private var tags: String
    @State private var newPassword = ""
    @State private var issue: LocalizedStringKey?
    @Environment(\.scenePhase) private var phase
    @Environment(\.dynamicTypeSize) private var textSize

    private let profile: LocalServerProfile?
    private let hasSavedPassword: Bool
    private let jumpCandidates: [LocalServerProfile]
    private let duplicate: Bool
    private let onSave: (LocalServerProfile, LocalPasswordUpdate) throws -> Void

    init(profile: LocalServerProfile?, hasSavedPassword: Bool, jumpCandidates: [LocalServerProfile], duplicate: Bool,
         onSave: @escaping (LocalServerProfile, LocalPasswordUpdate) throws -> Void) {
        self.profile = profile
        self.hasSavedPassword = hasSavedPassword
        self.duplicate = duplicate
        self.jumpCandidates = jumpCandidates.filter { duplicate || $0.id != profile?.id }.sorted {
            $0.name.localizedStandardCompare($1.name) == .orderedAscending
        }
        self.onSave = onSave
        _name = State(initialValue: profile?.name ?? "")
        _host = State(initialValue: profile?.address.host.value ?? "")
        _port = State(initialValue: profile.map { String($0.address.port) } ?? "22")
        _username = State(initialValue: profile?.username ?? "")
        _authentication = State(initialValue: profile?.authentication ?? .password)
        _jumpServerID = State(initialValue: profile?.jumpServerID)
        _tags = State(initialValue: profile?.tags.joined(separator: ", ") ?? "")
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("profile.connectionDetails") {
                    TextField("profile.name", text: $name)
                    if textSize.isAccessibilitySize {
                        hostField
                        portField
                    } else {
                        HStack(alignment: .top, spacing: 12) {
                            hostField
                            Divider()
                            portField.frame(width: 68, alignment: .leading)
                        }
                    }
                    TextField("profile.tags", text: $tags).autocorrectionDisabled()
                }
                Section {
                    TextField("profile.username", text: $username)
                        .textInputAutocapitalization(.never).autocorrectionDisabled().privacySensitive()
                    Picker("profile.authentication", selection: $authentication) {
                        Text("auth.password").tag(LocalSSHAuthentication.password)
                        Text("auth.privateKey").tag(LocalSSHAuthentication.publicKey)
                        Text("auth.keyboardInteractive").tag(LocalSSHAuthentication.keyboardInteractive)
                        Text("auth.none").tag(LocalSSHAuthentication.none)
                    }
                    if authentication == .password {
                        SecureField("auth.password", text: $newPassword).privacySensitive()
                            .textContentType(.password).textInputAutocapitalization(.never).autocorrectionDisabled()
                    }
                } header: {
                    Text("profile.loginDetails")
                } footer: {
                    if authentication == .password {
                        Text(canKeepPassword ? "profile.sshSavedPasswordNote" : "profile.passwordStorageNote")
                    }
                    if authentication == .publicKey { Text("profile.privateKeyNote") }
                    if authentication == .keyboardInteractive { Text("auth.interactiveProfileNote") }
                }
                if !jumpCandidates.isEmpty {
                    Section {
                        Picker("profile.jumpHost", selection: $jumpServerID) {
                            Text("terminal.direct").tag(nil as UUID?)
                            ForEach(jumpCandidates) { candidate in
                                Text(verbatim: candidate.name).tag(Optional(candidate.id))
                            }
                        }
                    } footer: {
                        Text("profile.jumpNote")
                    }
                }
                if let issue { Text(issue).foregroundStyle(.red).multilineTextAlignment(.center).frame(maxWidth: .infinity) }
            }
            .scrollDismissesKeyboard(.interactively)
            .navigationTitle(LocalizedStringKey(duplicate ? "profile.duplicate" : (profile == nil ? "profile.add" : "profile.edit")))
            .navigationBarTitleDisplayMode(.inline)
            .onChange(of: phase) { _, value in if value != .active { newPassword = "" } }
            .onChange(of: authentication) { _, value in if value != .password { newPassword = "" } }
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("common.cancel", action: { dismiss() })
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("common.save", action: save)
                }
            }
        }
    }

    private var canKeepPassword: Bool {
        guard hasSavedPassword, let profile, let address = try? SSHAddress(host: host, port: port) else { return false }
        return profile.address == address && profile.username == username
    }

    private var hostField: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text("profile.host").font(.caption).foregroundStyle(.secondary).accessibilityHidden(true)
            TextField("profile.host", text: $host, prompt: Text(verbatim: "ssh.example.net"))
                .textInputAutocapitalization(.never).autocorrectionDisabled()
        }
    }

    private var portField: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text("profile.port").font(.caption).foregroundStyle(.secondary).accessibilityHidden(true)
            TextField("profile.port", text: $port).keyboardType(.numberPad).monospacedDigit()
        }
    }

    private func save() {
        do {
            let profile = try LocalServerProfile(
                id: (duplicate ? nil : profile?.id) ?? UUID(), name: name, address: SSHAddress(host: host, port: port),
                username: username, authentication: authentication, jumpServerID: jumpServerID,
                tags: tags.split(whereSeparator: { $0 == "," || $0 == "，" }).map(String.init)
            )
            let update: LocalPasswordUpdate = if authentication == .password && !newPassword.isEmpty { .save(newPassword) }
                else { .keep }
            try onSave(profile, update)
            newPassword = ""
            dismiss()
        } catch LocalProfileError.invalidName {
            issue = "profile.invalidName"
        } catch LocalProfileError.invalidHost {
            issue = "profile.invalidHost"
        } catch LocalProfileError.invalidPort {
            issue = "profile.invalidPort"
        } catch LocalProfileError.invalidUsername {
            issue = "profile.invalidUsername"
        } catch LocalProfileError.invalidTags {
            issue = "profile.invalidTags"
        } catch LocalProfileError.invalidJumpRoute {
            issue = "terminal.invalidJumpRoute"
        } catch {
            issue = "storage.saveFailed"
        }
    }
}
