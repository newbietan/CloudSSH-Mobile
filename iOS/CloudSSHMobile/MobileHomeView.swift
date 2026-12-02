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
    @State private var source: WorkspaceSource = .local
    @State private var navigationID = UUID()
    @State private var clearData = false

    private let storage = KeychainLocalConfiguration()
    private var loading: Bool { configuration == nil && !loadingFailed }

    var body: some View {
        NavigationStack {
            ZStack {
                if let configuration {
                    ServerWorkspace(source: $source) { selection in
                        switch selection {
                        case .local: localDirectory(configuration)
                        case .cloud: InstanceDiscoveryView(model: cloudDirectory)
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
                        Button(action: addProfile) { Label("profile.add", systemImage: "plus") }
                    }
                }
                ToolbarItem(placement: .topBarLeading) {
                    Menu {
                        Button("profile.clearData", systemImage: "trash", role: .destructive) { clearData = true }
                    } label: { Label("profile.settings", systemImage: "gearshape") }
                }
            }
            .sheet(item: $editing) { request in
                let hasPassword = request.profile.flatMap { configuration?.password(for: $0) } != nil
                ProfileEditor(profile: request.profile, hasSavedPassword: hasPassword, onSave: save)
            }
            .confirmationDialog("profile.clearData", isPresented: $clearData, titleVisibility: .visible) {
                Button("profile.clearData", role: .destructive, action: reset)
                Button("common.cancel", role: .cancel) {}
            } message: { Text("profile.clearDataNote") }
            .alert("storage.saveFailed", isPresented: $writingFailed) {
                Button("common.ok", role: .cancel) {}
            }
            .task(id: loadAttempt) {
                if loading { await load(attempt: loadAttempt) }
            }
        }
        .id(navigationID)
        .onOpenURL { url in
            guard url.absoluteString.hasPrefix(MobilePairingInvite.link + "?") else { return }
            editing = nil
            clearData = false
            cloudDirectory.offer(url.absoluteString)
            source = .cloud
            // A same-phone invitation must open the cloud workspace, even over a pushed screen.
            navigationID = UUID()
        }
    }

    private func localDirectory(_ current: LocalConfiguration) -> some View {
        LocalServerDirectory(profiles: current.profiles, add: addProfile, edit: { profile in
            editing = ProfileEditorRequest(profile: profile)
        }, remove: removeProfiles) { profile in
            LocalTerminalView(
                profile: profile,
                readPassword: { configuration?.password(for: profile) },
                readPin: { configuration?.fingerprint(for: profile.address) },
                savePin: { fingerprint, previous in
                    guard var updated = configuration else { throw LocalProfileError.storageUnavailable }
                    try updated.setFingerprint(fingerprint, for: profile.address, replacing: previous)
                    try persist(updated)
                }
            )
        }
    }

    private func addProfile() { editing = ProfileEditorRequest(profile: nil) }

    private func removeProfiles(_ ids: [UUID]) {
        guard var updated = configuration else { return }
        for id in ids { updated.removeProfile(id: id) }
        do { try persist(updated) } catch { writingFailed = true }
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
        do {
            try cloudDirectory.clearLocalBinding()
            try storage.remove()
            UserDefaults.standard.removeObject(forKey: TerminalFontSize.preferenceKey)
            loadAttempt = UUID()
            configuration = LocalConfiguration()
            loadingFailed = false
            source = .local
        } catch { writingFailed = true }
    }

    private func persist(_ updated: LocalConfiguration) throws {
        try storage.save(updated)
        configuration = updated
    }
}

private struct ProfileEditorRequest: Identifiable {
    let id = UUID()
    let profile: LocalServerProfile?
}

private enum LocalPasswordUpdate { case keep, remove, save(String) }
private enum LocalPasswordChoice: String, Hashable { case keep, remove, save }

private struct ProfileEditor: View {
    @Environment(\.dismiss) private var dismiss
    @State private var name: String
    @State private var host: String
    @State private var port: String
    @State private var username: String
    @State private var authentication: LocalSSHAuthentication
    @State private var passwordChoice: LocalPasswordChoice
    @State private var newPassword = ""
    @State private var issue: LocalizedStringKey?
    @Environment(\.scenePhase) private var phase
    @Environment(\.dynamicTypeSize) private var textSize

    private let profile: LocalServerProfile?
    private let hasSavedPassword: Bool
    private let onSave: (LocalServerProfile, LocalPasswordUpdate) throws -> Void

    init(profile: LocalServerProfile?, hasSavedPassword: Bool, onSave: @escaping (LocalServerProfile, LocalPasswordUpdate) throws -> Void) {
        self.profile = profile
        self.hasSavedPassword = hasSavedPassword
        self.onSave = onSave
        _passwordChoice = State(initialValue: hasSavedPassword ? .keep : .remove)
        _name = State(initialValue: profile?.name ?? "")
        _host = State(initialValue: profile?.address.host.value ?? "")
        _port = State(initialValue: profile.map { String($0.address.port) } ?? "22")
        _username = State(initialValue: profile?.username ?? "")
        _authentication = State(initialValue: profile?.authentication ?? .password)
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
                }
                Section {
                    TextField("profile.username", text: $username)
                        .textInputAutocapitalization(.never).autocorrectionDisabled().privacySensitive()
                    Picker("profile.authentication", selection: $authentication) {
                        Text("auth.password").tag(LocalSSHAuthentication.password)
                        Text("auth.none").tag(LocalSSHAuthentication.none)
                    }
                    if authentication == .password {
                        Picker("profile.passwordStorage", selection: $passwordChoice) {
                            if hasSavedPassword { Text("profile.keepPassword").tag(LocalPasswordChoice.keep) }
                            Text("profile.noPasswordStorage").tag(LocalPasswordChoice.remove)
                            Text("profile.storePassword").tag(LocalPasswordChoice.save)
                        }
                        if passwordChoice == .save {
                            SecureField("auth.password", text: $newPassword).privacySensitive()
                                .textContentType(.password).textInputAutocapitalization(.never).autocorrectionDisabled()
                        }
                    }
                } header: {
                    Text("profile.loginDetails")
                } footer: {
                    if authentication == .password { Text("profile.passwordStorageNote") }
                }
                if let issue { Text(issue).foregroundStyle(.red).multilineTextAlignment(.center).frame(maxWidth: .infinity) }
            }
            .scrollDismissesKeyboard(.interactively)
            .navigationTitle(LocalizedStringKey(profile == nil ? "profile.add" : "profile.edit"))
            .navigationBarTitleDisplayMode(.inline)
            .onChange(of: phase) { _, value in if value != .active { newPassword = ""; passwordChoice = hasSavedPassword ? .keep : .remove } }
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
                id: profile?.id ?? UUID(), name: name, address: SSHAddress(host: host, port: port),
                username: username, authentication: authentication
            )
            let update: LocalPasswordUpdate = if authentication != .password { .remove }
                else if passwordChoice == .save { .save(newPassword) }
                else if passwordChoice == .keep { .keep }
                else { .remove }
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
        } catch {
            issue = "storage.saveFailed"
        }
    }
}
