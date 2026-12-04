import CloudSSHMobileCore
import CoreTransferable
import SwiftUI
import UniformTypeIdentifiers

struct CloudWindowsProfileEditor: View {
    enum Mode: Identifiable {
        case add
        case edit(CloudWindowsServer)
        case duplicate(CloudWindowsServer)

        var id: String {
            switch self {
            case .add: "new-windows-profile"
            case .edit(let server): "edit-\(server.id)"
            case .duplicate(let server): "duplicate-\(server.id)"
            }
        }

        var source: CloudWindowsServer? {
            switch self {
            case .add: nil
            case .edit(let server), .duplicate(let server): server
            }
        }

        var editsSource: Bool {
            if case .edit = self { return true }
            return false
        }

        var title: LocalizedStringKey {
            switch self {
            case .add: "rdp.add"
            case .edit: "profile.edit"
            case .duplicate: "cloud.profileDuplicate"
            }
        }
    }

    let mode: Mode
    let load: @MainActor (CloudWindowsServer) async throws -> CloudWindowsProfileDetails
    let save: @MainActor (CloudWindowsProfileDetails?, CloudWindowsProfileDraft) async throws -> Void

    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var phase
    @State private var loaded: CloudWindowsProfileDetails?
    @State private var name = ""
    @State private var route = CloudWindowsServer.Route.direct
    @State private var host = ""
    @State private var port = "3389"
    @State private var tags = ""
    @State private var username = ""
    @State private var domain = ""
    @State private var password = ""
    @State private var clientID = ""
    @State private var clientSecret = ""
    @State private var loginEdit = SecretEdit.replace
    @State private var accessEdit = SecretEdit.clear
    @State private var error: LocalizedStringKey?
    @State private var loading = false
    @State private var loadID = UUID()
    @State private var write: Task<Void, Never>?

    private enum SecretEdit: Hashable { case keep, replace, clear }

    var body: some View {
        NavigationStack {
            Group {
                if mode.source != nil && loaded == nil {
                    CenteredPage {
                        if let error, !loading {
                            Text(error).foregroundStyle(.secondary)
                            Button("common.retry") { loadID = UUID() }.workspaceAction()
                        } else {
                            CenteredProgress(title: "cloud.loadingDirectory")
                        }
                    }
                } else {
                    Form {
                        targetFields
                        loginFields
                        if route == .tunnel { accessFields }
                        if let error { Text(error).foregroundStyle(.secondary) }
                    }
                    .disabled(write != nil)
                }
            }
            .navigationTitle(mode.title)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("common.cancel") { dismiss() }.disabled(write != nil)
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("common.save", action: commit)
                        .disabled(!canSave)
                }
            }
        }
        .task(id: loadID) { await refresh() }
        .onChange(of: route) { _, _ in
            clearSecrets()
            if route != .tunnel { accessEdit = .clear }
        }
        .onChange(of: sameTarget) { _, same in
            guard previous != nil, !same else { return }
            clearSecrets()
            if loginEdit == .keep { loginEdit = .replace }
            if accessEdit == .keep { accessEdit = .clear }
        }
        .onChange(of: loginEdit) { _, _ in password = "" }
        .onChange(of: accessEdit) { _, _ in clientID = ""; clientSecret = "" }
        .onChange(of: phase) { _, phase in if phase != .active { clearSecrets() } }
        .interactiveDismissDisabled(write != nil)
        .onDisappear { write?.cancel(); clearSecrets() }
    }

    private var targetFields: some View {
        Section {
            TextField("profile.name", text: $name)
            Picker("rdp.route", selection: $route) {
                Text("terminal.direct").tag(CloudWindowsServer.Route.direct)
                Text("rdp.tunnel").tag(CloudWindowsServer.Route.tunnel)
                Text("rdp.connector").tag(CloudWindowsServer.Route.connector)
            }
            if route != .connector {
                TextField("profile.host", text: $host)
                    .keyboardType(.URL).textInputAutocapitalization(.never).autocorrectionDisabled()
            }
            if route == .direct { TextField("profile.port", text: $port).keyboardType(.numberPad) }
            TextField("profile.tags", text: $tags).autocorrectionDisabled()
        } header: { Text("profile.connectionDetails") }
        footer: {
            if previous?.server.fingerprint != nil && !sameTarget { Text("rdp.targetChangesPin") }
        }
    }

    private var loginFields: some View {
        Section {
            if mode.editsSource {
                Picker("rdp.savedLogin", selection: $loginEdit) {
                    if sameTarget && previous?.server.hasLogin == true { Text("rdp.keepSaved").tag(SecretEdit.keep) }
                    Text("rdp.replaceSaved").tag(SecretEdit.replace)
                    Text("common.remove").tag(SecretEdit.clear)
                }
            }
            if loginEdit == .keep, let username = previous?.username {
                LabeledContent("rdp.username", value: username)
                if let domain = previous?.domain, !domain.isEmpty {
                    LabeledContent("rdp.domain", value: domain)
                }
            } else if loginEdit == .replace {
                TextField("rdp.username", text: $username).textInputAutocapitalization(.never).autocorrectionDisabled()
                TextField("rdp.domain", text: $domain).textInputAutocapitalization(.never).autocorrectionDisabled()
                SecureField("auth.password", text: $password).textContentType(.password).privacySensitive()
            }
        } header: {
            Text("profile.loginDetails")
        } footer: {
            if case .duplicate = mode { Text("rdp.copyProfileNote") }
        }
    }

    private var previous: CloudWindowsProfileDetails? { mode.editsSource ? loaded : nil }

    private var canSave: Bool {
        guard phase == .active, write == nil, mode.source == nil || loaded != nil else { return false }
        return loginEdit != .replace || (!username.isEmpty && !password.isEmpty)
    }

    private var accessFields: some View {
        Section("rdp.accessServiceToken") {
            Picker("rdp.accessServiceToken", selection: $accessEdit) {
                if sameTarget && previous?.server.hasAccessToken == true { Text("rdp.keepSaved").tag(SecretEdit.keep) }
                Text("rdp.replaceSaved").tag(SecretEdit.replace)
                Text("rdp.accessNone").tag(SecretEdit.clear)
            }
            if accessEdit == .replace {
                TextField("rdp.accessClientID", text: $clientID)
                    .textInputAutocapitalization(.never).autocorrectionDisabled().privacySensitive()
                SecureField("rdp.accessClientSecret", text: $clientSecret).privacySensitive()
            }
        }
    }

    private var sameTarget: Bool {
        guard let old = previous?.server, old.route == route else { return false }
        guard route != .connector else { return true }
        guard (try? SSHHost(host).value) == old.host else { return false }
        return route != .direct || Int(port) == (old.port ?? 3389)
    }

    private func refresh() async {
        guard loaded == nil, let server = mode.source else { return }
        loading = true
        error = nil
        defer { loading = false }
        do {
            let details = try await load(server)
            try Task.checkCancellation()
            name = mode.editsSource ? details.server.name : copyName(details.server.name)
            route = details.server.route
            host = details.server.host
            port = String(details.server.port ?? 3389)
            tags = details.server.tags.joined(separator: ", ")
            username = details.username ?? ""
            domain = details.domain ?? ""
            loginEdit = mode.editsSource ? (details.server.hasLogin ? .keep : .clear) : .replace
            accessEdit = mode.editsSource && details.server.hasAccessToken == true ? .keep : .clear
            loaded = details
        } catch { if !Task.isCancelled { self.error = windowsProfileIssue(error) } }
    }

    private func copyName(_ original: String) -> String {
        let format = String(localized: "cloud.profileCopyName")
        var stem = original
        while String(format: format, stem).utf16.count > 64 && !stem.isEmpty { stem.removeLast() }
        return String(format: format, stem)
    }

    private func commit() {
        guard canSave else { return }
        let previous = previous
        let draft: CloudWindowsProfileDraft
        do {
            let parsedPort: Int? = route == .direct ? Int(port.trimmingCharacters(in: .whitespaces)) : nil
            if route == .direct && parsedPort == nil { throw LocalProfileError.invalidPort }
            let login: CloudWindowsProfileDraft.LoginChange = switch loginEdit {
            case .keep: .keep
            case .clear: .clear
            case .replace: .replace(username: username, domain: domain, password: password)
            }
            let access: CloudWindowsProfileDraft.AccessChange = switch accessEdit {
            case .keep: .keep
            case .clear: .clear
            case .replace: .replace(clientID: clientID, clientSecret: clientSecret)
            }
            let tagList = tags.split(separator: ",").map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.isEmpty }
            draft = try CloudWindowsProfileDraft(name: name, route: route, host: route == .connector ? "" : host,
                                                  port: parsedPort, tags: tagList, login: login, access: access)
        } catch {
            self.error = windowsProfileIssue(error)
            return
        }
        clearSecrets()
        error = nil
        write = Task { @MainActor in
            defer { write = nil }
            do { try await save(previous, draft); if !Task.isCancelled { dismiss() } }
            catch { if !Task.isCancelled { self.error = windowsProfileIssue(error) } }
        }
    }

    private func clearSecrets() { password = ""; clientID = ""; clientSecret = "" }
}

struct CloudWindowsFingerprintView: View {
    let server: CloudWindowsServer
    var observe: (@MainActor () async throws -> String)? = nil
    let save: @MainActor (String) async throws -> Void
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var phase
    @State private var input = ""
    @State private var confirmed = false
    @State private var error: LocalizedStringKey?
    @State private var write: Task<Void, Never>?

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    Text(verbatim: server.name).font(.headline)
                    if server.route != .connector {
                        Text(verbatim: displayEndpoint(server.host, port: server.port)).font(.footnote.monospaced())
                    }
                    if let previous = server.fingerprint {
                        LabeledContent("rdp.currentPin") {
                            Text(verbatim: previous).font(.footnote.monospaced()).textSelection(.enabled)
                        }
                    }
                }
                Section {
                    if let observe {
                        WindowsCertificateObservation(observe: observe, apply: { input = $0 })
                    }
                    TextField("rdp.pin", text: $input, axis: .vertical).font(.body.monospaced())
                        .textInputAutocapitalization(.never).autocorrectionDisabled()
                    Toggle("rdp.pinCompared", isOn: $confirmed)
                } footer: { Text("rdp.pinNote") }
                if let error { Text(error).foregroundStyle(.secondary) }
            }
            .disabled(write != nil)
            .navigationTitle("rdp.verifyPin")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("common.cancel") { dismiss() }.disabled(write != nil)
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("common.save", action: commit)
                        .disabled(!confirmed || fingerprint == nil || fingerprint == server.fingerprint || write != nil || phase != .active)
                }
            }
        }
        .onChange(of: input) { _, _ in confirmed = false }
        .interactiveDismissDisabled(write != nil)
        .onDisappear { write?.cancel() }
    }

    private var fingerprint: String? { try? LocalDesktopProfile.normalizedFingerprint(input) }

    private func commit() {
        guard let fingerprint, confirmed, fingerprint != server.fingerprint, phase == .active, write == nil else { return }
        write = Task { @MainActor in
            defer { write = nil }
            do { try await save(fingerprint); if !Task.isCancelled { dismiss() } }
            catch { if !Task.isCancelled { self.error = windowsProfileIssue(error) } }
        }
    }
}

struct WindowsCertificateObservation: View {
    private let address: SSHAddress?
    private let observe: (@MainActor () async throws -> String)?
    private let applyTitle: LocalizedStringKey
    let apply: (String) -> Void
    @Environment(\.scenePhase) private var phase
    @State private var observed: String?
    @State private var failed = false
    @State private var readID: UUID?
    @State private var reading: Task<Void, Never>?

    init(address: SSHAddress?, applyTitle: LocalizedStringKey = "rdp.useObservedFingerprint",
         observe: @escaping @MainActor (SSHAddress) async throws -> String,
         apply: @escaping (String) -> Void) {
        self.address = address
        self.applyTitle = applyTitle
        self.observe = address.map { target in { @MainActor in try await observe(target) } }
        self.apply = apply
    }

    init(observe: @escaping @MainActor () async throws -> String, apply: @escaping (String) -> Void) {
        self.address = nil
        self.applyTitle = "rdp.useObservedFingerprint"
        self.observe = observe
        self.apply = apply
    }

    var body: some View {
        Group {
            if reading != nil {
                ProgressView("rdp.readingFingerprint")
            } else {
                Button("rdp.readFingerprint", systemImage: "checkmark.shield", action: read)
                    .disabled(observe == nil || phase != .active)
            }
            if let observed {
                LabeledContent("rdp.observedFingerprint") {
                    Text(verbatim: observed).font(.footnote.monospaced()).textSelection(.enabled)
                }
                Button(applyTitle) { apply(observed) }.disabled(phase != .active)
            }
            if failed { Text("rdp.fingerprintReadFailed").font(.footnote).foregroundStyle(.secondary) }
        }
        .onChange(of: address) { _, _ in reset() }
        .onChange(of: phase) { _, phase in if phase == .background { reset() } }
        .onDisappear(perform: reset)
    }

    private func read() {
        guard let observe, reading == nil, phase == .active else { return }
        observed = nil
        failed = false
        let id = UUID()
        readID = id
        reading = Task { @MainActor in
            defer { if readID == id { reading = nil; readID = nil } }
            do {
                let value = try await observe()
                guard readID == id, !Task.isCancelled else { return }
                observed = value
            } catch { if readID == id, !Task.isCancelled { failed = true } }
        }
    }

    private func reset() {
        readID = nil
        reading?.cancel()
        reading = nil
        observed = nil
        failed = false
    }
}

struct CloudWindowsConnectorView: View {
    let server: CloudWindowsServer
    let load: @MainActor () async throws -> CloudWindowsConnectorStatus
    let revoke: @MainActor (CloudWindowsConnectorStatus) async throws -> Void
    let download: @MainActor () async throws -> MobileWindowsConnectorSetup
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var phase
    @State private var status: CloudWindowsConnectorStatus?
    @State private var error: LocalizedStringKey?
    @State private var refreshID = UUID()
    @State private var confirming = false
    @State private var write: Task<Void, Never>?
    @State private var archive: ConnectorArchiveExport?
    @State private var exporting = false
    @State private var preparing = false

    var body: some View {
        NavigationStack {
            Form {
                Section { Text(verbatim: server.name).font(.headline) }
                if let status {
                    Section {
                        LabeledContent { Text(stateTitle(status.state)) } label: { Text("rdp.connectorStatus") }
                        if let label = status.label { LabeledContent("profile.name", value: label) }
                        if let fingerprint = status.fingerprint {
                            Text(verbatim: fingerprint).font(.footnote.monospaced()).textSelection(.enabled)
                        }
                        if let origin = status.origin { LabeledContent("cloud.instance", value: origin) }
                        if let expires = status.expires {
                            LabeledContent("rdp.connectorExpires") {
                                Text(Date(timeIntervalSince1970: Double(expires) / 1_000), style: .relative)
                            }
                        }
                    }
                    if server.hasLogin && (status.state == .unbound || status.state == .waiting) {
                        Section {
                            if preparing {
                                ProgressView("rdp.preparingConnector")
                                Button("common.cancel", role: .cancel) { write?.cancel() }
                            } else {
                                Button("rdp.downloadConnector", systemImage: "arrow.down.circle", action: makeArchive)
                                    .disabled(write != nil || phase != .active)
                            }
                        } footer: { Text("rdp.connectorSetupNote") }
                    }
                    if status.canRevoke {
                        Button("rdp.connectorRevoke", role: .destructive) { confirming = true }
                            .disabled(write != nil || phase != .active)
                    }
                } else if error == nil {
                    CenteredProgress(title: "cloud.loadingDirectory")
                }
                if archive?.setup.isUnsignedPreview == true {
                    Text("rdp.connectorUnsignedPreview").foregroundStyle(.secondary)
                }
                if let error {
                    Text(error).foregroundStyle(.secondary)
                    Button("common.retry") { refreshID = UUID() }.disabled(write != nil)
                }
            }
            .navigationTitle("rdp.connector")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) { Button("common.done") { dismiss() }.disabled(write != nil) }
            }
            .confirmationDialog("rdp.connectorRevoke", isPresented: $confirming, titleVisibility: .visible) {
                Button("rdp.connectorRevoke", role: .destructive, action: commit)
                Button("common.cancel", role: .cancel) {}
            } message: { Text("rdp.connectorRevokeNote") }
        }
        .task(id: refreshID) {
            error = nil
            status = nil
            do { let updated = try await load(); if !Task.isCancelled { status = updated } }
            catch { if !Task.isCancelled { self.error = windowsProfileIssue(error) } }
        }
        .refreshable { if write == nil { refreshID = UUID() } }
        .fileExporter(isPresented: $exporting, item: archive, contentTypes: [.zip],
                      defaultFilename: archive?.setup.filename, onCompletion: { result in
            archive = nil
            if case .failure = result { error = "rdp.connectorExportFailed" }
        }, onCancellation: { archive = nil })
        .interactiveDismissDisabled(write != nil || exporting)
        .onDisappear { write?.cancel(); archive = nil }
    }

    private func stateTitle(_ state: CloudWindowsConnectorStatus.State) -> LocalizedStringKey {
        switch state {
        case .unbound: "rdp.connectorUnbound"
        case .waiting: "rdp.connectorWaiting"
        case .online: "rdp.connectorOnline"
        case .offline: "rdp.connectorOffline"
        case .otherOrigin: "rdp.connectorOtherOrigin"
        }
    }

    private func commit() {
        guard let status, status.canRevoke, write == nil, phase == .active else { return }
        write = Task { @MainActor in
            defer { write = nil }
            do { try await revoke(status); if !Task.isCancelled { dismiss() } }
            catch { if !Task.isCancelled { self.error = windowsProfileIssue(error) } }
        }
    }

    private func makeArchive() {
        guard let status, server.hasLogin, status.state == .unbound || status.state == .waiting,
              write == nil, phase == .active else { return }
        error = nil
        archive = nil
        preparing = true
        write = Task { @MainActor in
            defer { write = nil; preparing = false }
            do {
                let setup = try await download()
                guard !Task.isCancelled, phase == .active else { return }
                archive = ConnectorArchiveExport(setup: setup)
                exporting = true
                refreshID = UUID()
            } catch {
                if !Task.isCancelled {
                    switch error as? MobileCloudError {
                    case .serverChanged, .unauthorized: self.error = windowsProfileIssue(error)
                    default: self.error = "rdp.connectorDownloadFailed"
                    }
                }
            }
        }
    }
}

private struct ConnectorArchiveExport: Transferable {
    let setup: MobileWindowsConnectorSetup

    static var transferRepresentation: some TransferRepresentation {
        FileRepresentation(exportedContentType: .zip) { SentTransferredFile($0.setup.fileURL) }
    }
}

func windowsProfileIssue(_ error: any Error) -> LocalizedStringKey {
    switch error as? LocalProfileError {
    case .invalidFingerprint: return "rdp.invalidPin"
    case .invalidHost: return "profile.invalidHost"
    case .invalidPort: return "profile.invalidPort"
    case .some: return "rdp.invalidProfile"
    case nil: break
    }
    switch error as? MobileCloudError {
    case .serverChanged: return "cloud.serverChanged"
    case .unauthorized: return "cloud.unauthorized"
    case .credentialRequired: return "rdp.needsLogin"
    case .unavailable: return "cloud.unavailable"
    default: return "cloud.failed"
    }
}
