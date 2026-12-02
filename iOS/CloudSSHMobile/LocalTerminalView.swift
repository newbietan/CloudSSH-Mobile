import CloudSSHDirectSSH
import CloudSSHMobileCore
import CloudSSHMobileTerminal
import SwiftUI

struct LocalTerminalView: View {
    @Environment(\.scenePhase) private var scenePhase
    @AppStorage(TerminalFontSize.preferenceKey) private var fontPoints = TerminalFontSize.standard
    @State private var widthMode = TerminalWidthMode.fit
    @StateObject private var connection = LocalTerminalConnection()
    @State private var password = ""
    @State private var showFiles = false
    @State private var credentialTask: Task<Void, Never>?
    @State private var credentialAttempt: UUID?
    @State private var credentialMessage: LocalizedStringKey?

    private let profile: LocalServerProfile?
    private let cloud: CloudServer?
    private let readPin: () -> SSHFingerprint?
    private let readPassword: () -> String?
    private let savePin: (SSHFingerprint, SSHFingerprint?) throws -> Void
    private let loadCloud: (@MainActor () async throws -> MobileSSHCredential)?

    init(profile: LocalServerProfile, readPassword: @escaping () -> String?, readPin: @escaping () -> SSHFingerprint?,
         savePin: @escaping (SSHFingerprint, SSHFingerprint?) throws -> Void) {
        self.profile = profile
        self.readPassword = readPassword
        self.readPin = readPin
        self.savePin = savePin
        cloud = nil
        loadCloud = nil
    }

    init(cloud: CloudServer, load: @escaping @MainActor () async throws -> MobileSSHCredential) {
        self.cloud = cloud
        loadCloud = load
        profile = nil
        readPassword = { nil }
        readPin = { nil }
        savePin = { _, _ in throw LocalProfileError.trustConflict }
    }

    var body: some View {
        Group {
            if let trust = connection.pendingTrust, let profile {
                trustPrompt(trust, profile: profile)
            } else if connection.connecting || connection.ready || connection.hasOutput {
                VStack(spacing: 0) {
                    sessionStatus
                    connection.surface.content(fontPoints: fontPoints, widthMode: widthMode,
                        positionLabel: String(localized: "terminal.horizontalPosition")) { fontPoints = $0 }
                        .id(ObjectIdentifier(connection.surface))
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                }
            } else {
                SSHConnectionSetup(name: serverName, endpoint: endpoint, status: connection.status,
                                   login: loginField, waitingForCredential: credentialAttempt != nil,
                                   message: credentialMessage, canConnect: scenePhase == .active,
                                   password: $password, connect: connect, cancel: stop)
            }
        }
        .navigationTitle(connection.connecting || connection.ready || connection.hasOutput
                         ? Text(verbatim: serverName) : Text("terminal.connectionTitle"))
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            if connection.ready {
                ToolbarItemGroup(placement: .topBarTrailing) {
                    Button {
                        connection.surface.dismissKeyboard()
                        showFiles = true
                    } label: { Label("sftp.title", systemImage: "folder") }
                    displayMenu
                    Menu {
                        Button("terminal.showKeyboard", systemImage: "keyboard", action: connection.surface.focusKeyboard)
                        Button("terminal.hideKeyboard", systemImage: "keyboard.chevron.compact.down", action: connection.surface.dismissKeyboard)
                        Button("terminal.disconnect", role: .destructive, action: stop)
                    } label: { Label("terminal.actions", systemImage: "ellipsis.circle") }
                }
            } else if connection.connecting || connection.hasOutput {
                ToolbarItem(placement: .topBarTrailing) {
                    Button(LocalizedStringKey(connection.connecting ? "common.cancel" : "terminal.reconnect"), action: stop)
                }
            }
        }
        .sheet(isPresented: $showFiles) {
            if let session = connection.activeSession { LocalFilesView(session: session) }
        }
        .onChange(of: connection.ready) { _, ready in if !ready { showFiles = false } }
        .onChange(of: scenePhase, initial: true) { _, phase in
            connection.acceptUserInput = phase == .active
            if phase != .active { password = "" }
            if phase == .background { stop() }
        }
        .onDisappear(perform: stop)
    }

    private var serverName: String { profile?.name ?? cloud?.name ?? "CloudSSH" }

    private var endpoint: String {
        if let profile { return profile.address.displayText }
        if let cloud { return displayEndpoint(cloud.host, port: cloud.port) }
        return ""
    }

    private var loginField: SSHConnectionSetup.Login {
        guard profile?.authentication == .password else { return .none }
        return readPassword() == nil ? .password : .savedPassword
    }

    private var sessionStatus: some View {
        let route = Label("terminal.direct", systemImage: "cable.connector").font(.footnote.weight(.semibold))
        let status = Text(connection.status).font(.footnote).foregroundStyle(.secondary)
        return ViewThatFits(in: .horizontal) {
            HStack(spacing: 12) { route.fixedSize(); Spacer(minLength: 0); status.fixedSize() }
            VStack(alignment: .leading, spacing: 3) { route; status }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, 14)
        .padding(.vertical, 7)
        .background(Color(uiColor: .secondarySystemBackground))
        .accessibilityElement(children: .combine)
    }

    private var displayMenu: some View {
        let size = TerminalFontSize.clamped(fontPoints)
        return Menu {
            Section("terminal.displayFont") {
                Button("terminal.textSmaller", systemImage: "minus.magnifyingglass") { fontPoints = size - 1 }
                    .disabled(size <= TerminalFontSize.limits.lowerBound)
                Button("terminal.textLarger", systemImage: "plus.magnifyingglass") { fontPoints = size + 1 }
                    .disabled(size >= TerminalFontSize.limits.upperBound)
                Button("terminal.textReset", systemImage: "arrow.counterclockwise") { fontPoints = TerminalFontSize.standard }
                    .disabled(size == TerminalFontSize.standard)
            }
            Picker("terminal.displayWidth", selection: $widthMode) {
                Text("terminal.fitWidth").tag(TerminalWidthMode.fit)
                Text("terminal.width80").tag(TerminalWidthMode.columns80)
            }
            if widthMode == .columns80 {
                Section("terminal.horizontalPosition") {
                    Button("terminal.panLeft", systemImage: "chevron.left") { connection.surface.shiftViewport(columns: -12) }
                    Button("terminal.panRight", systemImage: "chevron.right") { connection.surface.shiftViewport(columns: 12) }
                    Button("terminal.revealCursor", systemImage: "scope", action: connection.surface.revealCaret)
                }
            }
        } label: {
            Label("terminal.display", systemImage: "textformat.size")
        }
        .accessibilityIdentifier("terminal-display-settings")
    }

    private func trustPrompt(_ trust: LocalTerminalConnection.PendingTrust, profile: LocalServerProfile) -> some View {
        CenteredPage {
            WorkspaceHeading(title: Text(LocalizedStringKey(trust.previous == nil ? "terminal.firstTrust" : "terminal.hostChanged")),
                             symbol: "checkmark.shield", detail: Text(verbatim: profile.address.displayText).monospaced(),
                             tint: trust.previous == nil ? .accentColor : .orange)
            Text(LocalizedStringKey(trust.previous == nil ? "terminal.firstTrustHint" : "terminal.changedTrustHint"))
                .font(.subheadline).foregroundStyle(.secondary).multilineTextAlignment(.center)
            VStack(alignment: .leading, spacing: 12) {
                if let previous = trust.previous {
                    fingerprintField("terminal.previousFingerprint", value: previous.value)
                }
                fingerprintField("terminal.observedFingerprint", value: trust.observed.fingerprint.value)
                fingerprintField("terminal.hostAlgorithm", value: trust.observed.algorithm)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(16)
            .background(Color(uiColor: .secondarySystemGroupedBackground), in: .rect(cornerRadius: 16))
            VStack(spacing: 10) {
                Button(role: trust.previous != nil ? .destructive : nil) {
                    guard scenePhase == .active else { return }
                    connection.confirmTrust(trust, persist: savePin)
                } label: { CenteredActionLabel(title: "terminal.saveTrust") }
                    .workspaceAction(prominent: true)
                Button(role: .cancel, action: connection.cancelTrust) { CenteredActionLabel(title: "common.cancel") }
                    .workspaceAction()
            }
        }
    }

    private func fingerprintField(_ label: LocalizedStringKey, value: String) -> some View {
        VStack(alignment: .leading, spacing: 5) {
            Text(label).font(.caption.weight(.semibold)).foregroundStyle(.secondary)
            Text(verbatim: value).font(.footnote.monospaced()).textSelection(.enabled)
        }
        .accessibilityElement(children: .combine)
    }

    private func connect() {
        guard scenePhase == .active, credentialAttempt == nil else { return }
        if let profile {
            let submitted = profile.authentication == .password ? (readPassword() ?? password) : nil
            password = ""
            connection.connect(profile, password: submitted, pin: readPin())
            return
        }
        guard let loadCloud else { return }
        let attempt = UUID()
        credentialAttempt = attempt
        credentialMessage = nil
        credentialTask = Task { @MainActor in
            defer {
                if credentialAttempt == attempt { credentialAttempt = nil; credentialTask = nil }
            }
            do {
                let login = try await loadCloud()
                guard credentialAttempt == attempt, scenePhase == .active, !Task.isCancelled else { return }
                connection.connect(login.profile, password: login.password, pin: login.fingerprint, allowTrustChanges: false)
            } catch {
                guard credentialAttempt == attempt, !Task.isCancelled else { return }
                switch error as? MobileCloudError {
                case .unauthorized: credentialMessage = "cloud.unauthorized"
                case .hostUnverified: credentialMessage = "cloud.hostUnverified"
                case .serverChanged: credentialMessage = "cloud.serverChanged"
                case .unavailable: credentialMessage = "cloud.unavailable"
                case .invalidProof: credentialMessage = "cloud.checkClock"
                case .unsupportedServer: credentialMessage = "cloud.unsupported"
                default: credentialMessage = "cloud.failed"
                }
            }
        }
    }

    private func stop() {
        credentialAttempt = nil
        credentialTask?.cancel()
        credentialTask = nil
        showFiles = false
        password = ""
        connection.stop()
    }
}

@MainActor
private final class LocalTerminalConnection: ObservableObject {
    struct PendingTrust: Equatable {
        let observed: ObservedSSHHostKey
        let previous: SSHFingerprint?
    }

    @Published private(set) var surface = TerminalSurface()
    @Published private(set) var status: LocalizedStringKey = "terminal.idle"
    @Published private(set) var pendingTrust: PendingTrust?
    @Published private(set) var ready = false
    @Published private(set) var connecting = false
    @Published private(set) var hasOutput = false
    var acceptUserInput = false {
        didSet {
            guard oldValue != acceptUserInput else { return }
            if acceptUserInput { applyMeasuredSize() }
            else { resizeUpdate?.cancel(); resizeUpdate = nil }
        }
    }

    private struct PendingStart {
        let profile: LocalServerProfile
        let password: String?
        let pin: SSHFingerprint?
    }

    private var session: DirectSSHSession?
    private var pendingStart: PendingStart?
    private var viewportDeadline: Task<Void, Never>?
    private var resizeUpdate: Task<Void, Never>?
    private var measuredSize: SSHTerminalSize?
    private var sentSize: SSHTerminalSize?
    private var generation = UUID()
    private var allowTrustChanges = true
    var activeSession: DirectSSHSession? { ready ? session : nil }

    func connect(_ profile: LocalServerProfile, password: String?, pin: SSHFingerprint?, allowTrustChanges: Bool = true) {
        guard session == nil, pendingStart == nil, acceptUserInput, pendingTrust == nil else { return }
        let attempt = UUID()
        generation = attempt
        self.allowTrustChanges = allowTrustChanges
        replaceSurface(attempt: attempt)
        pendingStart = PendingStart(profile: profile, password: password, pin: pin)
        connecting = true
        status = "terminal.viewportPreparing"
        viewportDeadline = Task { @MainActor [weak self] in
            do { try await Task.sleep(for: .seconds(3)) } catch { return }
            guard let self, self.generation == attempt, self.pendingStart != nil else { return }
            self.pendingStart = nil
            self.viewportDeadline = nil
            self.connecting = false
            self.status = "terminal.viewportUnavailable"
        }
    }

    private func applyMeasuredSize() {
        guard let measuredSize, acceptUserInput else { return }
        let attempt = generation
        if let start = pendingStart {
            pendingStart = nil
            viewportDeadline?.cancel()
            viewportDeadline = nil
            let next = DirectSSHSession { [weak self] event in await self?.handle(event, attempt: attempt) }
            session = next
            sentSize = measuredSize
            status = "terminal.dialing"
            next.start(profile: start.profile, password: start.password, trustedFingerprint: start.pin, size: measuredSize)
            return
        }
        resizeUpdate?.cancel()
        resizeUpdate = nil
        guard session != nil, sentSize != measuredSize else { return }
        // Quiet a burst of keyboard/rotation layouts; don't resend the same grid.
        resizeUpdate = Task { @MainActor [weak self] in
            do { try await Task.sleep(for: .milliseconds(80)) } catch { return }
            guard let self, self.generation == attempt, self.acceptUserInput, let session = self.session else { return }
            self.resizeUpdate = nil
            self.sentSize = measuredSize
            session.resize(measuredSize)
        }
    }

    func confirmTrust(_ trust: PendingTrust, persist: (SSHFingerprint, SSHFingerprint?) throws -> Void) {
        guard pendingTrust == trust, session == nil else { return }
        do {
            try persist(trust.observed.fingerprint, trust.previous)
            status = "terminal.trustSaved"
        } catch {
            status = "storage.saveFailed"
        }
        pendingTrust = nil
    }

    func cancelTrust() {
        pendingTrust = nil
        status = "terminal.trustDeclined"
    }

    func stop() {
        let hadSession = session != nil || pendingStart != nil || pendingTrust != nil || hasOutput
        generation = UUID()
        pendingStart = nil
        viewportDeadline?.cancel()
        viewportDeadline = nil
        resizeUpdate?.cancel()
        resizeUpdate = nil
        session?.disconnect()
        session = nil
        pendingTrust = nil
        ready = false
        connecting = false
        if hadSession {
            replaceSurface(attempt: generation)
            status = "terminal.disconnected"
        }
    }

    private func replaceSurface(attempt: UUID) {
        surface.dismissKeyboard()
        hasOutput = false
        measuredSize = nil
        sentSize = nil
        surface = TerminalSurface()
        surface.onInput = { [weak self] bytes in
            guard let self, generation == attempt, ready, acceptUserInput else { return }
            session?.send(bytes)
        }
        surface.onResize = { [weak self] columns, rows in
            guard let self, generation == attempt, let size = SSHTerminalSize(columns: columns, rows: rows) else { return }
            measuredSize = size
            applyMeasuredSize()
        }
    }

    private func handle(_ event: SSHSessionEvent, attempt: UUID) {
        guard generation == attempt, session != nil else { return }
        switch event {
        case .checkingHost: status = "terminal.checkingHost"
        case .authenticating: status = "terminal.authenticating"
        case .openingShell: status = "terminal.openingShell"
        case .shellReady:
            connecting = false
            ready = true
            status = "terminal.ready"
        case .output(let data):
            if !hasOutput { hasOutput = true }
            surface.append(data)
        case .closed(let failure):
            ready = false
            connecting = false
            resizeUpdate?.cancel()
            resizeUpdate = nil
            surface.dismissKeyboard()
            session = nil
            switch failure {
            case nil: status = "terminal.disconnected"
            case .hostKeyRequiresTrust(let observed):
                status = allowTrustChanges ? "terminal.firstTrust" : "cloud.hostUnverified"
                if allowTrustChanges { pendingTrust = .init(observed: observed, previous: nil) }
            case .hostKeyChanged(let observed, let expected):
                status = allowTrustChanges ? "terminal.hostChanged" : "cloud.hostMismatch"
                if allowTrustChanges { pendingTrust = .init(observed: observed, previous: expected) }
            case .hostKeyChangedDuringSession: status = "terminal.hostChanged"
            case .invalidPassword: status = "terminal.invalidPassword"
            case .transportUnavailable: status = "terminal.transportError"
            case .handshakeFailed: status = "terminal.handshakeError"
            case .authenticationRejected: status = "terminal.authError"
            case .ptyRejected, .shellRejected: status = "terminal.shellError"
            case .timedOut: status = "terminal.timeout"
            case .outputBacklog, .inputBacklog: status = "terminal.backlog"
            }
        }
    }
}
