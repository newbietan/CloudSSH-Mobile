import CloudSSHDirectSSH
import CloudSSHMobileCore
import CloudSSHMobileTerminal
import SwiftUI
import UIKit
import UniformTypeIdentifiers

struct LocalTerminalView: View {
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.terminalWorkspaceActive) private var workspaceActive
    @Environment(\.terminalSessionTitle) private var sessionTitle
    @Environment(\.terminalSnippets) private var snippets
    @Environment(\.terminalShortcutAccount) private var shortcutAccount
    @AppStorage(TerminalFontSize.preferenceKey) private var fontPoints = TerminalFontSize.standard
    @AppStorage(TerminalThemeLibrary.preferenceKey) private var themeSettings = Data()
    @State private var widthMode = TerminalWidthMode.fit
    @StateObject private var connection = LocalTerminalConnection()
    @State private var password = ""
    @State private var jumpPasswords: [UUID: String] = [:]
    @State private var keyIdentities: [UUID: PreparedKey] = [:]
    @State private var keyImport: KeyImport?
    @State private var showKeyPicker = false
    @State private var keyImportTask: Task<Void, Never>?
    @State private var lockedKey: LockedKey?
    @State private var keyPassphrase = ""
    @State private var showFiles = false
    @State private var tool: TerminalTool?
    @State private var analysisConversation = TerminalAnalysisConversation()
    @State private var sshRoundTrip: Int?
    @State private var clipboardTimeout: Task<Void, Never>?
    @AppStorage(TerminalShortcutSettings.preferenceKey) private var shortcutData = Data()
    @State private var accountShortcuts: [TerminalShortcut]?
    @State private var shortcutShift = false
    @State private var cannotPaste = false
    @State private var credentialTask: Task<Void, Never>?
    @State private var credentialAttempt: UUID?
    @State private var credentialMessage: LocalizedStringKey?
    @State private var cloudFailure: MobileCloudError?
    @State private var targetAuthenticationChoice = SSHLoginChoice.credential
    @State private var jumpAuthenticationChoices: [UUID: SSHLoginChoice] = [:]
    @State private var cloudJumps: [CloudServer] = []
    @State private var cloudJumpChoices: [Int: SSHLoginChoice] = [:]
    @State private var cloudJumpRequest = UUID()
    @State private var loadingCloudJumps = false
    @State private var cloudJumpsFailed = false
    @State private var showConnectionSettings = false
    @State private var attemptedLocalRoute: [LocalServerProfile]?
    @State private var submittedLocalPasswords: [(LocalServerProfile, String)] = []
    @State private var lastLocalRoute: [LocalServerProfile]?

    private let profile: LocalServerProfile?
    private let cloud: CloudServer?
    private let readRoute: () throws -> [LocalServerProfile]
    private let readPin: (SSHAddress) -> SSHFingerprint?
    private let readPassword: (LocalServerProfile) -> String?
    private let savePin: (SSHAddress, SSHFingerprint, SSHFingerprint?) throws -> Void
    private let loadCloud: (@MainActor (String?) async throws -> MobileSSHCredential)?
    private let loadCloudJumps: (@MainActor () async throws -> [CloudServer])?
    private let recoverCloud: ((Bool) -> Void)?
    private let didConnect: ([(LocalServerProfile, String)]) -> Void
    private let didDetectOS: ((ServerOperatingSystem) -> Void)?

    private struct KeyImport: Sendable {
        let profile: LocalServerProfile
        let isCertificate: Bool
    }

    private struct PreparedKey {
        let profile: LocalServerProfile
        var identity: SSHPrivateKeyIdentity
    }

    private struct LockedKey: Sendable {
        let profile: LocalServerProfile
        let key: SSHLockedPrivateKey
    }

    init(profile: LocalServerProfile, readRoute: @escaping () throws -> [LocalServerProfile],
         readPassword: @escaping (LocalServerProfile) -> String?, readPin: @escaping (SSHAddress) -> SSHFingerprint?,
         savePin: @escaping (SSHAddress, SSHFingerprint, SSHFingerprint?) throws -> Void,
         didConnect: @escaping ([(LocalServerProfile, String)]) -> Void = { _ in }, didDetectOS: ((ServerOperatingSystem) -> Void)? = nil) {
        self.profile = profile
        self.readRoute = readRoute
        self.readPassword = readPassword
        self.readPin = readPin
        self.savePin = savePin
        self.didConnect = didConnect
        self.didDetectOS = didDetectOS
        cloud = nil
        loadCloud = nil
        loadCloudJumps = nil
        recoverCloud = nil
    }

    init(cloud: CloudServer, loadJumps: (@MainActor () async throws -> [CloudServer])? = nil,
         recoverCloud: ((Bool) -> Void)? = nil,
         didConnect: @escaping () -> Void = {},
         load: @escaping @MainActor (String?) async throws -> MobileSSHCredential) {
        self.cloud = cloud
        loadCloud = load
        loadCloudJumps = loadJumps
        self.recoverCloud = recoverCloud
        profile = nil
        readRoute = { [] }
        readPassword = { _ in nil }
        readPin = { _ in nil }
        savePin = { _, _, _ in throw LocalProfileError.trustConflict }
        self.didConnect = { _ in didConnect() }
        didDetectOS = nil
    }

    var body: some View {
        Group {
            if let lockedKey {
                SSHKeyUnlockPrompt(name: lockedKey.profile.name, unlocking: keyImportTask != nil,
                                   canUnlock: scenePhase == .active && workspaceActive,
                                   message: credentialMessage, passphrase: $keyPassphrase,
                                   unlock: unlockPrivateKey, cancel: cancelKeyUnlock)
            } else if let trust = connection.pendingTrust {
                trustPrompt(trust)
            } else if let challenge = connection.pendingAuthentication {
                SSHKeyboardInteractiveView(challenge: challenge, enabled: scenePhase == .active && workspaceActive,
                                           submit: { connection.respond(to: challenge, with: $0) },
                                           cancel: connection.cancelAuthentication)
                    .id(challenge.id)
            } else if connection.connecting || connection.ready || (showingDisconnectedSession && connection.hasOutput) {
                VStack(spacing: 0) {
                    if showingDisconnectedSession { disconnectedSession }
                    else { sessionStatus }
                    connection.surface.content(fontPoints: fontPoints, widthMode: widthMode,
                        positionLabel: String(localized: "terminal.horizontalPosition"),
                        palette: TerminalThemeLibrary.restore(themeSettings).mobilePreset.palette) { fontPoints = $0 }
                        .id(ObjectIdentifier(connection.surface))
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                        .allowsHitTesting(connection.ready)
                        .accessibilityHidden(!connection.ready)
                        .onAppear { connection.surface.useCustomKeyboard(shortcutsEnabled) }
                        .onChange(of: shortcutsEnabled) { _, enabled in connection.surface.useCustomKeyboard(enabled) }
                    if connection.ready && shortcutsEnabled {
                        TerminalShortcutBar(layout: accountShortcuts ?? shortcutSettings.shortcuts, shifted: shortcutShift,
                                            use: performShortcut)
                    }
                }
            } else if showingDisconnectedSession {
                CenteredPage { disconnectedSession }
            } else {
                SSHConnectionSetup(name: serverName, endpoint: endpoint, status: connection.status,
                                   login: loginField, waitingForCredential: credentialAttempt != nil,
                                   message: credentialMessage, canConnect: canConnect,
                                   password: $password, connect: connect, cancel: disconnect, jumpProfiles: jumpProfiles,
                                   needsJumpPassword: { $0.authentication == .password && readPassword($0) == nil },
                                   jumpPasswords: $jumpPasswords, targetKey: route.last.flatMap(keyActions), jumpKey: keyActions,
                                   usesCloudflareTunnel: cloud?.tunnelHost != nil,
                                   authenticationMethod: targetCredentialMethod, authenticationChoice: $targetAuthenticationChoice,
                                   allowsKeyboardOnly: cloud?.sshCaStatus == nil && cloud?.authMethod == "password",
                                   credentialTitle: cloud?.sshCaStatus != nil ? "cloud.sshCertificate" : nil,
                                   jumpAuthenticationChoices: $jumpAuthenticationChoices,
                                   cloudJumps: cloudJumps, cloudJumpChoices: $cloudJumpChoices, loadingCloudJumps: loadingCloudJumps,
                                   retryCloudJumps: cloudJumpsFailed ? { cloudJumpRequest = UUID() } : nil,
                                   usesKeyboardInteractive: route.last?.authentication == .keyboardInteractive,
                                   savesEnteredPasswords: profile != nil,
                                   recovery: recoveryAction)
            }
        }
        .navigationTitle(connection.connecting || connection.ready || connection.hasConnected
                         ? Text(verbatim: sessionTitle ?? serverName) : Text("terminal.connectionTitle"))
        .navigationBarTitleDisplayMode(.inline)
        .task(id: workspaceActive && cloud?.jumpServerID != nil ? cloudJumpRequest : nil) {
            await loadCloudJumpMetadata()
        }
        .task(id: visibleSSHSession.map(ObjectIdentifier.init)) { await measureSSHRoute() }
        .task(id: connection.liveSessionID) {
            guard let didDetectOS, let session = connection.activeSession,
                  let system = await session.detectOperatingSystem(), !Task.isCancelled,
                  connection.activeSession === session else { return }
            didDetectOS(system)
        }
        .onChange(of: connection.pasteRequest) { _, _ in previewPaste() }
        .toolbar {
            if connection.ready {
                ToolbarItemGroup(placement: .topBarTrailing) {
                    Button {
                        connection.surface.dismissKeyboard()
                        showFiles = true
                    } label: { Label("sftp.title", systemImage: "folder") }
                    displayMenu
                    Menu {
                        if snippets != nil, let sessionID = connection.liveSessionID {
                            Button("cloud.snippets", systemImage: "list.bullet.rectangle") {
                                connection.surface.dismissKeyboard()
                                tool = .snippets(sessionID)
                            }
                        }
                        transcriptButton
                        if let history = connection.previousTranscript { previousTranscriptButton(history) }
                        Button("analysis.title", systemImage: "text.bubble") {
                            let selection = connection.surface.selectedText() ?? ""
                            connection.surface.dismissKeyboard()
                            tool = .analyze(selection)
                        }
                        Button("shortcuts.paste", systemImage: "doc.on.clipboard", action: previewPaste)
                        Button("terminal.copySelection", systemImage: "doc.on.doc", action: connection.surface.copySelection)
                        Button("terminal.clearHistory", systemImage: "eraser", action: connection.surface.clearHistory)
                        if clipboardTimeout == nil {
                            Button("terminal.remoteClipboardListen", systemImage: "clipboard", action: listenForRemoteClipboard)
                        } else {
                            Button("terminal.remoteClipboardCancel", systemImage: "xmark", action: cancelRemoteClipboard)
                        }
                        Button("terminal.showKeyboard", systemImage: "keyboard", action: connection.surface.focusKeyboard)
                        Button("terminal.hideKeyboard", systemImage: "keyboard.chevron.compact.down", action: connection.surface.dismissKeyboard)
                        Button("terminal.disconnect", role: .destructive, action: disconnect)
                    } label: { Label("terminal.actions", systemImage: "ellipsis.circle") }
                }
            } else if connection.connecting || connection.hasOutput || connection.previousTranscript != nil {
                ToolbarItemGroup(placement: .topBarTrailing) {
                    if connection.hasOutput { transcriptButton }
                    if let history = connection.previousTranscript { previousTranscriptButton(history) }
                    if connection.connecting { Button("common.cancel", action: disconnect) }
                }
            }
        }
        .sheet(isPresented: $showFiles) {
            if let session = connection.activeSession { LocalFilesView(session: session) }
        }
        .sheet(item: $tool) { selected in
            NavigationStack {
                Group {
                    switch selected {
                    case .snippets(let sessionID):
                        if let snippets {
                            SnippetLibraryView(library: snippets) { submitSnippet($0, execute: $1, sessionID: sessionID) }
                        }
                    case .transcript(let contents):
                        TerminalTranscriptView(contents: contents)
                    case .theme:
                        TerminalPresetView()
                    case .clipboard(let text):
                        TerminalClipboardPreview(text: text) { tool = nil }
                    case .shortcutSettings:
                        TerminalShortcutEditor(accountLayout: $accountShortcuts, account: shortcutAccount)
                    case .paste(let text, let sessionID):
                        TerminalPastePreview(text: text, destination: serverName) { paste(text, sessionID: sessionID) }
                    case .analyze(let excerpt):
                        TerminalAnalysisView(excerpt: excerpt, conversation: $analysisConversation)
                    }
                }
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("common.close") { tool = nil }
                    }
                }
            }
        }
        .fileImporter(isPresented: $showKeyPicker, allowedContentTypes: [.data], onCompletion: finishKeyImport)
        .alert("shortcuts.pasteUnavailable", isPresented: $cannotPaste) { Button("common.ok", role: .cancel) {} }
        .onChange(of: connection.ready) { _, ready in
            if ready {
                lastLocalRoute = attemptedLocalRoute
                showConnectionSettings = false
                clearKeyImports()
                didConnect(submittedLocalPasswords)
                submittedLocalPasswords = []
            }
            else {
                showFiles = false
                tool = nil
                analysisConversation = .init()
                resetKeyboardModifiers()
                cancelRemoteClipboard()
            }
        }
        .onChange(of: connection.connecting) { _, connecting in
            if !connecting && !connection.ready { submittedLocalPasswords = [] }
        }
        .onChange(of: route) { _, _ in
            submittedLocalPasswords = []
            password = ""
            jumpPasswords = [:]
            targetAuthenticationChoice = .credential
            jumpAuthenticationChoices = [:]
            clearKeyImports()
        }
        .onChange(of: scenePhase, initial: true) { _, phase in
            connection.acceptUserInput = phase == .active && workspaceActive
            if phase != .active {
                submittedLocalPasswords = []
                cancelRemoteClipboard()
                resetKeyboardModifiers()
                password = ""
                jumpPasswords = [:]
                keyPassphrase = ""
            }
            if phase == .background { stop(preservingHistory: true, reason: "terminal.backgroundDisconnected") }
        }
        .onChange(of: workspaceActive, initial: true) { _, active in
            connection.acceptUserInput = active && scenePhase == .active
            if !active {
                submittedLocalPasswords = []
                connection.cancelAuthentication()
                cancelRemoteClipboard()
                resetKeyboardModifiers()
                connection.surface.dismissKeyboard()
                showFiles = false
                tool = nil
                password = ""
                jumpPasswords = [:]
                clearKeyImports()
                credentialAttempt = nil
                credentialTask?.cancel()
                credentialTask = nil
            }
        }
        .onDisappear { stop(preservingHistory: false) }
    }

    private var route: [LocalServerProfile] { (try? readRoute()) ?? [] }
    private var shortcutSettings: TerminalShortcutSettings { .restore(shortcutData) }
    private var shortcutsEnabled: Bool { shortcutSettings.enabled || accountShortcuts != nil }
    private var canConnect: Bool {
        scenePhase == .active && workspaceActive && keyImportTask == nil && lockedKey == nil &&
        route.allSatisfy { $0.authentication != .publicKey || identity(for: $0) != nil }
    }

    private var showingDisconnectedSession: Bool {
        connection.hasConnected && !connection.ready && !connection.connecting && !showConnectionSettings
    }

    private var disconnectedSession: some View {
        SSHDisconnectedPanel(status: connection.status, message: credentialMessage,
                             waiting: credentialAttempt != nil, canAct: scenePhase == .active && workspaceActive,
                             reconnect: reconnect, settings: openConnectionSettings, cancel: disconnect,
                             recovery: recoveryAction)
    }

    private var recoveryAction: SSHRecoveryAction? {
        guard let recoverCloud else { return nil }
        switch cloudFailure {
        case .accessRequired, .accessUnavailable:
            return .init(title: "cloud.accessSignIn", symbol: "lock.shield") { recoverCloud(true) }
        case .unauthorized:
            return .init(title: "cloud.bindInstance", symbol: "qrcode.viewfinder") { recoverCloud(false) }
        case .serverChanged, .hostUnverified:
            return .init(title: "sessions.servers", symbol: "server.rack") { recoverCloud(false) }
        default:
            if connection.requiresCloudHostReview {
                return .init(title: "cloud.verifyHost", symbol: "checkmark.shield") { recoverCloud(false) }
            }
            return nil
        }
    }

    private func openConnectionSettings() {
        credentialMessage = nil
        showConnectionSettings = true
    }

    private func reconnect() {
        guard showingDisconnectedSession, scenePhase == .active, workspaceActive, credentialAttempt == nil else { return }
        if profile != nil {
            let current = route
            guard !current.isEmpty, current == lastLocalRoute,
                  current.allSatisfy({ hop in
                      switch hop.authentication {
                      case .password: readPassword(hop) != nil
                      case .publicKey: identity(for: hop) != nil
                      case .none, .keyboardInteractive: true
                      }
                  }) else {
                openConnectionSettings()
                return
            }
        }
        connect()
    }

    private var transcriptButton: some View {
        Button("terminal.transcript", systemImage: "doc.text.magnifyingglass") {
            connection.surface.dismissKeyboard()
            tool = .transcript(connection.surface.transcript())
        }
    }

    private func previousTranscriptButton(_ snapshot: Data) -> some View {
        Button("terminal.previousTranscript", systemImage: "clock.arrow.circlepath") {
            connection.surface.dismissKeyboard()
            tool = .transcript(snapshot)
        }
    }

    private func submitSnippet(_ text: String, execute: Bool, sessionID: UUID) -> Bool {
        guard scenePhase == .active, workspaceActive, connection.liveSessionID == sessionID, connection.acceptUserInput,
              SnippetTemplate.canSend(text, execute: execute) else { return false }
        connection.surface.sendSnippet(text, execute: execute)
        tool = nil
        return true
    }

    private func listenForRemoteClipboard() {
        guard workspaceActive, scenePhase == .active, connection.ready, clipboardTimeout == nil else { return }
        connection.surface.awaitRemoteClipboard { text in
            cancelRemoteClipboard()
            guard workspaceActive, scenePhase == .active, connection.ready, tool == nil, !showFiles else { return }
            connection.surface.dismissKeyboard()
            tool = .clipboard(text)
        }
        clipboardTimeout = Task { @MainActor in
            do { try await Task.sleep(for: .seconds(12)) } catch { return }
            cancelRemoteClipboard()
        }
    }

    private func cancelRemoteClipboard() {
        clipboardTimeout?.cancel()
        clipboardTimeout = nil
        connection.surface.awaitRemoteClipboard(nil)
    }

    private func performShortcut(_ shortcut: TerminalShortcut) {
        guard workspaceActive, scenePhase == .active, connection.ready, shortcut.canInsert else { return }
        switch shortcut.id {
        case "shift": shortcutShift.toggle()
        case "copy": connection.surface.copySelection()
        case "paste": previewPaste()
        case "keyboard_hide": connection.surface.dismissKeyboard()
        default:
            connection.surface.applyShortcut(shortcut, shifted: shortcutShift)
            if shortcut.type != "modifier" { shortcutShift = false }
        }
    }

    private func previewPaste() {
        guard workspaceActive, scenePhase == .active, tool == nil, !showFiles,
              let sessionID = connection.liveSessionID else { return }
        guard let clipboard = UIPasteboard.general.string else { cannotPaste = true; return }
        let text = clipboard.replacingOccurrences(of: "\r\n", with: "\n").replacingOccurrences(of: "\r", with: "\n")
        guard SnippetTemplate.canSend(text, execute: true) else { cannotPaste = true; return }
        connection.surface.dismissKeyboard()
        tool = .paste(text, sessionID)
    }

    private func paste(_ text: String, sessionID: UUID) {
        guard workspaceActive, scenePhase == .active, connection.liveSessionID == sessionID, connection.acceptUserInput else { return }
        connection.surface.sendSnippet(text, execute: false)
        tool = nil
    }

    private func resetKeyboardModifiers() {
        shortcutShift = false
        connection.surface.resetKeyboardModifiers()
    }
    private var jumpProfiles: [LocalServerProfile] { Array(route.dropLast()) }
    private var serverName: String { (route.last ?? profile)?.name ?? cloud?.name ?? "CloudSSH" }

    private var endpoint: String {
        if let profile = route.last ?? profile { return profile.address.displayText }
        if let cloud { return cloud.tunnelHost ?? displayEndpoint(cloud.host, port: cloud.port) }
        return ""
    }

    private var loginField: SSHConnectionSetup.Login {
        guard let current = route.last, current.authentication == .password else { return .none }
        return readPassword(current) == nil ? .password : .savedPassword
    }

    private var targetCredentialMethod: LocalSSHAuthentication? {
        if cloud?.sshCaStatus == .ready { return .publicKey }
        let method = route.last?.authentication ?? cloud.flatMap { LocalSSHAuthentication(rawValue: $0.authMethod) }
        switch method {
        case .password, .publicKey: return method
        default: return nil
        }
    }

    private func loadCloudJumpMetadata() async {
        guard workspaceActive, cloud?.jumpServerID != nil, let loadCloudJumps, cloudJumps.isEmpty else { return }
        loadingCloudJumps = true
        cloudJumpsFailed = false
        defer { loadingCloudJumps = false }
        do {
            let rows = try await loadCloudJumps()
            try Task.checkCancellation()
            cloudJumps = rows
        } catch { if !Task.isCancelled { cloudJumpsFailed = true } }
    }

    private var sessionStatus: some View {
        SSHSessionStatus(usesCloudflareTunnel: cloud?.tunnelHost != nil, usesJump: connection.usesJumpRoute,
                         status: clipboardTimeout == nil ? connection.status : "terminal.remoteClipboardWait",
                         roundTrip: sshRoundTrip)
    }

    private var visibleSSHSession: DirectSSHSession? {
        workspaceActive && scenePhase == .active ? connection.activeSession : nil
    }

    private func measureSSHRoute() async {
        sshRoundTrip = nil
        guard let session = visibleSSHSession else { return }
        while !Task.isCancelled {
            let measurement = await session.measureRoundTripMilliseconds()
            guard !Task.isCancelled, visibleSSHSession === session else { return }
            sshRoundTrip = measurement
            do { try await Task.sleep(for: .seconds(15)) }
            catch { return }
        }
    }

    private var displayMenu: some View {
        let size = TerminalFontSize.clamped(fontPoints)
        return Menu {
            Button("shortcuts.title", systemImage: "keyboard") {
                connection.surface.dismissKeyboard()
                tool = .shortcutSettings
            }
            Button {
                connection.surface.dismissKeyboard()
                tool = .theme
            } label: {
                Label(TerminalThemeText.title, systemImage: "paintpalette")
            }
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

    private func trustPrompt(_ trust: LocalTerminalConnection.PendingTrust) -> some View {
        SSHHostTrustPrompt(observed: trust.observed, previous: trust.previous, confirm: {
            guard scenePhase == .active, workspaceActive else { return }
            connection.confirmTrust(trust) { fingerprint, previous in
                try savePin(trust.observed.address, fingerprint, previous)
            }
        }, cancel: {
            connection.cancelTrust()
            clearKeyImports()
        })
    }

    private func connect() {
        guard canConnect, credentialAttempt == nil, !connection.connecting, !connection.ready else { return }
        if let profile {
            let route = route
            guard route.last?.id == profile.id else {
                credentialMessage = "terminal.invalidJumpRoute"
                return
            }
            var enteredPasswords: [(LocalServerProfile, String)] = []
            let hops = route.map { hop in
                let entered = hop.id == profile.id ? password : (jumpPasswords[hop.id] ?? "")
                let choice = hop.id == profile.id ? targetAuthenticationChoice : (jumpAuthenticationChoices[hop.id] ?? .credential)
                let saved = readPassword(hop)
                if hop.authentication == .password && saved == nil { enteredPasswords.append((hop, entered)) }
                return SSHConnectionHop(profile: hop, password: hop.authentication == .password ? (saved ?? entered) : nil,
                                        trustedFingerprint: readPin(hop.address), identity: identity(for: hop),
                                        authenticationPolicy: choice.enginePolicy)
            }
            credentialMessage = nil
            password = ""
            jumpPasswords = [:]
            attemptedLocalRoute = route
            submittedLocalPasswords = enteredPasswords
            connection.connect(route: hops)
            return
        }
        guard let loadCloud else { return }
        let choice = targetAuthenticationChoice
        let expectedMethod = targetCredentialMethod
        let optedJumps = cloudJumpChoices.filter { $0.value != .credential }
        let jumpMetadata = Dictionary(uniqueKeysWithValues: cloudJumps.map { ($0.id, $0) })
        let attempt = UUID()
        credentialAttempt = attempt
        credentialMessage = nil
        cloudFailure = nil
        credentialTask = Task { @MainActor in
            defer {
                if credentialAttempt == attempt { credentialAttempt = nil; credentialTask = nil }
            }
            do {
                let temporaryKey = cloud?.sshCaStatus == .ready ? SSHEphemeralCertificateKey() : nil
                let login = try await loadCloud(temporaryKey?.publicKeyOpenSSH)
                guard credentialAttempt == attempt, scenePhase == .active, workspaceActive, !Task.isCancelled else { return }
                guard choice == .credential || login.target.profile.authentication == expectedMethod else { throw MobileCloudError.serverChanged }
                guard optedJumps.allSatisfy({ id, _ in
                    guard let saved = jumpMetadata[id], let hop = login.jumpHosts.first(where: { $0.serverID == id }) else { return false }
                    return hop.profile.authentication.rawValue == saved.authMethod &&
                        hop.profile.address.host.value == saved.host && Int(hop.profile.address.port) == saved.port
                }) else { throw MobileCloudError.serverChanged }
                let route = login.route
                let signedIdentity: SSHPrivateKeyIdentity?
                if let temporaryKey {
                    guard let certificate = login.target.certificate else { throw MobileCloudError.invalidResponse }
                    signedIdentity = try temporaryKey.identity(certificate: certificate)
                } else { signedIdentity = nil }
                let hops = try route.enumerated().map { index, hop in
                    let isTarget = index == route.count - 1
                    let selected = isTarget ? choice : hop.serverID.flatMap { optedJumps[$0] } ?? .credential
                    return try hop.connectionHop(choice: selected, signedIdentity: isTarget ? signedIdentity : nil)
                }
                connection.connect(route: hops, allowTrustChanges: false)
            } catch {
                guard credentialAttempt == attempt, !Task.isCancelled else { return }
                if error is SSHKeyImportError {
                    credentialMessage = "cloud.invalidSavedKey"
                    return
                }
                cloudFailure = error as? MobileCloudError
                switch cloudFailure {
                case .unauthorized: credentialMessage = "cloud.unauthorized"
                case .hostUnverified: credentialMessage = "cloud.hostUnverified"
                case .serverChanged: credentialMessage = "cloud.serverChanged"
                case .unavailable: credentialMessage = "cloud.unavailable"
                case .invalidProof: credentialMessage = "cloud.checkClock"
                case .unsupportedServer: credentialMessage = "cloud.unsupported"
                case .accessRequired: credentialMessage = "cloud.accessNeeded"
                case .accessUnavailable: credentialMessage = "cloud.accessUnavailable"
                case .busy: credentialMessage = "terminal.credentialBusy"
                case .sshCertificateUnavailable: credentialMessage = "cloud.sshCertificateUnavailable"
                default: credentialMessage = "cloud.failed"
                }
            }
        }
    }

    private func identity(for profile: LocalServerProfile) -> SSHPrivateKeyIdentity? {
        guard let imported = keyIdentities[profile.id], imported.profile == profile else { return nil }
        return imported.identity
    }

    private func keyActions(for profile: LocalServerProfile) -> SSHConnectionSetup.KeyActions? {
        guard profile.authentication == .publicKey else { return nil }
        let identity = identity(for: profile)
        return .init(isLoaded: identity != nil, hasCertificate: identity?.hasCertificate == true,
                     importKey: { pickKey(for: profile, certificate: false) },
                     importCertificate: { pickKey(for: profile, certificate: true) },
                     removeCertificate: {
                         guard keyImportTask == nil, let current = self.identity(for: profile) else { return }
                         keyIdentities[profile.id]?.identity = current.removingCertificate()
                     })
    }

    private func pickKey(for profile: LocalServerProfile, certificate: Bool) {
        guard keyImportTask == nil, !showKeyPicker else { return }
        credentialMessage = nil
        keyImport = KeyImport(profile: profile, isCertificate: certificate)
        showKeyPicker = true
    }

    private func finishKeyImport(_ result: Result<URL, any Error>) {
        guard let request = keyImport else { return }
        keyImport = nil
        guard case .success(let url) = result else { return }
        let earlierKey = identity(for: request.profile)
        keyImportTask = Task { @MainActor in
            let read = Task.detached(priority: .userInitiated) { () throws -> SSHPrivateKeyIdentity.ImportResult in
                let scoped = url.startAccessingSecurityScopedResource()
                defer { if scoped { url.stopAccessingSecurityScopedResource() } }
                guard try url.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile == true else {
                    throw SSHKeyImportError.invalidFile
                }
                let file = try FileHandle(forReadingFrom: url)
                defer { try? file.close() }
                var bytes = try file.read(upToCount: SSHPrivateKeyIdentity.maximumFileBytes + 1) ?? Data()
                defer { bytes.resetBytes(in: 0..<bytes.count) }
                try Task.checkCancellation()
                if request.isCertificate {
                    guard let earlierKey else { throw SSHKeyImportError.invalidCertificate }
                    return .ready(try earlierKey.withCertificate(bytes))
                }
                return try SSHPrivateKeyIdentity.importFile(bytes)
            }
            let imported = await withTaskCancellationHandler {
                await read.result
            } onCancel: { read.cancel() }
            guard !Task.isCancelled else { return }
            keyImportTask = nil
            guard route.contains(request.profile), workspaceActive, scenePhase == .active else { return }
            switch imported {
            case .success(.ready(let identity)):
                credentialMessage = nil
                keyIdentities[request.profile.id] = PreparedKey(profile: request.profile, identity: identity)
            case .success(.encrypted(let encrypted)):
                credentialMessage = nil
                lockedKey = LockedKey(profile: request.profile, key: encrypted)
            case .failure(let error):
                credentialMessage = keyImportMessage(error)
            }
        }
    }

    private func unlockPrivateKey() {
        guard let lockedKey, keyImportTask == nil, scenePhase == .active, workspaceActive else { return }
        credentialMessage = nil
        guard keyPassphrase.utf8.count <= 1024 else {
            keyPassphrase = ""
            credentialMessage = "terminal.keyUnlockLimits"
            return
        }
        let worker = Task.detached(priority: .userInitiated) { [passphrase = Data(keyPassphrase.utf8)] in
            try lockedKey.key.unlock(passphrase: passphrase)
        }
        keyPassphrase = ""
        keyImportTask = Task { @MainActor in
            let unlocked = await withTaskCancellationHandler {
                await worker.result
            } onCancel: { worker.cancel() }
            guard !Task.isCancelled else { return }
            keyImportTask = nil
            guard route.contains(lockedKey.profile), workspaceActive, scenePhase == .active else { return }
            switch unlocked {
            case .success(let identity):
                keyIdentities[lockedKey.profile.id] = PreparedKey(profile: lockedKey.profile, identity: identity)
                self.lockedKey = nil
            case .failure(let error):
                credentialMessage = keyImportMessage(error)
            }
        }
    }

    private func keyImportMessage(_ error: any Error) -> LocalizedStringKey {
        switch error as? SSHKeyImportError {
        case .encryptedKey: "terminal.encryptedPrivateKey"
        case .unsupportedKey: "terminal.unsupportedPrivateKey"
        case .certificateDoesNotMatch: "terminal.mismatchedCertificate"
        case .invalidCertificate: "terminal.invalidCertificate"
        case .passphraseFailed: "terminal.keyPassphraseFailed"
        case .unlockLimitExceeded: "terminal.keyUnlockLimits"
        default: "terminal.keyImportFailed"
        }
    }

    private func cancelKeyUnlock() {
        keyPassphrase = ""
        lockedKey = nil
        keyImportTask?.cancel()
        keyImportTask = nil
        credentialMessage = nil
    }

    private func clearKeyImports() {
        showKeyPicker = false
        keyImport = nil
        keyImportTask?.cancel()
        keyImportTask = nil
        keyPassphrase = ""
        lockedKey = nil
        keyIdentities = [:]
    }

    private func disconnect() { stop(preservingHistory: true) }

    private func stop(preservingHistory: Bool, reason: LocalizedStringKey? = nil) {
        cancelRemoteClipboard()
        resetKeyboardModifiers()
        credentialAttempt = nil
        credentialTask?.cancel()
        credentialTask = nil
        showFiles = false
        tool = nil
        analysisConversation = .init()
        password = ""
        submittedLocalPasswords = []
        jumpPasswords = [:]
        clearKeyImports()
        connection.stop(preservingHistory: preservingHistory, reason: reason)
    }
}

private extension SSHLoginChoice {
    var enginePolicy: SSHAuthenticationPolicy {
        switch self {
        case .credential, .keyboardOnly: .single
        case .automaticTwoStep: .credentialAndKeyboardInteractive(order: .serverDirected)
        case .credentialFirst: .credentialAndKeyboardInteractive(order: .credentialFirst)
        case .promptsFirst: .credentialAndKeyboardInteractive(order: .keyboardInteractiveFirst)
        }
    }
}

extension MobileSSHCredential.Hop {
    func connectionHop(choice: SSHLoginChoice, signedIdentity: SSHPrivateKeyIdentity? = nil) throws -> SSHConnectionHop {
        var identity = try signedIdentity ?? privateKey.map { try SSHPrivateKeyIdentity(privateKey: Data($0.utf8)) }
        if signedIdentity == nil, let certificate { identity = try identity?.withCertificate(Data(certificate.utf8)) }
        let prompts = choice == .keyboardOnly
        return SSHConnectionHop(profile: profile, password: prompts ? nil : password, trustedFingerprint: fingerprint,
                                identity: identity, tunnel: tunnel, keyboardInteractive: prompts,
                                authenticationPolicy: choice.enginePolicy)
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
    @Published private(set) var pendingAuthentication: SSHKeyboardInteractiveChallenge?
    @Published private(set) var ready = false
    @Published private(set) var connecting = false
    @Published private(set) var hasOutput = false
    @Published private(set) var hasConnected = false
    @Published private(set) var previousTranscript: Data?
    @Published private(set) var requiresCloudHostReview = false
    @Published private(set) var pasteRequest = UUID()
    private(set) var usesJumpRoute = false
    var acceptUserInput = false {
        didSet {
            guard oldValue != acceptUserInput else { return }
            if acceptUserInput { applyMeasuredSize() }
            else { resizeUpdate?.cancel(); resizeUpdate = nil }
        }
    }

    private var session: DirectSSHSession?
    private var pendingStart: [SSHConnectionHop]?
    private var viewportDeadline: Task<Void, Never>?
    private var resizeUpdate: Task<Void, Never>?
    private var measuredSize: SSHTerminalSize?
    private var sentSize: SSHTerminalSize?
    private var generation = UUID()
    private var allowTrustChanges = true
    private var openedCurrentShell = false
    var activeSession: DirectSSHSession? { ready ? session : nil }
    var liveSessionID: UUID? { ready ? generation : nil }

    func connect(route: [SSHConnectionHop], allowTrustChanges: Bool = true) {
        guard session == nil, pendingStart == nil, acceptUserInput, pendingTrust == nil else { return }
        let attempt = UUID()
        if openedCurrentShell && hasOutput { previousTranscript = surface.transcript() }
        generation = attempt
        requiresCloudHostReview = false
        self.allowTrustChanges = allowTrustChanges
        usesJumpRoute = route.count > 1
        replaceSurface(attempt: attempt)
        pendingStart = route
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
            next.start(route: start, size: measuredSize)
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

    func stop(preservingHistory: Bool, reason: LocalizedStringKey? = nil) {
        let hadSession = session != nil || pendingStart != nil || pendingTrust != nil
        generation = UUID()
        pendingStart = nil
        viewportDeadline?.cancel()
        viewportDeadline = nil
        resizeUpdate?.cancel()
        resizeUpdate = nil
        session?.disconnect()
        session = nil
        pendingTrust = nil
        pendingAuthentication = nil
        ready = false
        connecting = false
        surface.dismissKeyboard()
        if !preservingHistory {
            replaceSurface(attempt: generation)
            hasConnected = false
            previousTranscript = nil
        }
        if hadSession { status = reason ?? "terminal.disconnected" }
    }

    func respond(to challenge: SSHKeyboardInteractiveChallenge, with responses: [String]) {
        guard acceptUserInput, pendingAuthentication?.id == challenge.id, let session,
              challenge.validResponses(responses) else { return }
        pendingAuthentication = nil
        session.respondToAuthentication(id: challenge.id, responses: responses)
    }

    func cancelAuthentication() {
        guard let challenge = pendingAuthentication else { return }
        pendingAuthentication = nil
        session?.cancelAuthentication(id: challenge.id)
    }

    private func replaceSurface(attempt: UUID) {
        surface.dismissKeyboard()
        hasOutput = false
        openedCurrentShell = false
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
        surface.onPasteRequest = { [weak self] in
            guard let self, generation == attempt, ready, acceptUserInput else { return }
            pasteRequest = UUID()
        }
    }

    private func handle(_ event: SSHSessionEvent, attempt: UUID) {
        guard generation == attempt, session != nil else { return }
        switch event {
        case .checkingHost: status = "terminal.checkingHost"
        case .authenticating: status = "terminal.authenticating"
        case .authenticationChallenge(let challenge):
            guard acceptUserInput else {
                session?.cancelAuthentication(id: challenge.id)
                return
            }
            pendingAuthentication = challenge
        case .openingShell: status = "terminal.openingShell"
        case .shellReady:
            connecting = false
            hasConnected = true
            openedCurrentShell = true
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
            pendingAuthentication = nil
            switch failure {
            case nil: status = "terminal.disconnected"
            case .hostKeyRequiresTrust(let observed):
                status = allowTrustChanges ? "terminal.firstTrust" : "cloud.hostUnverified"
                if allowTrustChanges { pendingTrust = .init(observed: observed, previous: nil) }
                else { requiresCloudHostReview = true }
            case .hostKeyChanged(let observed, let expected):
                status = allowTrustChanges ? "terminal.hostChanged" : "cloud.hostMismatch"
                if allowTrustChanges { pendingTrust = .init(observed: observed, previous: expected) }
                else { requiresCloudHostReview = true }
            case .hostKeyChangedDuringSession:
                status = allowTrustChanges ? "terminal.hostChanged" : "cloud.hostMismatch"
                requiresCloudHostReview = !allowTrustChanges
            case .invalidPassword: status = "terminal.invalidPassword"
            case .missingPrivateKey(let address): status = "terminal.missingPrivateKey \(address.displayText)"
            case .invalidRoute: status = "terminal.invalidJumpRoute"
            case .jumpUnavailable(let address): status = "terminal.jumpUnavailable \(address.displayText)"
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
