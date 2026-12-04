#if canImport(CloudSSHRDPShim)
import CloudSSHMobileCore
import SwiftUI
import UIKit

struct RemoteDesktopView: View {
    private let name: String
    private let endpoint: String?
    private let manual: Bool
    private let route: CloudWindowsServer.Route
    private let load: @MainActor (String, String?) async throws -> DesktopTarget
    private let loadPeer: (@MainActor () async throws -> RDPPeerConnectionSettings)?
    private let firstFrame: () -> Void
    private let localAddress: SSHAddress?
    private let readPassword: () -> String?
    private let saveFingerprint: ((String?, String) throws -> Void)?
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var phase
    @StateObject private var desktop = RDPDirectController()
    @State private var showKeyboard = false
    @State private var request: Task<Void, Never>?
    @State private var issue: ConnectionIssue?
    @State private var hasConnected = false
    @State private var password = ""
    @State private var useTemporaryPassword = false
    @State private var localFingerprint: String?
    @State private var proposedFingerprint: String?
    @State private var tunnel: RDPWebSocketTunnel?
    @State private var peer: RDPPeerConnection?
    @State private var activeRoute: CloudWindowsServer.Route?
    @State private var fullscreen = false
    @State private var dynamicResolution = true
    @State private var showDetails = false
    @State private var showRotationError = false

    private enum DesktopTarget {
        case direct(RDPDirectLogin)
        case tunnel(RDPDirectLogin, host: String, access: MobileRDPCredentials.TunnelAccess?)
    }

    private enum ConnectionIssue {
        case invalidPassword, interrupted, background, network, changed, unverified, unauthorized, access, busy, storage

        var message: LocalizedStringKey {
            switch self {
            case .invalidPassword: "terminal.invalidPassword"
            case .interrupted: "rdp.connectionInterrupted"
            case .background: "rdp.backgroundDisconnected"
            case .network: "rdp.failed"
            case .changed: "cloud.serverChanged"
            case .unverified: "rdp.needsPin"
            case .unauthorized: "cloud.unauthorized"
            case .access: "cloud.accessNeeded"
            case .busy: "cloud.retryLater"
            case .storage: "storage.saveFailed"
            }
        }

        var requiresDirectory: Bool {
            switch self {
            case .changed, .unverified, .unauthorized, .access: true
            default: false
            }
        }
    }

    init(profile: CloudWindowsServer, load: @escaping @MainActor () async throws -> MobileRDPCredentials,
         loadPeer: @escaping @MainActor () async throws -> RDPPeerConnectionSettings, firstFrame: @escaping () -> Void = {}) {
        name = profile.name
        endpoint = profile.route == .connector ? nil : displayEndpoint(profile.host, port: profile.port)
        manual = false
        route = profile.route
        localAddress = nil
        readPassword = { nil }
        saveFingerprint = nil
        self.firstFrame = firstFrame
        if profile.supportsNativeConnector { self.loadPeer = loadPeer }
        else { self.loadPeer = nil }
        self.load = { _, _ in
            let credentials = try await load()
            let host: String
            let port: UInt16
            switch credentials.route {
            case .direct:
                guard let value = credentials.port.flatMap(UInt16.init(exactly:)) else { throw MobileCloudError.invalidResponse }
                host = credentials.host
                port = value
            case .tunnel:
                // The RDP server is reached through the supplied socket, and its own TLS leaf remains pinned.
                host = "127.0.0.1"
                port = 3389
            case .connector: throw MobileCloudError.unsupportedServer
            }
            let login = RDPDirectLogin(host: host, port: port, fingerprint: credentials.expectedFingerprint,
                                       username: credentials.login.username, domain: credentials.login.domain,
                                       password: credentials.login.password)
            return credentials.route == .tunnel
                ? .tunnel(login, host: credentials.host, access: credentials.tunnelAccess)
                : .direct(login)
        }
    }

    init(profile: LocalDesktopProfile, readPassword: @escaping () -> String? = { nil },
         saveFingerprint: ((String?, String) throws -> Void)? = nil, firstFrame: @escaping () -> Void) {
        name = profile.name
        endpoint = profile.address.displayText
        manual = true
        route = .direct
        loadPeer = nil
        localAddress = profile.address
        self.readPassword = readPassword
        self.saveFingerprint = saveFingerprint
        _localFingerprint = State(initialValue: profile.fingerprint)
        self.firstFrame = firstFrame
        load = { password, fingerprint in
            guard let fingerprint else { throw MobileCloudError.hostUnverified }
            let login = RDPDirectLogin(host: profile.address.host.value, port: profile.address.port, fingerprint: fingerprint,
                                       username: profile.username, domain: profile.domain, password: password)
            return .direct(login)
        }
    }

    var body: some View {
        NavigationStack {
            Group {
                if desktop.state == .displaying {
                    RDPDirectSurface(controller: desktop, showKeyboard: showKeyboard, dynamicResize: dynamicResolution,
                                     allowsInput: phase == .active && !showDetails)
                        .background(.black)
                        .safeAreaInset(edge: .bottom, spacing: 0) {
                            if showKeyboard { RDPKeyboardBar(send: desktop.shortcut) }
                        }
                        .overlay(alignment: .topTrailing) {
                            if fullscreen {
                                HStack(spacing: 8) {
                                    Button("rdp.rotateDisplay", systemImage: "iphone.landscape", action: rotateDisplay)
                                    Button("rdp.leaveFullscreen", systemImage: "arrow.down.right.and.arrow.up.left") {
                                        fullscreen = false
                                    }
                                }
                                .labelStyle(.iconOnly)
                                .buttonStyle(.bordered)
                                .controlSize(.large)
                                .padding(12)
                            }
                        }
                } else {
                    CenteredPage {
                        WorkspaceHeading(title: Text(verbatim: name), symbol: "desktopcomputer",
                                         detail: endpoint.map { Text(verbatim: $0).monospaced() },
                                         tint: .blue)
                        Label(routeLabel, systemImage: route == .direct ? "cable.connector" : "shield.lefthalf.filled")
                            .font(.footnote)
                        if isConnecting {
                            CenteredProgress(title: desktop.state == .connecting || peer != nil ? "rdp.connecting" : "cloud.receivingCredential")
                            Button(action: stop) { CenteredActionLabel(title: "common.cancel") }
                                .workspaceAction()
                        } else {
                            if let status { Text(status).font(.footnote).foregroundStyle(.secondary).multilineTextAlignment(.center) }
                            if let localAddress, needsLocalFingerprint {
                                certificateConfirmation(localAddress)
                            } else if requiresDirectory {
                                Button(action: close) { CenteredActionLabel(title: "sessions.servers") }
                                    .workspaceAction(prominent: true)
                            } else {
                                if manual {
                                    if usesSavedPassword {
                                        Label("profile.usingSavedPassword", systemImage: "key")
                                            .font(.subheadline).foregroundStyle(.secondary)
                                    } else {
                                        SecureField("auth.password", text: $password)
                                            .textContentType(.password).textInputAutocapitalization(.never)
                                            .autocorrectionDisabled().privacySensitive()
                                            .padding(12).background(.background, in: .rect(cornerRadius: 12))
                                    }
                                }
                                Button(action: connect) { CenteredActionLabel(title: connectTitle, symbol: "desktopcomputer") }
                                    .workspaceAction(prominent: true)
                                    .disabled(phase != .active || (manual && !usesSavedPassword && password.isEmpty))
                                if manual && readPassword() != nil {
                                    Button(useTemporaryPassword ? "rdp.useSavedPassword" : "rdp.useOtherPassword") {
                                        password = ""
                                        useTemporaryPassword.toggle()
                                    }
                                    .font(.subheadline)
                                    .disabled(phase != .active)
                                }
                            }
                        }
                    }
                }
            }
            .navigationTitle("rdp.title")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar(fullscreen ? .hidden : .visible, for: .navigationBar)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("common.close", action: close)
                }
                if desktop.state == .displaying {
                    ToolbarItemGroup(placement: .topBarTrailing) {
                        Button(showKeyboard ? "terminal.hideKeyboard" : "terminal.showKeyboard",
                               systemImage: showKeyboard ? "keyboard.chevron.compact.down" : "keyboard") {
                            showKeyboard.toggle()
                        }
                        Button("rdp.rotateDisplay", systemImage: "iphone.landscape", action: rotateDisplay)
                        Button("rdp.fullscreen", systemImage: "arrow.up.left.and.arrow.down.right") {
                            showKeyboard = false
                            fullscreen = true
                        }
                        Menu {
                            Toggle("rdp.dynamicResolution", isOn: $dynamicResolution)
                            Button("rdp.details", systemImage: "info.circle") { showDetails = true }
                            Button("terminal.disconnect", systemImage: "xmark.circle", role: .destructive, action: stop)
                        } label: { Label("rdp.details", systemImage: "ellipsis.circle") }
                    }
                }
            }
        }
        .privacySensitive()
        .statusBar(hidden: fullscreen)
        .alert("rdp.rotationUnavailable", isPresented: $showRotationError) {
            Button("common.ok", role: .cancel) {}
        }
        .sheet(isPresented: $showDetails) {
            NavigationStack {
                TimelineView(.periodic(from: .now, by: 1)) { _ in
                    Form {
                        LabeledContent { Text(routeLabel) } label: { Text("rdp.route") }
                        if let statistics = desktop.statistics() {
                            LabeledContent("rdp.resolution") { Text(verbatim: "\(statistics.width) × \(statistics.height)") }
                            LabeledContent("rdp.firstFrame") {
                                Text(Duration.milliseconds(statistics.firstFrameMilliseconds), format: .units(allowed: [.seconds], width: .abbreviated))
                            }
                            if let roundTrip = statistics.windowsRTTMilliseconds {
                                LabeledContent("rdp.windowsRoundTrip") {
                                    Text(Duration.milliseconds(roundTrip), format: .units(allowed: [.milliseconds], width: .abbreviated))
                                }
                            }
                            LabeledContent {
                                Text(statistics.displayControlReady ? "rdp.available" : "rdp.unavailable")
                            } label: { Text("rdp.displayControl") }
                        }
                    }
                }
                .navigationTitle("rdp.details")
                .navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) { Button("common.close") { showDetails = false } }
                }
            }
        }
        .onDisappear(perform: stop)
        .onChange(of: phase) { _, phase in
            if phase != .active { password = "" }
            if phase == .background && desktop.state == .displaying {
                stop()
                issue = .background
            } else if phase != .active && isConnecting && desktop.state != .displaying {
                stop()
            }
        }
    }

    private var isConnecting: Bool { request != nil || desktop.state == .connecting }
    private var usesSavedPassword: Bool { manual && !useTemporaryPassword && readPassword() != nil }

    private func rotateDisplay() {
        guard desktop.state == .displaying, phase == .active,
              let scene = UIApplication.shared.connectedScenes.compactMap({ $0 as? UIWindowScene })
                .first(where: { $0.activationState == .foregroundActive && $0.windows.contains(where: \.isKeyWindow) }) else { return }
        showKeyboard = false
        let orientation: UIInterfaceOrientationMask = scene.effectiveGeometry.interfaceOrientation.isLandscape ? .portrait : .landscape
        scene.requestGeometryUpdate(.iOS(interfaceOrientations: orientation)) { _ in
            Task { @MainActor in
                if desktop.state == .displaying { showRotationError = true }
            }
        }
    }

    private var needsLocalFingerprint: Bool {
        saveFingerprint != nil && (localFingerprint == nil || desktop.state == .certificateRejected)
    }

    private func certificateConfirmation(_ address: SSHAddress) -> some View {
        VStack(spacing: 12) {
            if desktop.state == .certificateRejected, let localFingerprint {
                LabeledContent("rdp.currentPin") {
                    Text(verbatim: localFingerprint).monospaced().textSelection(.enabled)
                }
            } else {
                Text("rdp.localPinRequired").font(.footnote).foregroundStyle(.secondary)
            }
            Text("rdp.localFingerprintConfirmNote").font(.footnote).foregroundStyle(.secondary)
            WindowsCertificateObservation(address: address, applyTitle: "rdp.reviewObservedFingerprint", observe: { endpoint in
                try await RDPCertificateProbe.observe(host: endpoint.host.value, port: endpoint.port)
            }) { proposedFingerprint = $0 }
        }
        .alert("rdp.verifyPin", isPresented: Binding(
            get: { proposedFingerprint != nil },
            set: { if !$0 { proposedFingerprint = nil } }
        ), presenting: proposedFingerprint) { fingerprint in
            Button(usesSavedPassword ? "rdp.trustAndConnect" : "rdp.trustObservedFingerprint") {
                confirmLocalFingerprint(fingerprint)
            }
            Button("common.cancel", role: .cancel) {}
        } message: { _ in
            Text("rdp.localFingerprintConfirmNote")
        }
        .onChange(of: phase) { _, value in
            if value == .background { proposedFingerprint = nil }
        }
    }

    private func confirmLocalFingerprint(_ observed: String) {
        guard phase == .active, needsLocalFingerprint, let saveFingerprint,
              let fingerprint = try? LocalDesktopProfile.normalizedFingerprint(observed) else { return }
        do {
            try saveFingerprint(localFingerprint, fingerprint)
            localFingerprint = fingerprint
            proposedFingerprint = nil
            issue = nil
            desktop.disconnect()
            if usesSavedPassword { connect() }
        } catch {
            issue = .storage
        }
    }

    private var requiresDirectory: Bool {
        desktop.state == .certificateRejected || issue?.requiresDirectory == true
    }

    private var connectTitle: LocalizedStringKey {
        if hasConnected { return "terminal.reconnect" }
        return status == nil ? "terminal.connect" : "common.retry"
    }

    private var routeLabel: LocalizedStringKey {
        switch activeRoute ?? route {
        case .direct: "terminal.direct"
        case .tunnel: "rdp.tunnel"
        case .connector: "rdp.connector"
        }
    }

    private var status: LocalizedStringKey? {
        if let issue { return issue.message }
        if desktop.state == .certificateRejected { return "rdp.pinMismatch" }
        switch desktop.state {
        case .failed: return "rdp.failed"
        case .closed: return "terminal.disconnected"
        default: return hasConnected ? "terminal.disconnected" : nil
        }
    }

    private func connect() {
        guard phase == .active, !isConnecting, desktop.state != .displaying, !requiresDirectory, !needsLocalFingerprint else { return }
        let submitted = usesSavedPassword ? readPassword() ?? "" : password
        password = ""
        guard !manual || LocalDesktopProfile.validPassword(submitted) else {
            issue = .invalidPassword
            return
        }
        issue = nil
        request = Task { @MainActor in
            defer { if !Task.isCancelled { request = nil } }
            do {
                try Task.checkCancellation()
                guard phase == .active else { return }
                if let loadPeer, let prepared = try await prepareConnector(loadPeer) {
                    try Task.checkCancellation()
                    guard phase == .active else { endTransport(); return }
                    try startConnector(prepared.bridge, login: prepared.login)
                    return
                }
                guard route != .connector else { throw MobileCloudError.unsupportedServer }
                try Task.checkCancellation()
                guard phase == .active else { return }
                let target = try await load(submitted, localFingerprint)
                guard !Task.isCancelled, phase == .active else { return }
                switch target {
                case .direct(let login):
                    _ = startDesktop(login)
                case .tunnel(let login, let host, let access):
                    let tunnel = try RDPWebSocketTunnel(host: host, accessID: access?.clientID, accessSecret: access?.clientSecret)
                    if startDesktop(login, streamFD: tunnel.engineSocket) {
                        self.tunnel = tunnel
                    } else {
                        tunnel.stop()
                    }
                }
            } catch is CancellationError {
                if !Task.isCancelled { endTransport() }
            } catch {
                guard !Task.isCancelled else { return }
                endTransport()
                switch error as? MobileCloudError {
                case .serverChanged: issue = .changed
                case .hostUnverified: issue = .unverified
                case .unauthorized: issue = .unauthorized
                case .accessRequired, .accessUnavailable: issue = .access
                case .rateLimited, .busy: issue = .busy
                default: issue = .network
                }
            }
        }
    }

    private func prepareConnector(_ loadPeer: @MainActor () async throws -> RDPPeerConnectionSettings) async throws
        -> (bridge: RDPPeerConnection, login: RDPDirectLogin)? {
        do {
            let settings = try await loadPeer()
            try Task.checkCancellation()
            guard phase == .active else { throw CancellationError() }
            let bridge = try RDPPeerConnection(request: settings.request)
            peer = bridge
            activeRoute = .connector
            try await bridge.negotiate(ticket: settings.credentials.ticket, renew: settings.renew)
            let windows = settings.credentials.login
            return (bridge, RDPDirectLogin(host: "127.0.0.1", port: 3389,
                fingerprint: settings.credentials.expectedFingerprint, username: windows.username,
                domain: windows.domain, password: windows.password))
        } catch {
            try Task.checkCancellation()
            guard route != .connector else { throw error }
            switch error {
            case MobileCloudError.rdpPeerUnavailable, RDPPeerConnection.PreflightError.unavailable:
                endTransport()
                return nil
            default: throw error
            }
        }
    }

    private func startConnector(_ bridge: RDPPeerConnection, login: RDPDirectLogin) throws {
        // After FreeRDP starts, terminal errors end the session on this route.
        guard startDesktop(login, streamFD: bridge.engineSocket, inputActivity: { [weak bridge] in bridge?.activity() }),
              bridge.activate() else {
            desktop.disconnect()
            throw MobileCloudError.network
        }
    }

    private func startDesktop(_ login: RDPDirectLogin, streamFD: Int32? = nil, inputActivity: (() -> Void)? = nil) -> Bool {
        desktop.connect(login, streamFD: streamFD, inputActivity: inputActivity, firstFrame: {
            hasConnected = true
            if let peer { peer.desktopReady() }
            else { firstFrame() }
        }, finished: { hadFrame in
            endTransport()
            if hadFrame { issue = .interrupted }
        })
    }

    private func close() {
        stop()
        dismiss()
    }

    private func stop() {
        request?.cancel()
        request = nil
        password = ""
        issue = nil
        desktop.disconnect()
        endTransport()
    }

    private func endTransport() {
        activeRoute = nil
        showKeyboard = false
        fullscreen = false
        showDetails = false
        tunnel?.stop()
        tunnel = nil
        peer?.stop()
        peer = nil
    }
}

struct LocalDesktopEditor: View {
    let profile: LocalDesktopProfile?
    let duplicate: Bool
    let save: (LocalDesktopProfile, LocalPasswordUpdate) throws -> Void
    let hasSavedPassword: Bool
    @Environment(\.dismiss) private var dismiss
    @State private var name: String
    @State private var host: String
    @State private var port: String
    @State private var username: String
    @State private var domain: String
    @State private var tags: String
    @State private var issue: LocalizedStringKey?
    @State private var password = ""
    @State private var keepSavedPassword = true
    @Environment(\.scenePhase) private var phase

    init(profile: LocalDesktopProfile?, duplicate: Bool, hasSavedPassword: Bool,
         save: @escaping (LocalDesktopProfile, LocalPasswordUpdate) throws -> Void) {
        self.profile = profile
        self.duplicate = duplicate
        self.save = save
        self.hasSavedPassword = hasSavedPassword
        _name = State(initialValue: profile?.name ?? "")
        _host = State(initialValue: profile?.address.host.value ?? "")
        _port = State(initialValue: profile.map { String($0.address.port) } ?? "3389")
        _username = State(initialValue: profile?.username ?? "")
        _domain = State(initialValue: profile?.domain ?? "")
        _tags = State(initialValue: profile?.tags.joined(separator: ", ") ?? "")
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("profile.connectionDetails") {
                    TextField("profile.name", text: $name)
                    TextField("profile.host", text: $host).textInputAutocapitalization(.never).autocorrectionDisabled()
                    TextField("profile.port", text: $port).keyboardType(.numberPad)
                    TextField("profile.tags", text: $tags).autocorrectionDisabled()
                }
                Section {
                    TextField("rdp.username", text: $username).textInputAutocapitalization(.never).autocorrectionDisabled()
                    TextField("rdp.domain", text: $domain).textInputAutocapitalization(.never).autocorrectionDisabled()
                    SecureField("rdp.localPassword", text: $password).privacySensitive()
                        .textContentType(.password).textInputAutocapitalization(.never).autocorrectionDisabled()
                    if canKeepPassword && password.isEmpty {
                        Toggle("profile.keepPassword", isOn: $keepSavedPassword)
                    }
                } header: {
                    Text("profile.loginDetails")
                } footer: {
                    Text("rdp.localPasswordNote")
                }
                if let issue { Text(issue).foregroundStyle(.secondary) }
            }
            .navigationTitle(duplicate ? "profile.duplicate" : (profile == nil ? "rdp.add" : "profile.edit"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("common.cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) { Button("common.save", action: commit) }
            }
        }
        .onChange(of: phase) { _, value in if value == .background { password = "" } }
    }

    private var target: SSHAddress? { try? SSHAddress(host: host, port: port) }
    private var canKeepPassword: Bool {
        hasSavedPassword && target == profile?.address && username == profile?.username && domain == profile?.domain
    }

    private func commit() {
        do {
            let address = try SSHAddress(host: host, port: port)
            let pin = address == profile?.address ? profile?.fingerprint : nil
            let value = try LocalDesktopProfile(id: (duplicate ? nil : profile?.id) ?? UUID(), name: name, address: address,
                                                username: username, domain: domain, fingerprint: pin,
                                                tags: tags.split(whereSeparator: { $0 == "," || $0 == "，" }).map(String.init))
            let update: LocalPasswordUpdate
            if password.isEmpty {
                update = canKeepPassword && keepSavedPassword ? .keep : .remove
            } else {
                guard LocalDesktopProfile.validPassword(password) else { issue = "terminal.invalidPassword"; return }
                update = .save(password)
            }
            try save(value, update)
            dismiss()
        } catch LocalProfileError.invalidName { issue = "profile.invalidName" }
        catch LocalProfileError.invalidHost { issue = "profile.invalidHost" }
        catch LocalProfileError.invalidPort { issue = "profile.invalidPort" }
        catch LocalProfileError.invalidUsername { issue = "profile.invalidUsername" }
        catch LocalProfileError.invalidTags { issue = "profile.invalidTags" }
        catch { issue = "storage.saveFailed" }
    }
}

private struct RDPKeyboardBar: View {
    let send: ([UInt16]) -> Void

    var body: some View {
        ScrollView(.horizontal) {
            HStack(spacing: 6) {
                key("Esc", accessibility: "rdp.key.escape", code: 0x01)
                key("Tab", accessibility: "rdp.key.tab", code: 0x0f)
                key("←", accessibility: "rdp.key.left", code: 0x14b)
                key("↑", accessibility: "rdp.key.up", code: 0x148)
                key("↓", accessibility: "rdp.key.down", code: 0x150)
                key("→", accessibility: "rdp.key.right", code: 0x14d)
                key("PgUp", accessibility: "rdp.key.pageUp", code: 0x149)
                key("PgDn", accessibility: "rdp.key.pageDown", code: 0x151)
                Menu {
                    Button("rdp.key.windows") { send([0x15b]) }
                    Button("Alt + Tab") { send([0x38, 0x0f]) }
                    Button("rdp.key.windowsSecurity") { send([0x1d, 0x38, 0x14f]) }
                    Button("rdp.key.delete") { send([0x153]) }
                } label: {
                    Label("rdp.key.shortcuts", systemImage: "ellipsis")
                        .labelStyle(.iconOnly)
                        .frame(minWidth: 44, minHeight: 44)
                }
            }
            .buttonStyle(.bordered)
            .padding(.horizontal, 8)
            .padding(.vertical, 4)
        }
        .scrollIndicators(.hidden)
        .background(.bar)
    }

    private func key(_ title: String, accessibility: LocalizedStringKey, code: UInt16) -> some View {
        Button { send([code]) } label: {
            Text(verbatim: title).font(.footnote.monospaced())
                .frame(minWidth: 26, minHeight: 32)
        }
        .accessibilityLabel(Text(accessibility))
    }
}
#endif
