import AVFoundation
import AuthenticationServices
import CloudSSHMobileCore
import CoreTransferable
import ImageIO
import PhotosUI
import SwiftUI
import UIKit
import UniformTypeIdentifiers
import Vision
import VisionKit

struct InstanceDiscoveryView: View {
    private struct HostVerification: Identifiable {
        let server: CloudServer
        let deviceID: String
        var id: Int { server.id }
    }

    @ObservedObject var model: CloudDirectoryModel
    let connect: (CloudServer) -> Void
    @Environment(\.scenePhase) private var phase
    @State private var kind: ServerProtocol = .ssh
    @State private var scanner = false
    @State private var photo: PhotosPickerItem?
    @State private var showAccount = false
    @State private var showSnippets = false
    @State private var editing: CloudServer?
    @State private var editingProfile: CloudSSHProfileEditor.Mode?
    @State private var removingProfile: CloudServer?
    @State private var profileError: LocalizedStringKey?
    @State private var verifyingHost: HostVerification?
    @State private var desktop: CloudWindowsServer?
    @State private var editingDesktop: CloudWindowsProfileEditor.Mode?
    @State private var removingDesktop: CloudWindowsServer?
    @State private var verifyingDesktop: CloudWindowsServer?

    var body: some View {
        Group {
            if model.bound && model.needsAccessSignIn {
                CenteredPage {
                    WorkspaceHeading(title: Text("cloud.accessSignIn"), symbol: "lock.shield",
                                     detail: Text(verbatim: model.address).monospaced())
                    if model.busy { CenteredProgress(title: "cloud.preparingPairing") }
                    else {
                        if let message = model.message { Text(message).font(.footnote).foregroundStyle(.secondary) }
                        Button(action: model.renewAccess) { CenteredActionLabel(title: "cloud.accessSignIn", symbol: "person.badge.key") }
                            .workspaceAction(prominent: true)
                    }
                }
            } else if model.bound {
                CloudServerDirectory(kind: $kind, servers: model.servers, windows: model.windows, busy: model.busy,
                                     loadedSSH: model.loadedSSH, loadedWindows: model.loadedWindows, message: model.message,
                                     hasNextPage: model.hasNextPage, loadMore: model.more, refresh: model.refresh,
                                     edit: editSelectedServer,
                                     serverSearch: model.canSearchSSH
                                         ? Binding(get: { model.sshSearch }, set: model.setSSHSearch) : nil,
                                     searchingSSH: model.searchingSSH,
                                     canManageProfiles: model.canManageProfiles, canManageSSHRoutes: model.canManageSSHRoutes,
                                     canManageSSHCA: model.canManageSSHCA,
                                     ordersByRecent: model.ordersByRecent,
                                     duplicateProfile: { editingProfile = .duplicate($0) }, deleteProfile: { removingProfile = $0 },
                                     verify: { row in
                if let deviceID = model.serviceSession?.deviceID { verifyingHost = .init(server: row, deviceID: deviceID) }
            }, openDesktop: openDesktop, desktopActions: desktopActions,
                                     connect: connect)
            } else {
                CenteredPage {
                    setup
                    if let message = model.message {
                        Text(message).font(.footnote).foregroundStyle(.secondary).multilineTextAlignment(.center)
                    }
                }
            }
        }
        .toolbar {
            if model.bound {
                if model.canManageProfiles && kind == .ssh {
                    ToolbarItem(placement: .topBarTrailing) {
                        Button("cloud.profileAdd", systemImage: "plus") { editingProfile = .add }
                    }
                }
                if model.canManageWindows && kind == .windows {
                    ToolbarItem(placement: .topBarTrailing) {
                        Button("rdp.add", systemImage: "plus") { editingDesktop = .add }
                    }
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Menu {
                        Button("cloud.refresh", systemImage: "arrow.clockwise", action: model.reload).disabled(model.busy)
                        if model.canSearchSSH || model.canReadConnectionHistory {
                            Picker("profile.sort", selection: Binding(get: { model.ordersByRecent }, set: model.setOrdersByRecent)) {
                                Text(LocalizedStringKey(model.canSearchSSH ? "profile.sortName" : "cloud.defaultOrder")).tag(false)
                                if model.canReadConnectionHistory { Text("profile.sortRecent").tag(true) }
                            }
                            .disabled(model.busy)
                        }
                        if model.usesManagedAccess {
                            Button("cloud.accessSignIn", systemImage: "lock.shield", action: model.renewAccess).disabled(model.busy)
                        }
                        Button("cloud.snippets", systemImage: "list.bullet.rectangle") { showSnippets = true }
                        Button("cloud.accountDetails", systemImage: "person.crop.circle") { showAccount = true }
                    } label: { Label("cloud.actions", systemImage: "ellipsis.circle") }
                }
            }
        }
        .navigationDestination(isPresented: $showSnippets) { SnippetLibraryView(library: model.snippetLibrary) }
        .task { model.restoreOrReload() }
        .onChange(of: phase) { _, value in if value == .active && model.bound { model.reload() } }
        .task(id: phase == .active ? model.pendingID : nil) {
            if phase == .active, let id = model.pendingID { await model.waitForApproval(id: id) }
        }
        .task(id: photo) {
            guard let photo else { return }
            do {
                guard let scanned = try await photo.loadTransferable(type: PairQRPhoto.self) else { throw MobileAuthContractError.invalidPairing }
                try Task.checkCancellation()
                model.offer(scanned.invite)
            } catch { if !Task.isCancelled { model.invalidCode() } }
            if !Task.isCancelled { self.photo = nil }
        }
        .sheet(isPresented: $scanner) {
            NavigationStack {
                PairQRScanner { result in
                    scanner = false
                    if let result { model.offer(result) } else { model.cameraFailed() }
                }
                .ignoresSafeArea(edges: .bottom)
                .navigationTitle("cloud.scan")
                .navigationBarTitleDisplayMode(.inline)
                .toolbar { ToolbarItem(placement: .cancellationAction) { Button("common.cancel") { scanner = false } } }
            }
        }
        .sheet(item: $editing) { row in CloudServerEditor(row: row, save: model.edit) }
        .sheet(item: $editingProfile) { mode in
            CloudSSHProfileEditor(mode: mode, load: model.readSSHProfile, save: model.saveSSHProfile,
                                  canManageRoutes: model.canManageSSHRoutes, canManageSSHCA: model.canManageSSHCA,
                                  loadJumpCandidates: model.readJumpCandidates)
        }
        .sheet(item: $editingDesktop) { mode in
            CloudWindowsProfileEditor(mode: mode, load: model.readWindowsProfile, save: model.saveWindowsProfile)
        }
        .sheet(item: $verifyingDesktop) { row in
            CloudWindowsFingerprintView(server: row, observe: windowsCertificateObserver(for: row)) { fingerprint in
                try await model.setWindowsFingerprint(row, fingerprint: fingerprint)
            }
        }
        .fullScreenCover(item: $desktop, onDismiss: model.reload) { profile in
            #if canImport(CloudSSHRDPShim)
            let deviceID = model.serviceSession?.deviceID
            RemoteDesktopView(profile: profile, load: { try await model.loadRemoteDesktop(profile) },
                              loadPeer: { try await model.loadRemoteDesktopPeer(profile) },
                              firstFrame: { model.recordWindowsConnection(profile, deviceID: deviceID) })
            #else
            EmptyView()
            #endif
        }
        .confirmationDialog("cloud.profileDelete",
                            isPresented: Binding(get: { removingProfile != nil }, set: { if !$0 { removingProfile = nil } }),
                            titleVisibility: .visible) {
            if let row = removingProfile {
                Button("cloud.profileDelete", role: .destructive) {
                    Task {
                        do { try await model.deleteSSHProfile(row) }
                        catch { if !Task.isCancelled && model.bound { profileError = cloudProfileIssue(error) } }
                    }
                }
            }
        } message: {
            if let row = removingProfile { Text(verbatim: row.name) }
        }
        .confirmationDialog("cloud.profileDelete",
                            isPresented: Binding(get: { removingDesktop != nil }, set: { if !$0 { removingDesktop = nil } }),
                            titleVisibility: .visible) {
            if let row = removingDesktop {
                Button("cloud.profileDelete", role: .destructive) {
                    Task {
                        do { try await model.deleteWindowsProfile(row) }
                        catch { if !Task.isCancelled && model.bound { profileError = windowsProfileIssue(error) } }
                    }
                }
            }
        } message: {
            if let row = removingDesktop { Text(verbatim: row.name) }
        }
        .alert(profileError ?? "cloud.failed", isPresented: Binding(get: { profileError != nil }, set: { if !$0 { profileError = nil } })) {
            Button("common.ok", role: .cancel) {}
        }
        .sheet(item: $verifyingHost) { verification in
            CloudSSHHostVerificationView(server: verification.server, load: {
                try await model.loadSSHHostProbe(verification.server, deviceID: verification.deviceID)
            }, save: { previous, observed in
                try await model.saveSSHHostFingerprint(verification.server, deviceID: verification.deviceID,
                                                       previous: previous, observed: observed)
            })
        }
        .sheet(isPresented: $showAccount) { CloudAccountSheet(model: model) }
        .onChange(of: model.bound) { _, bound in
            if !bound {
                editing = nil
                editingProfile = nil
                removingProfile = nil
                desktop = nil
                editingDesktop = nil
                removingDesktop = nil
                verifyingDesktop = nil
                profileError = nil
                showAccount = false
                showSnippets = false
                verifyingHost = nil
                kind = .ssh
            }
        }
    }

    private func editSelectedServer(_ row: CloudServer) {
        if model.canManageProfiles && row.canEditCloudProfile(routes: model.canManageSSHRoutes, certificates: model.canManageSSHCA) {
            editingProfile = .edit(row)
        }
        else { editing = row }
    }

    private var openDesktop: ((CloudWindowsServer) -> Void)? {
        #if canImport(CloudSSHRDPShim)
        { desktop = $0 }
        #else
        nil
        #endif
    }

    private var desktopActions: CloudServerDirectory.DesktopActions? {
        guard model.canManageWindows else { return nil }
        return .init(edit: { editingDesktop = .edit($0) }, duplicate: { editingDesktop = .duplicate($0) }, verify: { verifyingDesktop = $0 },
                     delete: { removingDesktop = $0 })
    }

    private func windowsCertificateObserver(for row: CloudWindowsServer) -> (@MainActor () async throws -> String)? {
        #if canImport(CloudSSHRDPShim)
        guard row.route == .direct || row.nativeCertificateProbe == true else { return nil }
        return { try await model.observeWindowsCertificate(row) }
        #else
        return nil
        #endif
    }

    @ViewBuilder private var setup: some View {
        if let pending = model.pending {
            WorkspaceHeading(title: Text("cloud.approvalCode"), symbol: "number.square", detail: Text(verbatim: pending.identity.instance.value))
            Text(verbatim: pending.confirmation)
                .font(.system(.largeTitle, design: .monospaced).weight(.semibold))
                .lineLimit(1).minimumScaleFactor(0.65)
                .padding(.horizontal, 18).padding(.vertical, 12)
                .background(Color(uiColor: .secondarySystemGroupedBackground), in: .rect(cornerRadius: 16))
                .privacySensitive()
            Text("cloud.confirmOnWeb").font(.subheadline).foregroundStyle(.secondary).multilineTextAlignment(.center)
            if model.needsAccessSignIn {
                Button(action: model.renewAccess) { CenteredActionLabel(title: "cloud.accessSignIn", symbol: "lock.shield") }
                    .workspaceAction(prominent: true)
                    .disabled(model.busy)
            }
            cancelPairing
        } else if let invite = model.invite {
            WorkspaceHeading(title: Text("cloud.reviewInstance"), symbol: "checkmark.shield",
                             detail: Text(verbatim: invite.instance.value).monospaced())
            Text("cloud.pairReview").font(.subheadline).foregroundStyle(.secondary).multilineTextAlignment(.center)
            if model.busy {
                CenteredProgress(title: "cloud.preparingPairing")
            } else {
                Button(action: model.acceptInvite) {
                    CenteredActionLabel(title: invite.usesManagedAccess ? "cloud.accessSignIn" : "cloud.beginPairing", symbol: "link")
                }
                    .workspaceAction(prominent: true)
            }
            cancelPairing
        } else {
            WorkspaceHeading(title: Text("cloud.bindInstance"), symbol: "cloud", detail: Text("cloud.pairNote"))
            VStack(spacing: 10) {
                if DataScannerViewController.isSupported {
                    Button(action: startScanner) { CenteredActionLabel(title: "cloud.scan", symbol: "qrcode.viewfinder") }
                        .workspaceAction(prominent: true)
                }
                PhotosPicker(selection: $photo, matching: .images) {
                    CenteredActionLabel(title: "cloud.scanPhoto", symbol: "photo")
                }
                .workspaceAction(prominent: !DataScannerViewController.isSupported)
            }
            .disabled(model.busy)
        }
    }

    private var cancelPairing: some View {
        Button(role: .cancel, action: model.cancelPairing) { CenteredActionLabel(title: "common.cancel") }
            .workspaceAction()
    }

    private func startScanner() {
        Task { @MainActor in
            let allowed = await AVCaptureDevice.requestAccess(for: .video)
            if allowed && DataScannerViewController.isAvailable { scanner = true }
            else { model.cameraFailed() }
        }
    }
}

private struct CloudAccountSheet: View {
    @ObservedObject var model: CloudDirectoryModel
    @Environment(\.dismiss) private var dismiss
    @State private var unbind = false

    var body: some View {
        NavigationStack {
            Form {
                Section("cloud.instance") {
                    Text(verbatim: model.address).font(.subheadline.monospaced()).textSelection(.enabled)
                    if let username = model.username { LabeledContent("cloud.account", value: username) }
                    if let url = URL(string: model.address) {
                        Link(destination: url) { Label("cloud.openWebsite", systemImage: "safari") }
                    }
                }
                Section {
                    Button(role: .destructive) { unbind = true } label: { CenteredActionLabel(title: "cloud.unbind") }
                        .buttonStyle(.borderless)
                } footer: { Text("cloud.unbindNote") }
                if let message = model.message { Section { Text(message).foregroundStyle(.secondary) } }
            }
            .navigationTitle("cloud.accountDetails")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .confirmationAction) { Button("common.done") { dismiss() } } }
            .confirmationDialog("cloud.unbind", isPresented: $unbind, titleVisibility: .visible) {
                Button("cloud.unbind", role: .destructive, action: model.unbind)
                Button("common.cancel", role: .cancel) {}
            } message: { Text("cloud.unbindNote") }
        }
    }
}

@MainActor
final class CloudDirectoryModel: ObservableObject {
    private static let recentOrderPreference = "cloudssh.cloud.servers.recentOrder"
    struct Pending {
        let identity: MobileDeviceIdentity
        let confirmation: String
        let expiresAtMS: Int64
    }
    @Published private(set) var message: LocalizedStringKey?
    @Published private(set) var busy = false
    @Published private(set) var servers: [CloudServer] = []
    @Published private(set) var windows: [CloudWindowsServer] = []
    @Published private(set) var loadedSSH = false
    @Published private(set) var loadedWindows = false
    @Published private(set) var username: String?
    @Published private(set) var canManageShares = false
    @Published private(set) var canManageProfiles = false
    @Published private(set) var canManageSSHRoutes = false
    @Published private(set) var canManageSSHCA = false
    @Published private(set) var canManageWindows = false
    @Published private(set) var canManageMemory = false
    @Published private(set) var invite: MobilePairingInvite?
    @Published private(set) var pending: Pending?
    @Published private var saved: MobileDeviceSession?
    @Published private(set) var hasNextPage = false
    @Published private(set) var needsAccessSignIn = false
    @Published private(set) var canReadConnectionHistory = false
    @Published private(set) var canSearchSSH = false
    @Published private(set) var sshSearch = ""
    @Published private(set) var searchingSSH = false
    @Published private(set) var canShareTerminalWithMCP = false
    @Published private(set) var ordersByRecent = false
    private var cursor: Int?
    private var recentCursor: String?
    private var sshQuery = ""
    private var searchWork: Task<Void, Never>?
    private var restored = false
    private var generation = UUID()
    private var credentialInProgress = false
    private var work: Task<Void, Never>?
    private var claimingSigner: MobileDeviceSigner?
    private let vault = MobileSessionVault()
    var bound: Bool { saved != nil }
    var serviceSession: MobileDeviceSession? { saved }
    var usesManagedAccess: Bool { saved?.identity.access != nil }

    func invalidateServiceSession(_ deviceID: String) {
        if saved?.deviceID == deviceID { expireBinding() }
    }

    func loadThemeLibrary() async throws -> CloudTerminalThemeLibrary {
        try await withAccountSession { api, device in try await api.terminalThemeLibrary(device: device) }
    }

    func editTheme(_ edit: CloudTerminalThemeEdit) async throws {
        try await withAccountSession { api, device in try await api.editTerminalTheme(device: device, edit: edit) }
    }

    func loadTerminalShortcuts() async throws -> CloudTerminalShortcuts {
        try await withAccountSession { api, device in try await api.terminalShortcuts(device: device) }
    }

    func saveTerminalShortcuts(_ shortcuts: [TerminalShortcut], _ revision: String) async throws {
        try await withAccountSession { api, device in
            try await api.saveTerminalShortcuts(device: device, shortcuts: shortcuts, revision: revision)
        }
    }

    func loadRemoteDesktop(_ profile: CloudWindowsServer) async throws -> MobileRDPCredentials {
        guard let session = saved else { throw MobileCloudError.unauthorized }
        return try await withAccountSession { api, device in
            let recipient = MobileRDPRecipient()
            let envelope = try await api.rdpConnection(device: device, server: profile, recipientKey: recipient.publicKey)
            return try recipient.open(envelope, session: session, server: profile, nowMS: nowMS)
        }
    }

    #if canImport(CloudSSHRDPShim)
    func observeWindowsCertificate(_ profile: CloudWindowsServer) async throws -> String {
        guard let session = saved else { throw MobileCloudError.unauthorized }
        return try await withAccountSession { api, device in
            switch profile.route {
            case .direct:
                let address = try SSHAddress(host: profile.host, port: String(profile.port ?? 3389))
                return try await RDPCertificateProbe.observe(host: address.host.value, port: address.port)
            case .tunnel:
                let recipient = MobileRDPRecipient()
                let envelope = try await api.rdpTunnelProbe(device: device, server: profile, recipientKey: recipient.publicKey)
                let target = try recipient.openTunnelProbe(envelope, session: session, server: profile, nowMS: nowMS)
                try Task.checkCancellation()
                let tunnel = try RDPWebSocketTunnel(host: target.host, accessID: target.tunnelAccess?.clientID,
                                                    accessSecret: target.tunnelAccess?.clientSecret)
                defer { tunnel.stop() }
                return try await RDPCertificateProbe.observe(host: "127.0.0.1", port: 3389, streamFD: tunnel.engineSocket)
            case .connector:
                let grant = try await api.rdpPeerProbeTicket(device: device, server: profile)
                try Task.checkCancellation()
                let request = try await api.makeRDPPeerProbeWebSocketRequest(device: device, server: profile)
                let peer = try RDPPeerConnection(request: request)
                defer { peer.stop() }
                return try await withTaskCancellationHandler {
                    try await peer.negotiate(ticket: grant.ticket)
                    return try await RDPCertificateProbe.observe(host: "127.0.0.1", port: 3389, streamFD: peer.engineSocket) {
                        guard peer.activate(purpose: .certificate) else { throw MobileCloudError.network }
                    }
                } onCancel: {
                    Task { @MainActor in peer.stop() }
                }
            }
        }
    }

    func loadRemoteDesktopPeer(_ profile: CloudWindowsServer) async throws -> RDPPeerConnectionSettings {
        guard let session = saved else { throw MobileCloudError.unauthorized }
        return try await withAccountSession { api, device in
            let recipient = MobileRDPRecipient()
            let envelope = try await api.rdpPeerTicket(device: device, server: profile, recipientKey: recipient.publicKey)
            let credentials = try recipient.openPeer(envelope, session: session, server: profile, nowMS: nowMS)
            let request = try await api.makeRDPPeerWebSocketRequest(device: device, server: profile)
            return RDPPeerConnectionSettings(credentials: credentials, request: request) { [weak self] lease in
                guard let self, self.saved?.deviceID == session.deviceID else { throw MobileCloudError.unauthorized }
                try await self.withAccountSession { api, device in
                    try await api.renewRDPPeer(device: device, server: profile, lease: lease)
                }
            }
        }
    }
    #endif

    func readSSHProfile(_ row: CloudServer) async throws -> CloudSSHProfileDetails {
        try await withAccountSession { api, device in try await api.readSSHProfile(device: device, server: row) }
    }

    func readJumpCandidates() async throws -> [CloudServer] {
        let current = generation
        return try await withAccountSession { api, device in
            var after: Int?
            var candidates: [CloudServer] = []
            var seen = Set<Int>()
            repeat {
                let page = try await api.directory(device: device, after: after)
                try ensure(current)
                candidates += page.servers.filter { $0.jumpEligible == true && seen.insert($0.id).inserted }
                after = page.nextCursor
            } while after != nil
            return candidates
        }
    }

    func readCloudJumpChain(for server: CloudServer) async throws -> [CloudServer] {
        guard server.jumpServerID != nil else { return [] }
        let candidates = try await readJumpCandidates()
        let byID = Dictionary(uniqueKeysWithValues: candidates.map { ($0.id, $0) })
        var parents: [CloudServer] = []
        var seen = Set([server.id])
        var next = server.jumpServerID
        while let id = next {
            guard parents.count < LocalServerProfile.maximumJumpHosts, seen.insert(id).inserted,
                  let row = byID[id] else { throw MobileCloudError.serverChanged }
            parents.append(row)
            next = row.jumpServerID
        }
        return Array(parents.reversed())
    }

    func saveSSHProfile(_ previous: CloudSSHProfileDetails?, _ draft: CloudSSHProfileDraft) async throws {
        try await withAccountSession { api, device in
            if let previous { try await api.updateSSHProfile(device: device, previous: previous, draft: draft) }
            else { try await api.createSSHProfile(device: device, draft: draft) }
        }
        reload()
    }

    func deleteSSHProfile(_ row: CloudServer) async throws {
        try await withAccountSession { api, device in try await api.deleteSSHProfile(device: device, server: row) }
        reload()
    }

    func readWindowsProfile(_ row: CloudWindowsServer) async throws -> CloudWindowsProfileDetails {
        try await withAccountSession { api, device in try await api.readWindowsProfile(device: device, server: row) }
    }

    func saveWindowsProfile(_ previous: CloudWindowsProfileDetails?, _ draft: CloudWindowsProfileDraft) async throws {
        try await withAccountSession { api, device in
            if let previous { _ = try await api.updateWindowsProfile(device: device, previous: previous, draft: draft) }
            else { _ = try await api.createWindowsProfile(device: device, draft: draft) }
        }
        reload()
    }

    func deleteWindowsProfile(_ row: CloudWindowsServer) async throws {
        try await withAccountSession { api, device in try await api.deleteWindowsProfile(device: device, server: row) }
        reload()
    }

    func setWindowsFingerprint(_ row: CloudWindowsServer, fingerprint: String) async throws {
        try await withAccountSession { api, device in
            _ = try await api.setWindowsFingerprint(device: device, server: row, fingerprint: fingerprint)
        }
        reload()
    }

    func readWindowsConnector(_ row: CloudWindowsServer) async throws -> CloudWindowsConnectorStatus {
        try await withAccountSession { api, device in try await api.readWindowsConnector(device: device, server: row) }
    }

    func revokeWindowsConnector(_ row: CloudWindowsServer, previous: CloudWindowsConnectorStatus) async throws {
        try await withAccountSession { api, device in
            try await api.revokeWindowsConnector(device: device, server: row, previous: previous)
        }
        reload()
    }

    func downloadWindowsConnectorSetup(_ row: CloudWindowsServer) async throws -> MobileWindowsConnectorSetup {
        try await withAccountSession { api, device in
            try await api.downloadWindowsConnectorSetup(device: device, profileID: row.id, revision: row.revision)
        }
    }

    private func withAccountSession<T>(_ action: @MainActor (CloudMobileAPI, MobileDeviceIdentity) async throws -> T) async throws -> T {
        guard let saved else { throw MobileCloudError.unauthorized }
        let current = generation
        do {
            let result = try await action(CloudMobileAPI(instance: saved.instance), saved.identity)
            try ensure(current)
            return result
        } catch MobileCloudError.unauthorized {
            if current == generation { expireBinding() }
            throw MobileCloudError.unauthorized
        } catch MobileCloudError.accessRequired {
            if current == generation { needsAccessSignIn = true }
            throw MobileCloudError.accessRequired
        }
    }
    var address: String { saved?.instance.value ?? "" }
    var pendingID: String? { pending?.identity.deviceID }
    private var nowMS: Int64 { Int64(Date().timeIntervalSince1970 * 1000) }

    private func restore() throws {
        if restored { return }
        saved = try vault.load()
        restored = true
    }

    func restoreOrReload() {
        do { try restore(); if bound { reload() } }
        catch { message = "cloud.storageFailed" }
    }

    func offer(_ raw: String) {
        do { offer(try MobilePairingInvite(raw)) }
        catch { invalidCode() }
    }
    func offer(_ offer: MobilePairingInvite) {
        do { try restore() } catch { message = "cloud.storageFailed"; return }
        guard !bound else { message = "cloud.alreadyBound"; return }
        guard pending == nil, !busy else { return }
        claimingSigner = nil
        invite = offer
        message = nil
    }
    func invalidCode() { message = "cloud.invalidCode" }
    func cameraFailed() { message = "cloud.cameraUnavailable" }

    func acceptInvite() {
        guard let invite, !bound, pending == nil else { return }
        run { current in
            let access: MobileAccessSession?
            if invite.usesManagedAccess {
                let authorization = try await AccessBrowser.authorize(instance: invite.instance)
                try self.ensure(current)
                access = MobileAccessSession(authorization: authorization)
            } else { access = nil }
            let signer = try self.claimingSigner ?? MobileDeviceSigner()
            self.claimingSigner = signer
            let name = UIDevice.current.userInterfaceIdiom == .pad ? "iPad" : "iPhone"
            let result = try await CloudMobileAPI(instance: invite.instance).claim(invite, signer: signer, name: name, access: access)
            let identity = try MobileDeviceIdentity(instance: invite.instance, deviceID: result.id, signer: signer, access: access)
            try self.ensure(current)
            self.pending = Pending(identity: identity, confirmation: result.confirmation, expiresAtMS: result.expiresAtMS)
            self.invite = nil
            self.claimingSigner = nil
        }
    }

    func renewAccess() {
        guard let access = saved?.identity.access ?? pending?.identity.access else { return }
        run { current in
            let authorization = try await AccessBrowser.authorize(instance: access.instance)
            try self.ensure(current)
            try await access.replace(with: authorization)
            try self.ensure(current)
            self.needsAccessSignIn = false
            if self.bound { try await self.readPage(append: false, current: current) }
        }
    }

    func waitForApproval(id: String) async {
        guard let pending, pending.identity.deviceID == id else { return }
        let current = generation
        let api = CloudMobileAPI(instance: pending.identity.instance)
        do {
            // The owner may have approved while the app was suspended. Always check once on return;
            // the server, not the phone, decides whether the invitation expired before approval.
            while true {
                try ensure(current)
                let status: String?
                do { status = try await api.approvedAccount(device: pending.identity) }
                catch MobileCloudError.accessRequired {
                    guard nowMS < pending.expiresAtMS + 15_000 else { throw MobileCloudError.pairingClosed }
                    needsAccessSignIn = true
                    try await Task.sleep(for: .seconds(2))
                    continue
                }
                catch MobileCloudError.network {
                    guard nowMS < pending.expiresAtMS + 15_000 else { throw MobileCloudError.pairingClosed }
                    try await Task.sleep(for: .seconds(3))
                    continue
                }
                try ensure(current)
                guard let account = status else {
                    guard nowMS < pending.expiresAtMS + 15_000 else { throw MobileCloudError.pairingClosed }
                    try await Task.sleep(for: .seconds(2))
                    continue
                }
                let session = try MobileDeviceSession(identity: pending.identity, accountID: account)
                do { try await vault.saveNew(session) { try ensure(current) } }
                catch is CancellationError { return }
                catch {
                    cancelPairing()
                    message = "cloud.storageFailed"
                    return
                }
                do { try ensure(current) }
                catch {
                    if saved == nil, (try? vault.load())?.deviceID == session.deviceID { try? vault.remove() }
                    return
                }
                saved = session
                needsAccessSignIn = false
                self.pending = nil
                reload()
                return
            }
        } catch is CancellationError { }
        catch {
            if !Task.isCancelled && current == generation {
                cancelPairing()
                message = error as? MobileCloudError == .invalidProof ? "cloud.checkClock" : "cloud.pairClosed"
            }
        }
    }

    func cancelPairing() {
        let candidate = pending?.identity
        stopWork()
        pending = nil
        invite = nil
        claimingSigner = nil
        needsAccessSignIn = false
        if let candidate { notifyUnbind(candidate, showFailure: false) }
    }

    func reload() { run { try await self.readPage(append: false, current: $0) } }
    func more() {
        guard !searchingSSH, loadedSSH else { return }
        run { current in
            do { try await self.readPage(append: true, current: current) }
            catch MobileCloudError.serverChanged {
                try await self.readPage(append: false, current: current, refreshAccount: false)
                self.message = "cloud.serverChanged"
            }
        }
    }

    func setSSHSearch(_ value: String) {
        guard canSearchSSH, sshSearch != value else { return }
        sshSearch = value
        var query = ""
        for character in value.trimmingCharacters(in: .whitespacesAndNewlines)
        where !character.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains) {
            guard query.utf8.count + String(character).utf8.count <= CloudMobileAPI.sshDirectoryQueryLimit else { break }
            query.append(character)
        }
        query = query.trimmingCharacters(in: .whitespacesAndNewlines)
        guard query != sshQuery else { return }
        sshQuery = query
        invalidateSSHPage()
        searchingSSH = true
        searchWork?.cancel()
        let scope = generation
        searchWork = Task { [weak self] in
            guard let self else { return }
            do {
                try await Task.sleep(for: .milliseconds(250))
                while busy || credentialInProgress {
                    try await Task.sleep(for: .milliseconds(100))
                }
                try ensure(scope)
                if !loadedSSH {
                    run { try await self.readPage(append: false, current: $0, refreshAccount: false) }
                    await work?.value
                }
                try ensure(scope)
                searchingSSH = false
                searchWork = nil
            } catch { }
        }
    }

    private func invalidateSSHPage() {
        cursor = nil
        recentCursor = nil
        hasNextPage = false
        loadedSSH = false
    }

    func setOrdersByRecent(_ value: Bool) {
        guard canReadConnectionHistory, !busy, !credentialInProgress, ordersByRecent != value else { return }
        ordersByRecent = value
        UserDefaults.standard.set(value, forKey: Self.recentOrderPreference)
        invalidateSSHPage()
        run { try await self.readPage(append: false, current: $0, refreshAccount: false) }
    }

    func recordSSHConnection(_ row: CloudServer, deviceID: String?) {
        guard canReadConnectionHistory, deviceID != nil, saved?.deviceID == deviceID else { return }
        Task {
            guard saved?.deviceID == deviceID else { return }
            do {
                try await withAccountSession { api, device in try await api.recordSSHConnection(device: device, server: row) }
                reload()
            } catch { }
        }
    }

    func recordWindowsConnection(_ row: CloudWindowsServer, deviceID: String?) {
        guard canReadConnectionHistory, deviceID != nil, saved?.deviceID == deviceID else { return }
        Task {
            guard saved?.deviceID == deviceID else { return }
            do {
                try await withAccountSession { api, device in try await api.recordWindowsConnection(device: device, server: row) }
                reload()
            } catch { }
        }
    }
    func refresh() async {
        reload()
        await work?.value
    }

    func edit(_ row: CloudServer, name: String, tags: [String]) async throws {
        guard let saved, !credentialInProgress else { throw MobileCloudError.busy }
        let current = generation
        do {
            try await CloudMobileAPI(instance: saved.instance).editServer(device: saved.identity, server: row, name: name, tags: tags)
            try ensure(current)
            try await readPage(append: false, current: current)
        } catch MobileCloudError.unauthorized {
            if current == generation { expireBinding() }
            throw MobileCloudError.unauthorized
        }
    }

    var snippetLibrary: SnippetLibrary {
        let current = generation
        return .cloud(
            scope: current,
            read: { try await self.withSnippetAPI(current) { api, device in try await api.snippets(device: device) } },
            save: { previous, name, command, category in
                try await self.withSnippetAPI(current) { api, device in
                    try await api.saveSnippet(device: device, previous: previous, name: name, command: command, category: category)
                }
            },
            remove: { snippet in
                try await self.withSnippetAPI(current) { api, device in try await api.deleteSnippet(device: device, snippet: snippet) }
            }
        )
    }

    private func withSnippetAPI<Result: Sendable>(
        _ current: UUID, operation: (CloudMobileAPI, MobileDeviceIdentity) async throws -> Result
    ) async throws -> Result {
        try ensure(current)
        guard let saved else { throw MobileCloudError.unauthorized }
        do {
            let result = try await operation(CloudMobileAPI(instance: saved.instance), saved.identity)
            try ensure(current)
            return result
        } catch MobileCloudError.unauthorized {
            if current == generation { expireBinding() }
            throw MobileCloudError.unauthorized
        }
    }

    func unbind() {
        do { try clearLocalBinding() }
        catch { message = "cloud.storageFailed" }
    }

    /// Clear before any network wait, including when offline. No late response can write a new record.
    func clearLocalBinding() throws {
        let identity = saved?.identity ?? pending?.identity ?? (try? vault.load())?.identity
        stopWork()
        try vault.remove()
        restored = true
        clearMemory()
        message = nil
        if let identity { notifyUnbind(identity, showFailure: true) }
    }

    func loadSSHHostProbe(_ row: CloudServer, deviceID: String) async throws -> MobileSSHHostProbe {
        guard let session = saved, session.deviceID == deviceID else { throw MobileCloudError.unauthorized }
        return try await withAccountSession { api, device in
            let recipient = MobileSSHRecipient()
            let envelope = try await api.requestSSHHostProbe(device: device, server: row, recipientKey: recipient.publicKey)
            return try recipient.openHostProbe(envelope, session: session, server: row, nowMS: nowMS)
        }
    }

    func saveSSHHostFingerprint(_ row: CloudServer, deviceID: String, previous: SSHFingerprint?, observed: SSHFingerprint) async throws {
        guard saved?.deviceID == deviceID else { throw MobileCloudError.unauthorized }
        if row.canInspectSavedHost {
            do {
                try await withAccountSession { api, device in
                    try await api.saveSSHHostFingerprint(device: device, server: row, previous: previous, observed: observed)
                }
                reload()
            } catch MobileCloudError.serverChanged {
                reload()
                throw MobileCloudError.serverChanged
            }
        } else {
            try await verifyFirstHost(row, fingerprint: observed)
        }
    }

    private func verifyFirstHost(_ row: CloudServer, fingerprint: SSHFingerprint) async throws {
        guard let saved else { throw MobileCloudError.unauthorized }
        let current = generation
        do {
            let api = CloudMobileAPI(instance: saved.instance)
            let verified = try await api.verifyDirectHost(device: saved.identity, server: row, fingerprint: fingerprint)
            try ensure(current)
            if let index = servers.firstIndex(of: row) { servers[index] = verified }
        } catch MobileCloudError.unauthorized {
            if current == generation { expireBinding() }
            throw MobileCloudError.unauthorized
        } catch MobileCloudError.serverChanged {
            if current == generation { reload() }
            throw MobileCloudError.serverChanged
        }
    }

    func loadCredential(_ row: CloudServer, deviceID: String?, ephemeralPublicKey: String?) async throws -> MobileSSHCredential {
        guard let saved, saved.deviceID == deviceID else { throw MobileCloudError.unauthorized }
        guard !busy, !credentialInProgress else { throw MobileCloudError.busy }
        credentialInProgress = true
        let current = generation
        defer { if current == generation { credentialInProgress = false } }
        do {
            let api = CloudMobileAPI(instance: saved.instance)
            let recipient = MobileSSHRecipient()
            if row.sshCaStatus != nil {
                guard let ephemeralPublicKey else { throw MobileCloudError.invalidResponse }
                let issued = try await api.requestSSHCA(device: saved.identity, server: row,
                    recipientKey: recipient.publicKey, publicKey: ephemeralPublicKey)
                try ensure(current)
                return try recipient.openSSHCA(issued, session: saved, server: row, nowMS: nowMS)
            }
            let challenge = try await api.connectionChallenge(device: saved.identity, server: row, recipientKey: recipient.publicKey)
            try ensure(current)
            let envelope = try await api.redeemConnection(device: saved.identity, nonce: challenge.nonce, server: row)
            try ensure(current)
            return try recipient.open(envelope, accountId: saved.accountID, server: row, challenge: challenge, nowMS: nowMS)
        } catch MobileCloudError.unauthorized {
            if current == generation { expireBinding() }
            throw MobileCloudError.unauthorized
        } catch MobileCloudError.accessRequired {
            if current == generation { needsAccessSignIn = true }
            throw MobileCloudError.accessRequired
        }
    }

    private func readPage(append: Bool, current: UUID, refreshAccount: Bool = true) async throws {
        guard let saved else { return }
        let after = append ? cursor : nil
        let afterRecent = append ? recentCursor : nil
        if append && (ordersByRecent ? afterRecent == nil : after == nil) { return }
        let api = CloudMobileAPI(instance: saved.instance)
        if !append && refreshAccount {
            async let profile = api.account(device: saved.identity)
            async let desktops = api.windowsDirectory(device: saved.identity)
            let (account, records) = try await (profile, desktops)
            guard account.accountId == saved.accountID, account.deviceId == saved.deviceID,
                  account.username.utf8.count <= 640 else { throw MobileCloudError.invalidResponse }
            try ensure(current)
            username = account.username
            canManageShares = account.shareManagement == true
            canManageProfiles = account.profileManagement == true
            canManageWindows = account.windowsProfileManagement == true
            canManageMemory = account.memoryManagement == true
            canReadConnectionHistory = account.connectionHistory == true
            canSearchSSH = account.sshDirectorySearch == true
            canShareTerminalWithMCP = account.mcpTerminalContext == true
            ordersByRecent = canReadConnectionHistory && UserDefaults.standard.bool(forKey: Self.recentOrderPreference)
            windows = records
            loadedWindows = true
        }
        let query = sshQuery
        let recent = ordersByRecent
        let page: CloudServerPage
        if canSearchSSH {
            page = try await api.searchSSHDirectory(device: saved.identity, query: query, recent: recent,
                                                    after: recent ? afterRecent : after.map(String.init))
        } else if recent {
            page = try await api.recentSSHDirectory(device: saved.identity, after: afterRecent)
        } else {
            page = try await api.directory(device: saved.identity, after: after)
        }
        try ensure(current)
        guard query == sshQuery, recent == ordersByRecent else { return }
        if append { servers += page.servers.filter { candidate in !servers.contains(where: { $0.id == candidate.id }) } }
        else {
            canManageSSHRoutes = page.profileRouteEditing == true
            canManageSSHCA = page.profileSSHCAEditing == true
            servers = page.servers
        }
        cursor = page.nextCursor
        recentCursor = page.nextRecentCursor
        hasNextPage = cursor != nil || recentCursor != nil
        loadedSSH = true
    }

    private func ensure(_ current: UUID) throws {
        try Task.checkCancellation()
        if current != generation { throw CancellationError() }
    }
    private func stopWork() {
        generation = UUID()
        work?.cancel()
        work = nil
        searchWork?.cancel()
        searchWork = nil
        searchingSSH = false
        busy = false
        credentialInProgress = false
    }
    private func clearMemory() {
        saved = nil; pending = nil; invite = nil; claimingSigner = nil; username = nil
        servers = []; windows = []; cursor = nil; recentCursor = nil; hasNextPage = false
        loadedSSH = false; loadedWindows = false
        canManageShares = false
        canManageProfiles = false
        canManageSSHRoutes = false
        canManageSSHCA = false
        canManageWindows = false
        canManageMemory = false
        needsAccessSignIn = false
        canReadConnectionHistory = false
        canSearchSSH = false
        sshSearch = ""
        sshQuery = ""
        canShareTerminalWithMCP = false
        ordersByRecent = false
    }
    private func expireBinding() {
        let access = saved?.identity.access ?? pending?.identity.access
        stopWork()
        try? vault.remove()
        clearMemory()
        if let access { Task { await access.retire() } }
        message = "cloud.unauthorized"
    }
    private func notifyUnbind(_ identity: MobileDeviceIdentity, showFailure: Bool) {
        let current = generation
        Task { [weak self] in
            do { try await CloudMobileAPI(instance: identity.instance).unbind(device: identity) }
            catch MobileCloudError.unauthorized { }
            catch {
                if showFailure, let self, current == self.generation, self.invite == nil, !self.bound {
                    self.message = "cloud.localUnbind"
                }
            }
            await identity.access?.retire()
        }
    }
    private func run(_ operation: @escaping @MainActor (UUID) async throws -> Void) {
        guard !busy, !credentialInProgress else { return }
        busy = true
        message = nil
        let current = generation
        work = Task { [weak self] in
            guard let self else { return }
            defer { if current == self.generation { self.busy = false; self.work = nil } }
            do { try await operation(current) }
            catch is CancellationError { }
            catch {
                guard current == self.generation else { return }
                switch error {
                case MobileCloudError.unauthorized: self.expireBinding()
                case MobileCloudError.unavailable: self.message = "cloud.unavailable"
                case MobileCloudError.accessRequired:
                    self.needsAccessSignIn = self.usesManagedAccess || self.pending?.identity.access != nil
                    self.message = "cloud.accessNeeded"
                case MobileCloudError.accessUnavailable: self.message = "cloud.accessUnavailable"
                case MobileCloudError.pairingClosed: self.invite = nil; self.claimingSigner = nil; self.message = "cloud.pairClosed"
                case MobileCloudError.invalidProof: self.message = "cloud.checkClock"
                case MobileAuthContractError.keyUnavailable: self.message = "cloud.keyUnavailable"
                case MobileCloudError.rateLimited, MobileCloudError.busy: self.message = "cloud.retryLater"
                default: self.message = "cloud.failed"
                }
            }
        }
    }
}

@MainActor
final class AccessBrowser: NSObject, ASWebAuthenticationPresentationContextProviding {
    private var session: ASWebAuthenticationSession?
    private var continuation: CheckedContinuation<URL, any Error>?
    private let window: UIWindow

    private init(window: UIWindow) {
        self.window = window
        super.init()
    }

    static func authorize(instance: CloudSSHInstanceOrigin) async throws -> MobileAccessAuthorization {
        let login = try await MobileAccessLogin.start(for: instance)
        guard let window = UIApplication.shared.connectedScenes.compactMap({ scene -> UIWindow? in
            guard let scene = scene as? UIWindowScene, scene.activationState == .foregroundActive else { return nil }
            return scene.keyWindow
        }).first else {
            throw MobileCloudError.accessUnavailable
        }
        let callback = try await AccessBrowser(window: window).open(login.authorizationURL)
        return try await login.finish(at: callback)
    }

    private func open(_ url: URL) async throws -> URL {
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                self.continuation = continuation
                if Task.isCancelled { complete(.failure(CancellationError())); return }
                let browser = ASWebAuthenticationSession(url: url, callbackURLScheme: MobileAccessLogin.callbackScheme) { [weak self] callback, error in
                    Task { @MainActor in
                        if let callback { self?.complete(.success(callback)) }
                        else if (error as? ASWebAuthenticationSessionError)?.code == .canceledLogin {
                            self?.complete(.failure(CancellationError()))
                        } else { self?.complete(.failure(MobileCloudError.accessUnavailable)) }
                    }
                }
                browser.presentationContextProvider = self
                session = browser
                if !browser.start() { complete(.failure(MobileCloudError.accessUnavailable)) }
            }
        } onCancel: {
            Task { @MainActor in
                self.session?.cancel()
                self.complete(.failure(CancellationError()))
            }
        }
    }

    func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor { window }

    private func complete(_ result: Result<URL, any Error>) {
        let waiting = continuation
        continuation = nil
        session = nil
        waiting?.resume(with: result)
    }
}

private struct CloudServerEditor: View {
    let row: CloudServer
    let save: @MainActor (CloudServer, String, [String]) async throws -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var name: String
    @State private var tags: String
    @State private var problem: LocalizedStringKey?
    @State private var update: Task<Void, Never>?

    init(row: CloudServer, save: @escaping @MainActor (CloudServer, String, [String]) async throws -> Void) {
        self.row = row
        self.save = save
        _name = State(initialValue: row.name)
        _tags = State(initialValue: row.tags.joined(separator: ", "))
    }
    var body: some View {
        let normalizedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let normalizedTags = tags.split(whereSeparator: { $0 == "," || $0 == "，" })
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }
        NavigationStack {
            Form {
                TextField("profile.name", text: $name)
                TextField("cloud.tags", text: $tags)
                if let problem { Text(problem).foregroundStyle(.red).multilineTextAlignment(.center).frame(maxWidth: .infinity) }
            }
            .disabled(update != nil)
            .navigationTitle("cloud.editServer")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("common.cancel") { dismiss() }.disabled(update != nil) }
                ToolbarItem(placement: .confirmationAction) {
                    Button("common.save") {
                        update = Task { @MainActor in
                            defer { update = nil }
                            do { try await save(row, normalizedName, normalizedTags); if !Task.isCancelled { dismiss() } }
                            catch {
                                if !Task.isCancelled { problem = error as? MobileCloudError == .serverChanged ? "cloud.serverChanged" : "cloud.failed" }
                            }
                        }
                    }.disabled(update != nil || normalizedName.isEmpty || normalizedName.utf8.count > 160 ||
                               normalizedTags.count > 10 || normalizedTags.contains { $0.utf16.count > 24 } ||
                               (normalizedName == row.name && normalizedTags == row.tags))
                }
            }
        }.interactiveDismissDisabled(update != nil).onDisappear { update?.cancel() }
    }
}

private struct PairQRScanner: UIViewControllerRepresentable {
    let finished: (MobilePairingInvite?) -> Void
    func makeCoordinator() -> Coordinator { Coordinator(finished: finished) }
    func makeUIViewController(context: Context) -> DataScannerViewController {
        let scanner = DataScannerViewController(recognizedDataTypes: [.barcode(symbologies: [.qr])], qualityLevel: .balanced,
                                                recognizesMultipleItems: false, isHighFrameRateTrackingEnabled: false)
        scanner.delegate = context.coordinator
        let coordinator = context.coordinator
        Task { @MainActor [weak scanner] in
            guard let scanner, !coordinator.done else { return }
            do { try scanner.startScanning() } catch { coordinator.complete(nil, scanner: scanner) }
        }
        return scanner
    }
    func updateUIViewController(_ uiViewController: DataScannerViewController, context: Context) { }
    static func dismantleUIViewController(_ uiViewController: DataScannerViewController, coordinator: Coordinator) {
        coordinator.done = true
        uiViewController.stopScanning()
    }
    @MainActor final class Coordinator: NSObject, DataScannerViewControllerDelegate {
        let finished: (MobilePairingInvite?) -> Void
        var done = false
        init(finished: @escaping (MobilePairingInvite?) -> Void) { self.finished = finished }
        func dataScanner(_ dataScanner: DataScannerViewController, didAdd addedItems: [RecognizedItem], allItems: [RecognizedItem]) {
            for case let .barcode(item) in addedItems {
                if let text = item.payloadStringValue, let invite = try? MobilePairingInvite(text) { complete(invite, scanner: dataScanner); return }
            }
        }
        func dataScanner(_ dataScanner: DataScannerViewController, becameUnavailableWithError error: DataScannerViewController.ScanningUnavailable) {
            complete(nil, scanner: dataScanner)
        }
        func complete(_ value: MobilePairingInvite?, scanner: DataScannerViewController) {
            guard !done else { return }
            done = true
            scanner.stopScanning()
            finished(value)
        }
    }
}

private struct PairQRPhoto: Transferable {
    let invite: MobilePairingInvite
    static var transferRepresentation: some TransferRepresentation {
        FileRepresentation(importedContentType: .image) { received in
            let size = try received.file.resourceValues(forKeys: [.fileSizeKey]).fileSize ?? 0
            guard (1...24 * 1024 * 1024).contains(size),
                  let image = CGImageSourceCreateWithURL(received.file as CFURL, [kCGImageSourceShouldCache: false] as CFDictionary),
                  let thumb = CGImageSourceCreateThumbnailAtIndex(image, 0, [kCGImageSourceCreateThumbnailFromImageAlways: true,
                      kCGImageSourceThumbnailMaxPixelSize: 2400, kCGImageSourceCreateThumbnailWithTransform: true] as CFDictionary) else {
                throw MobileAuthContractError.invalidPairing
            }
            let request = VNDetectBarcodesRequest()
            request.symbologies = [.qr]
            try VNImageRequestHandler(cgImage: thumb).perform([request])
            let links = Set((request.results ?? []).compactMap(\.payloadStringValue).filter { (try? MobilePairingInvite($0)) != nil })
            guard links.count == 1, let link = links.first else { throw MobileAuthContractError.invalidPairing }
            return Self(invite: try MobilePairingInvite(link))
        }
    }
}
