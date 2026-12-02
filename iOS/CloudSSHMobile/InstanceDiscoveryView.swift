import AVFoundation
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
    @ObservedObject var model: CloudDirectoryModel
    @Environment(\.scenePhase) private var phase
    @State private var kind: ServerProtocol = .ssh
    @State private var scanner = false
    @State private var photo: PhotosPickerItem?
    @State private var showAccount = false
    @State private var showSnippets = false
    @State private var editing: CloudServer?

    var body: some View {
        Group {
            if model.bound {
                CloudServerDirectory(kind: $kind, servers: model.servers, windows: model.windows, busy: model.busy,
                                     loadedSSH: model.loadedSSH, loadedWindows: model.loadedWindows, message: model.message,
                                     hasNextPage: model.hasNextPage, loadMore: model.more, refresh: model.refresh, edit: { editing = $0 }) { row in
                    LocalTerminalView(cloud: row) { try await model.loadCredential(row) }
                }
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
                ToolbarItem(placement: .topBarTrailing) {
                    Menu {
                        Button("cloud.refresh", systemImage: "arrow.clockwise", action: model.reload).disabled(model.busy)
                        Button("cloud.snippets", systemImage: "list.bullet.rectangle") { showSnippets = true }
                        Button("cloud.accountDetails", systemImage: "person.crop.circle") { showAccount = true }
                    } label: { Label("cloud.actions", systemImage: "ellipsis.circle") }
                }
            }
        }
        .navigationDestination(isPresented: $showSnippets) { CloudSnippetsView(model: model) }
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
        .sheet(isPresented: $showAccount) { CloudAccountSheet(model: model) }
        .onChange(of: model.bound) { _, bound in
            if !bound {
                editing = nil
                showAccount = false
                showSnippets = false
                kind = .ssh
            }
        }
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
            cancelPairing
        } else if let invite = model.invite {
            WorkspaceHeading(title: Text("cloud.reviewInstance"), symbol: "checkmark.shield",
                             detail: Text(verbatim: invite.instance.value).monospaced())
            Text("cloud.pairReview").font(.subheadline).foregroundStyle(.secondary).multilineTextAlignment(.center)
            if model.busy {
                CenteredProgress(title: "cloud.preparingPairing")
            } else {
                Button(action: model.acceptInvite) { CenteredActionLabel(title: "cloud.beginPairing", symbol: "link") }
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
    @Published private(set) var invite: MobilePairingInvite?
    @Published private(set) var pending: Pending?
    @Published private var saved: MobileDeviceSession?
    @Published private(set) var hasNextPage = false
    private var cursor: Int?
    private var restored = false
    private var generation = UUID()
    private var credentialInProgress = false
    private var work: Task<Void, Never>?
    private var claimingSigner: MobileDeviceSigner?
    private let vault = MobileSessionVault()
    var bound: Bool { saved != nil }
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
            let signer = try self.claimingSigner ?? MobileDeviceSigner()
            self.claimingSigner = signer
            let name = UIDevice.current.userInterfaceIdiom == .pad ? "iPad" : "iPhone"
            let result = try await CloudMobileAPI(instance: invite.instance).claim(invite, signer: signer, name: name)
            let identity = try MobileDeviceIdentity(instance: invite.instance, deviceID: result.id, signer: signer)
            try self.ensure(current)
            self.pending = Pending(identity: identity, confirmation: result.confirmation, expiresAtMS: result.expiresAtMS)
            self.invite = nil
            self.claimingSigner = nil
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
                do { try vault.saveNew(session) }
                catch {
                    cancelPairing()
                    message = "cloud.storageFailed"
                    return
                }
                saved = session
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
        if let candidate { notifyUnbind(candidate, showFailure: false) }
    }

    func reload() { run { try await self.readPage(append: false, current: $0) } }
    func more() { run { try await self.readPage(append: true, current: $0) } }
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

    func snippets() async throws -> [CloudCommandSnippet] {
        guard let saved else { throw MobileCloudError.unauthorized }
        let current = generation
        do {
            let items = try await CloudMobileAPI(instance: saved.instance).snippets(device: saved.identity)
            try ensure(current)
            return items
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

    func loadCredential(_ row: CloudServer) async throws -> MobileSSHCredential {
        guard !busy, !credentialInProgress, let saved else { throw MobileCloudError.busy }
        credentialInProgress = true
        let current = generation
        defer { if current == generation { credentialInProgress = false } }
        do {
            let api = CloudMobileAPI(instance: saved.instance)
            let recipient = MobileSSHRecipient()
            let challenge = try await api.connectionChallenge(device: saved.identity, server: row, recipientKey: recipient.publicKey)
            try ensure(current)
            let envelope = try await api.redeemConnection(device: saved.identity, nonce: challenge.nonce)
            try ensure(current)
            return try recipient.open(envelope, accountId: saved.accountID, server: row, challenge: challenge, nowMS: nowMS)
        } catch MobileCloudError.unauthorized {
            if current == generation { expireBinding() }
            throw MobileCloudError.unauthorized
        }
    }

    private func readPage(append: Bool, current: UUID) async throws {
        guard let saved else { return }
        let after = append ? cursor : nil
        if append && after == nil { return }
        let api = CloudMobileAPI(instance: saved.instance)
        if !append {
            async let profile = api.account(device: saved.identity)
            async let desktops = api.windowsDirectory(device: saved.identity)
            let (account, records) = try await (profile, desktops)
            guard account.accountId == saved.accountID, account.deviceId == saved.deviceID,
                  account.username.utf8.count <= 640 else { throw MobileCloudError.invalidResponse }
            try ensure(current)
            username = account.username
            windows = records
            loadedWindows = true
        }
        let page = try await api.directory(device: saved.identity, after: after)
        try ensure(current)
        if append { servers += page.servers.filter { candidate in !servers.contains(where: { $0.id == candidate.id }) } }
        else { servers = page.servers }
        cursor = servers.count < 400 ? page.nextCursor : nil
        hasNextPage = cursor != nil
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
        busy = false
        credentialInProgress = false
    }
    private func clearMemory() {
        saved = nil; pending = nil; invite = nil; claimingSigner = nil; username = nil
        servers = []; windows = []; cursor = nil; hasNextPage = false
        loadedSSH = false; loadedWindows = false
    }
    private func expireBinding() {
        stopWork()
        try? vault.remove()
        clearMemory()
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

private struct CloudSnippetsView: View {
    @ObservedObject var model: CloudDirectoryModel
    @State private var items: [CloudCommandSnippet]?
    @State private var failed = false
    var body: some View {
        List {
            if !model.bound { Text("cloud.unauthorized") }
            else if let items {
                if items.isEmpty { Text("cloud.noSnippets") }
                ForEach(items) { item in
                    DisclosureGroup {
                        Text(verbatim: item.command).font(.system(.body, design: .monospaced)).textSelection(.enabled)
                    } label: { Text(verbatim: item.name) }
                }
            } else if failed { Text("cloud.failed").multilineTextAlignment(.center).frame(maxWidth: .infinity) }
            else { CenteredProgress(title: "cloud.loadingSnippets").listRowBackground(Color.clear) }
        }
        .navigationTitle("cloud.snippets")
        .task { await load() }.refreshable { await load() }
        .onChange(of: model.bound) { _, value in if !value { items = nil } }
    }
    @MainActor private func load() async {
        do { items = try await model.snippets(); failed = false }
        catch { if !Task.isCancelled { failed = true } }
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
