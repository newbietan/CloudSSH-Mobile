import CloudSSHDirectSSH
import CloudSSHMobileCore
import CloudSSHMobileTerminal
import SwiftUI

struct ShareRecipientView: View {
    let initialInvite: MobileShareInvite?
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var phase
    @AppStorage(TerminalFontSize.preferenceKey) private var fontPoints = TerminalFontSize.standard
    @StateObject private var connection = SharedTerminalConnection()
    @State private var input = ""
    @State private var reviewed: MobileShareInvite?
    @State private var invalidLink = false
    @State private var showingFiles = false

    var body: some View {
        NavigationStack {
            Group {
                if connection.hasTerminal {
                    VStack(spacing: 0) {
                        HStack {
                            Label("share.mobile.relay", systemImage: "link")
                            Spacer()
                            Text(connection.status).foregroundStyle(.secondary)
                        }
                        .font(.footnote).padding(10)
                        connection.surface.content(fontPoints: fontPoints, widthMode: .fit,
                            positionLabel: String(localized: "terminal.horizontalPosition")) { fontPoints = $0 }
                    }
                } else {
                    Form {
                        if let invite = reviewed ?? initialInvite {
                            Section("cloud.instance") {
                                Text(verbatim: invite.instance.value).monospaced().textSelection(.enabled)
                            }
                            Section {
                                Text("share.mobile.notice")
                                if connection.working {
                                    CenteredProgress(title: connection.status)
                                } else if connection.requiresAccess {
                                    Text(connection.status).foregroundStyle(.secondary)
                                    Button("cloud.accessSignIn", systemImage: "person.badge.key") {
                                        connection.signIn(invite)
                                    }
                                    .disabled(phase != .active)
                                } else if !connection.hasClaimed {
                                    Button("share.mobile.claim", systemImage: "link") {
                                        input = ""
                                        connection.connect(invite)
                                    }
                                    .disabled(phase != .active)
                                }
                                if connection.hasClaimed && !connection.working {
                                    Text(connection.status).foregroundStyle(.secondary)
                                }
                            }
                        } else {
                            Section {
                                TextField("share.mobile.address", text: $input, axis: .vertical)
                                    .textInputAutocapitalization(.never).autocorrectionDisabled().privacySensitive()
                                Button("share.mobile.review") {
                                    do {
                                        reviewed = try MobileShareInvite(input)
                                        input = ""
                                    } catch { invalidLink = true }
                                }
                                .disabled(input.isEmpty)
                            }
                        }
                    }
                }
            }
            .navigationTitle(connection.serverName.map { Text(verbatim: $0) } ?? Text("share.mobile.open"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("common.close") {
                        connection.close()
                        dismiss()
                    }
                }
                if connection.filesAvailable {
                    ToolbarItem(placement: .topBarTrailing) {
                        Button("sftp.title", systemImage: "folder") {
                            connection.surface.dismissKeyboard()
                            showingFiles = true
                        }
                    }
                }
                if connection.ready {
                    ToolbarItem(placement: .topBarTrailing) {
                        Button("terminal.showKeyboard", systemImage: "keyboard", action: connection.surface.focusKeyboard)
                    }
                }
            }
            .alert("share.mobile.invalid", isPresented: $invalidLink) { Button("common.ok", role: .cancel) {} }
            .sheet(isPresented: $showingFiles) {
                LocalFilesView(openShare: connection.openFiles)
            }
            .onChange(of: connection.filesAvailable) { _, available in
                if !available { showingFiles = false }
            }
        }
        .onChange(of: phase, initial: true) { _, phase in
            connection.canType = phase == .active
            if phase != .active { input = "" }
            if phase == .background { connection.background() }
        }
        .onDisappear { connection.close() }
    }
}

@MainActor
private final class SharedTerminalConnection: ObservableObject {
    @Published private(set) var status: LocalizedStringKey = "terminal.idle"
    @Published private(set) var serverName: String?
    @Published private(set) var hasTerminal = false
    @Published private(set) var ready = false
    @Published private(set) var filesAvailable = false
    @Published private(set) var working = false
    @Published private(set) var hasClaimed = false
    @Published private(set) var requiresAccess = false

    let surface = TerminalSurface()
    var canType = false
    private var runner: Task<Void, Never>?
    private var socket: URLSessionWebSocketTask?
    private var outbound: AsyncStream<URLSessionWebSocketTask.Message>.Continuation?
    private var dimensions = Grid(columns: 80, rows: 24)
    private var resume: Resume?
    private var attempt = UUID()
    private var expired = false
    private var filesAllowed = false
    private var attachment: String?
    private var filesNetwork: URLSession?
    private var fileIdentity: (claim: MobileShareClaim, device: MobileShareDevice)?
    private var guestDevice: MobileShareDevice?
    private var access: MobileAccessSession?
    private var signingIn = false

    private struct Grid: Equatable {
        let columns: Int
        let rows: Int
    }
    private struct Resume { let id, token: String }
    private struct Event: Decodable {
        let type: String
        let event, id, sessionId, resumeToken: String?
        let deviceBound: Bool?
        let source, url, sftpAttachUrl: String?
        let sftp, sftpNative: Bool?
    }

    init() {
        surface.onInput = { [weak self] data in
            guard let self, self.ready, self.canType else { return }
            self.queue(.data(data))
        }
        surface.onResize = { [weak self] columns, rows in
            guard let self, (2...1000).contains(columns), (2...1000).contains(rows) else { return }
            let next = Grid(columns: columns, rows: rows)
            guard next != self.dimensions else { return }
            self.dimensions = next
            if self.canType { self.sendSize() }
        }
    }

    func connect(_ invite: MobileShareInvite) {
        guard canType, !working, !hasClaimed, !requiresAccess else { return }
        let current = UUID()
        attempt = current
        working = true
        hasClaimed = true
        status = "share.mobile.claiming"
        let device = guestDevice ?? MobileShareDevice()
        guestDevice = device
        runner = Task { @MainActor [weak self] in await self?.connect(invite, device: device, attempt: current) }
    }

    func signIn(_ invite: MobileShareInvite) {
        guard canType, !working, requiresAccess, !hasClaimed else { return }
        let current = UUID()
        attempt = current
        working = true
        signingIn = true
        status = "cloud.accessSignIn"
        runner = Task { @MainActor [weak self] in await self?.signIn(invite, attempt: current) }
    }

    func background() {
        if !signingIn && hasClaimed { close() }
    }

    func close() {
        attempt = UUID()
        runner?.cancel()
        runner = nil
        signingIn = false
        guestDevice = nil
        if let access {
            Task { await access.retire() }
            self.access = nil
        }
        resume = nil
        closeFiles(clearCapability: true)
        closeSocket()
        surface.dismissKeyboard()
        ready = false
        working = false
        if hasClaimed { status = "share.mobile.ended" }
    }

    private func signIn(_ invite: MobileShareInvite, attempt current: UUID) async {
        defer {
            if attempt == current {
                runner = nil
                signingIn = false
                working = false
            }
        }
        do {
            let authorization = try await AccessBrowser.authorize(instance: invite.instance)
            try Task.checkCancellation()
            guard attempt == current else { return }
            access = MobileAccessSession(authorization: authorization)
            requiresAccess = false
            status = "terminal.idle"
        } catch is CancellationError {
            if attempt == current { status = "cloud.accessNeeded" }
        } catch {
            if attempt == current { status = "cloud.accessUnavailable" }
        }
    }

    private func connect(_ invite: MobileShareInvite, device: MobileShareDevice, attempt current: UUID) async {
        defer {
            if attempt == current {
                runner = nil
                ready = false
                working = false
                resume = nil
                closeFiles(clearCapability: true)
                surface.dismissKeyboard()
            }
        }
        do {
            let claim: MobileShareClaim
            do {
                claim = try await invite.claim(device: device, access: access)
            } catch MobileShareError.accessRequired {
                await promptForAccess(attempt: current)
                return
            } catch MobileCloudError.accessRequired {
                await promptForAccess(attempt: current)
                return
            }
            try Task.checkCancellation()
            guard attempt == current else { return }
            fileIdentity = (claim, device)
            let network = claim.socketSession()
            defer { network.invalidateAndCancel() }
            serverName = claim.serverName
            hasTerminal = true
            status = "terminal.dialing"
            let initial = try await claim.initialRequest()
            await useSocket(network, request: initial, expectingResume: false, until: claim.expiresAt,
                            attempt: current)
            let clock = ContinuousClock()
            var deadline = clock.now.advanced(by: .seconds(58))
            var delay = 1
            while attempt == current, !Task.isCancelled, !expired, Date.now < claim.expiresAt, let resume,
                  clock.now.advanced(by: .seconds(delay + 1)) < deadline {
                status = "share.mobile.resuming"
                try await Task.sleep(for: .seconds(delay))
                let request = try await claim.resumeRequest(device: device, sessionID: resume.id, token: resume.token,
                                                            columns: dimensions.columns, rows: dimensions.rows)
                let remaining = clock.now.duration(to: deadline)
                let window = min(.seconds(12), remaining)
                let outcome = await useSocket(network, request: request, expectingResume: true, until: claim.expiresAt,
                                              timeout: window, attempt: current)
                if outcome {
                    deadline = clock.now.advanced(by: .seconds(58))
                    delay = 1
                } else {
                    delay = min(delay * 2, 16)
                }
            }
            if attempt == current { status = expired ? "share.mobile.expired" : "share.mobile.ended" }
        } catch {
            guard attempt == current, !Task.isCancelled else { return }
            if error as? MobileCloudError == .accessRequired {
                status = "cloud.accessNeeded"
                return
            }
            switch error as? MobileShareError {
            case .expired: status = "share.mobile.expired"
            case .rateLimited: status = "share.mobile.rateLimited"
            default: status = "share.mobile.claimFailed"
            }
        }
    }

    private func promptForAccess(attempt current: UUID) async {
        guard attempt == current, !Task.isCancelled else { return }
        if let access {
            self.access = nil
            await access.retire()
        }
        guard attempt == current, !Task.isCancelled else { return }
        hasClaimed = false
        requiresAccess = true
        status = "cloud.accessNeeded"
    }

    @discardableResult
    private func useSocket(_ network: URLSession, request: URLRequest, expectingResume: Bool, until expiresAt: Date,
                           timeout: Duration = .seconds(25), attempt current: UUID) async -> Bool {
        guard attempt == current, !Task.isCancelled else { return false }
        let task = network.webSocketTask(with: request)
        task.maximumMessageSize = 256 * 1024
        socket = task
        let (messages, continuation) = AsyncStream<URLSessionWebSocketTask.Message>.makeStream(bufferingPolicy: .bufferingOldest(64))
        outbound = continuation
        task.resume()
        let writer = Task {
            do {
                for await message in messages {
                    try Task.checkCancellation()
                    try await task.send(message)
                }
            } catch { task.cancel(with: .goingAway, reason: nil) }
        }
        let deadline = Task { @MainActor [weak self] in
            do { try await Task.sleep(for: timeout) } catch { return }
            if self?.ready == false { task.cancel(with: .goingAway, reason: nil) }
        }
        let heartbeat = Task {
            do {
                while !Task.isCancelled {
                    try await Task.sleep(for: .seconds(18))
                    task.sendPing { error in
                        if error != nil { task.cancel(with: .goingAway, reason: nil) }
                    }
                }
            } catch { if !Task.isCancelled { task.cancel(with: .goingAway, reason: nil) } }
        }
        let expiry = Task { @MainActor [weak self] in
            do { try await Task.sleep(for: .seconds(max(0, expiresAt.timeIntervalSinceNow))) } catch { return }
            self?.expired = true
            task.cancel(with: .goingAway, reason: nil)
        }
        var opened = false
        defer {
            heartbeat.cancel()
            deadline.cancel()
            expiry.cancel()
            continuation.finish()
            writer.cancel()
            task.cancel(with: .goingAway, reason: nil)
            if socket === task {
                socket = nil
                outbound = nil
                ready = false
                closeFiles()
            }
        }
        sendSize()
        var flowID: String?
        var received = 0
        do {
            while attempt == current, !Task.isCancelled, !expired {
                let message = try await task.receive()
                guard attempt == current, !Task.isCancelled else { break }
                switch message {
                case .data(let bytes):
                    surface.append(bytes)
                    if let flowID {
                        received += bytes.count
                        queue(.string("{\"type\":\"terminal_output_ack\",\"id\":\"\(flowID)\",\"bytes\":\(received)}"))
                    }
                case .string(let text):
                    guard text.utf8.count <= 16 * 1024, let event = try? JSONDecoder().decode(Event.self, from: Data(text.utf8)) else { continue }
                    switch event.type {
                    case "terminal_output_flow":
                        flowID = event.id.flatMap { UUID(uuidString: $0) == nil ? nil : $0 }
                        received = 0
                    case "session_created" where !expectingResume && event.deviceBound == true:
                        if let id = event.sessionId, let token = event.resumeToken {
                            resume = Resume(id: id, token: token)
                            updateFilesAvailability()
                        }
                    case "session_capabilities" where !expectingResume && event.source == "share":
                        filesAllowed = event.sftp == true && event.sftpNative == true
                        updateFilesAvailability()
                    case "sftp_attach":
                        attachment = event.url
                        updateFilesAvailability()
                    case "session_resumed" where expectingResume:
                        guard let id = resume?.id, let token = event.resumeToken, token != resume?.token else { return false }
                        resume = Resume(id: id, token: token)
                        attachment = event.sftpAttachUrl
                        opened = true
                        setReady()
                    case "status" where !expectingResume && event.event == "shell_ready":
                        opened = true
                        setReady()
                    case "error" where event.event == "share_session_expired":
                        expired = true
                    case "error", "auth_challenge", "host_key_changed":
                        // A share has a fixed server-side credential and trust policy.
                        if !expectingResume { resume = nil }
                        return opened
                    default: break
                    }
                @unknown default: break
                }
            }
        } catch { }
        return opened
    }

    func openFiles() async throws -> any SFTPBrowserClient {
        guard filesAvailable, ready, let attachment, let resume, let identity = fileIdentity else {
            throw DirectSFTPError.closed
        }
        let current = attempt
        let request = try await identity.claim.sftpRequest(attachment: attachment, sessionID: resume.id, device: identity.device)
        guard filesAvailable, attempt == current, self.attachment == attachment else { throw DirectSFTPError.closed }
        let network = filesNetwork ?? identity.claim.socketSession()
        filesNetwork = network
        let client = try await MobileShareSFTPClient.open(in: network, request: request)
        guard filesAvailable, filesNetwork === network else {
            client.close()
            throw DirectSFTPError.closed
        }
        return client
    }

    private func updateFilesAvailability() {
        filesAvailable = ready && filesAllowed && attachment != nil && resume != nil
    }

    private func closeFiles(clearCapability: Bool = false) {
        attachment = nil
        filesNetwork?.invalidateAndCancel()
        filesNetwork = nil
        if clearCapability {
            filesAllowed = false
            fileIdentity = nil
        }
        updateFilesAvailability()
    }

    private func setReady() {
        ready = true
        updateFilesAvailability()
        working = false
        status = "terminal.ready"
        sendSize()
    }

    private func sendSize() {
        queue(.string("{\"type\":\"resize\",\"cols\":\(dimensions.columns),\"rows\":\(dimensions.rows)}"))
    }

    private func queue(_ message: URLSessionWebSocketTask.Message) {
        if case .dropped = outbound?.yield(message) { socket?.cancel(with: .goingAway, reason: nil) }
    }

    private func closeSocket() {
        outbound?.finish()
        outbound = nil
        socket?.cancel(with: .normalClosure, reason: nil)
        socket = nil
    }
}
