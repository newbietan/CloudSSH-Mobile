import CloudSSHDirectSSH
import CloudSSHMobileCore
import SwiftUI

struct SSHHostTrustPrompt: View {
    let observed: ObservedSSHHostKey
    let previous: SSHFingerprint?
    var hint: LocalizedStringKey?
    var message: LocalizedStringKey?
    let confirm: () -> Void
    let cancel: () -> Void

    var body: some View {
        let matches = previous == observed.fingerprint
        CenteredPage {
            WorkspaceHeading(title: Text(matches ? "cloud.hostKeyMatches" : (previous == nil ? "terminal.firstTrust" : "terminal.hostChanged")),
                             symbol: "checkmark.shield", detail: Text(verbatim: observed.address.displayText).monospaced(),
                             tint: matches || previous == nil ? .accentColor : .orange)
            if !matches {
                Text(hint ?? LocalizedStringKey(previous == nil ? "terminal.firstTrustHint" : "terminal.changedTrustHint"))
                    .font(.subheadline).foregroundStyle(.secondary).multilineTextAlignment(.center)
            }
            VStack(alignment: .leading, spacing: 12) {
                if let previous, !matches { fingerprintField("terminal.previousFingerprint", value: previous.value) }
                fingerprintField("terminal.observedFingerprint", value: observed.fingerprint.value)
                fingerprintField("terminal.hostAlgorithm", value: observed.algorithm)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(16)
            .background(Color(uiColor: .secondarySystemGroupedBackground), in: .rect(cornerRadius: 16))
            if let message { Text(message).font(.footnote).foregroundStyle(.secondary).multilineTextAlignment(.center) }
            VStack(spacing: 10) {
                if !matches {
                    Button(role: previous != nil ? .destructive : nil, action: confirm) { CenteredActionLabel(title: "terminal.saveTrust") }
                        .workspaceAction(prominent: true)
                }
                Button(role: .cancel, action: cancel) { CenteredActionLabel(title: matches ? "common.close" : "common.cancel") }
                    .workspaceAction(prominent: matches)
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
}

@MainActor
struct CloudSSHHostVerificationView: View {
    private struct Preview: Equatable {
        struct Jump: Equatable, Identifiable {
            let id: Int
            let address: SSHAddress
            let method: LocalSSHAuthentication
        }

        let address: SSHAddress
        let jumps: [Jump]

        init(route: MobileSSHHostProbe) throws {
            address = route.address
            jumps = try route.preceding.map {
                guard let id = $0.serverID else { throw MobileCloudError.invalidResponse }
                return Jump(id: id, address: $0.profile.address, method: $0.profile.authentication)
            }
        }
    }

    let server: CloudServer
    let load: () async throws -> MobileSSHHostProbe
    let save: (SSHFingerprint?, SSHFingerprint) async throws -> Void
    @Environment(\.scenePhase) private var phase
    @Environment(\.dismiss) private var dismiss
    @State private var task: Task<Void, Never>?
    @State private var observed: ObservedSSHHostKey?
    @State private var previous: SSHFingerprint?
    @State private var preview: Preview?
    @State private var jumpChoices: [Int: SSHLoginChoice] = [:]
    @State private var challenge: SSHKeyboardInteractiveChallenge?
    @State private var answer: CheckedContinuation<[String], any Error>?
    @State private var issue: LocalizedStringKey?

    var body: some View {
        NavigationStack {
            Group {
                if let challenge {
                    SSHKeyboardInteractiveView(challenge: challenge, enabled: phase == .active,
                                               submit: { finishChallenge(id: challenge.id, with: .success($0)) }, cancel: close)
                        .id(challenge.id)
                } else if let observed, task == nil {
                    SSHHostTrustPrompt(observed: observed, previous: previous, hint: "cloud.hostTrustAccountHint", message: issue,
                                       confirm: confirm, cancel: close)
                } else {
                    CenteredPage {
                        WorkspaceHeading(title: Text(verbatim: server.name), symbol: "checkmark.shield",
                                         detail: Text(verbatim: preview?.address.displayText ?? server.tunnelHost
                                             ?? displayEndpoint(server.host, port: server.port)).monospaced())
                        if task != nil {
                            CenteredProgress(title: LocalizedStringKey(observed == nil ? "terminal.checkingHost" : "cloud.savingHostKey"))
                        } else {
                            if let issue { Text(issue).font(.footnote).foregroundStyle(.secondary).multilineTextAlignment(.center) }
                            if let preview { jumpAuthentication(preview.jumps) }
                            Button { probe(preview) } label: { CenteredActionLabel(title: "cloud.verifyHost") }
                                .workspaceAction(prominent: true)
                                .disabled(phase != .active)
                        }
                    }
                }
            }
            .navigationTitle("cloud.verifyHost")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("common.close", action: close) }
            }
        }
        .onChange(of: phase) { _, value in if value == .background { close() } }
        .onDisappear(perform: cancelProbe)
    }

    private func jumpAuthentication(_ hops: [Preview.Jump]) -> some View {
        ForEach(hops) { hop in
            VStack(alignment: .leading, spacing: 8) {
                Text(verbatim: hop.address.displayText).font(.caption.monospaced()).foregroundStyle(.secondary)
                if hop.method != .none {
                    SSHLoginPicker(method: hop.method, selection: Binding(
                        get: { jumpChoices[hop.id] ?? .credential }, set: { jumpChoices[hop.id] = $0 }
                    ), allowsKeyboardOnly: hop.method == .password)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private func probe(_ confirmedPreview: Preview?) {
        guard task == nil, phase == .active, server.canInspectSavedHost || server.canVerifyDirectHost else { return }
        issue = nil
        task = Task { @MainActor in
            defer {
                if let challenge { finishChallenge(id: challenge.id, with: .failure(CancellationError())) }
                task = nil
            }
            do {
                let route = server.canInspectSavedHost ? try await load() : nil
                try Task.checkCancellation()
                guard phase == .active else { return }
                if let route {
                    let currentPreview = try Preview(route: route)
                    if let confirmedPreview {
                        guard currentPreview == confirmedPreview else { throw MobileCloudError.serverChanged }
                    } else if !currentPreview.jumps.isEmpty {
                        jumpChoices = [:]
                        preview = currentPreview
                        return
                    }
                }
                let address = try route?.address ?? SSHAddress(host: server.host, port: String(server.port))
                let jumps = try route?.preceding.map {
                    try $0.connectionHop(choice: $0.serverID.flatMap { jumpChoices[$0] } ?? .credential)
                } ?? []
                let result = try await DirectSSHSession.inspectHost(at: address, via: jumps, tunnel: route?.tunnel) {
                    try await awaitChallenge($0)
                }
                guard !Task.isCancelled, phase == .active else { return }
                previous = route?.expectedFingerprint
                observed = result
            } catch {
                guard !Task.isCancelled else { return }
                issue = probeIssue(error)
            }
        }
    }

    private func awaitChallenge(_ prompt: SSHKeyboardInteractiveChallenge) async throws -> [String] {
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                guard !Task.isCancelled, phase == .active, challenge == nil else {
                    continuation.resume(throwing: CancellationError())
                    return
                }
                answer = continuation
                challenge = prompt
            }
        } onCancel: {
            Task { @MainActor in finishChallenge(id: prompt.id, with: .failure(CancellationError())) }
        }
    }

    private func finishChallenge(id: UUID, with result: Result<[String], any Error>) {
        guard challenge?.id == id, let answer else { return }
        challenge = nil
        self.answer = nil
        answer.resume(with: result)
    }

    private func probeIssue(_ error: any Error) -> LocalizedStringKey {
        if error is SSHKeyImportError { return "cloud.invalidSavedKey" }
        switch error as? MobileCloudError {
        case .serverChanged: return "cloud.serverChanged"
        case .unauthorized: return "cloud.unauthorized"
        case .unavailable: return "cloud.unavailable"
        case .unsupportedServer: return "cloud.unsupported"
        default: break
        }
        switch error as? SSHSessionFailure {
        case .transportUnavailable: return "terminal.transportError"
        case .timedOut: return "terminal.timeout"
        case .authenticationRejected: return "terminal.authError"
        case .hostKeyChanged(let upstream, _): return "cloud.verifyJumpHost \(upstream.address.displayText)"
        case .jumpUnavailable(let upstream): return "terminal.jumpUnavailable \(upstream.displayText)"
        default: return "terminal.handshakeError"
        }
    }

    private func confirm() {
        guard task == nil, phase == .active, let observed, observed.fingerprint != previous else { return }
        issue = nil
        task = Task { @MainActor in
            defer { task = nil }
            do {
                try await save(previous, observed.fingerprint)
                if !Task.isCancelled { close() }
            } catch {
                guard !Task.isCancelled else { return }
                switch error as? MobileCloudError {
                case .serverChanged: issue = "cloud.serverChanged"
                case .unauthorized: issue = "cloud.unauthorized"
                default: issue = "cloud.failed"
                }
            }
        }
    }

    private func close() {
        cancelProbe()
        dismiss()
    }

    private func cancelProbe() {
        task?.cancel()
        if let challenge { finishChallenge(id: challenge.id, with: .failure(CancellationError())) }
        preview = nil
        jumpChoices = [:]
    }
}
