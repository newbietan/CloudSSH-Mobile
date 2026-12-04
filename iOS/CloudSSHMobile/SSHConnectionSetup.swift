import CloudSSHMobileCore
import SwiftUI
import UIKit

enum SSHLoginChoice: Hashable {
    case credential, keyboardOnly, automaticTwoStep, credentialFirst, promptsFirst
}

struct SSHRecoveryAction {
    let title: LocalizedStringKey
    let symbol: String
    let perform: () -> Void
}

/// View state only: the session keeps the credential task, direct transport and trust decisions.
struct SSHConnectionSetup: View {
    enum Login { case none, savedPassword, password }
    struct KeyActions {
        let isLoaded: Bool
        let hasCertificate: Bool
        let importKey: () -> Void
        let importCertificate: () -> Void
        let removeCertificate: () -> Void
    }

    let name: String
    let endpoint: String
    let status: LocalizedStringKey
    let login: Login
    let waitingForCredential: Bool
    let message: LocalizedStringKey?
    let canConnect: Bool
    @Binding var password: String
    let connect: () -> Void
    let cancel: () -> Void
    var jumpProfiles: [LocalServerProfile] = []
    var needsJumpPassword: (LocalServerProfile) -> Bool = { _ in false }
    var jumpPasswords: Binding<[UUID: String]> = .constant([:])
    var targetKey: KeyActions?
    var jumpKey: (LocalServerProfile) -> KeyActions? = { _ in nil }
    var usesCloudflareTunnel = false
    var authenticationMethod: LocalSSHAuthentication?
    var authenticationChoice: Binding<SSHLoginChoice>?
    var allowsKeyboardOnly = false
    var credentialTitle: LocalizedStringKey?
    var jumpAuthenticationChoices: Binding<[UUID: SSHLoginChoice]> = .constant([:])
    var cloudJumps: [CloudServer] = []
    var cloudJumpChoices: Binding<[Int: SSHLoginChoice]> = .constant([:])
    var loadingCloudJumps = false
    var retryCloudJumps: (() -> Void)?
    var usesKeyboardInteractive = false
    var savesEnteredPasswords = false
    var recovery: SSHRecoveryAction?

    var body: some View {
        CenteredPage {
            WorkspaceHeading(title: Text(verbatim: name), symbol: "terminal",
                             detail: Text(verbatim: endpoint).monospaced(), tint: .indigo)
            VStack(spacing: 5) {
                SSHRouteLabel(usesCloudflareTunnel: usesCloudflareTunnel,
                              usesJump: !jumpProfiles.isEmpty || !cloudJumps.isEmpty || loadingCloudJumps || retryCloudJumps != nil)
                if !waitingForCredential { Text(status).font(.footnote).foregroundStyle(.secondary) }
            }
            .multilineTextAlignment(.center)
            .frame(maxWidth: .infinity)

            switch login {
            case .none: EmptyView()
            case .savedPassword:
                Label("profile.usingSavedPassword", systemImage: "key")
                    .font(.subheadline).foregroundStyle(.secondary).multilineTextAlignment(.center)
            case .password: passwordField($password)
            }
            if let authenticationChoice, let authenticationMethod {
                SSHLoginPicker(method: authenticationMethod, selection: authenticationChoice,
                               allowsKeyboardOnly: allowsKeyboardOnly, credentialTitle: credentialTitle)
                    .disabled(waitingForCredential)
            } else if usesKeyboardInteractive {
                Label("auth.keyboardInteractive", systemImage: "checkmark.shield")
                    .font(.subheadline).foregroundStyle(.secondary)
            }
            if let targetKey { privateKeyField(targetKey) }
            if savesEnteredPasswords && (login == .password || jumpProfiles.contains(where: needsJumpPassword)) {
                Text("profile.sshSaveOnConnect")
                    .font(.footnote).foregroundStyle(.secondary).multilineTextAlignment(.center)
            }

            ForEach(jumpProfiles) { hop in
                VStack(alignment: .leading, spacing: 6) {
                    Text(verbatim: hop.name).font(.subheadline.weight(.semibold))
                    Text(verbatim: hop.address.displayText).font(.caption.monospaced()).foregroundStyle(.secondary)
                    if hop.authentication == .password || hop.authentication == .publicKey {
                        SSHLoginPicker(method: hop.authentication, selection: Binding(
                            get: { jumpAuthenticationChoices.wrappedValue[hop.id] ?? .credential },
                            set: { jumpAuthenticationChoices.wrappedValue[hop.id] = $0 }
                        ))
                        .disabled(waitingForCredential)
                    }
                    if needsJumpPassword(hop) {
                        passwordField(Binding(get: { jumpPasswords.wrappedValue[hop.id] ?? "" }, set: {
                            jumpPasswords.wrappedValue[hop.id] = $0
                        }))
                    }
                    if let actions = jumpKey(hop) { privateKeyField(actions) }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            ForEach(cloudJumps) { hop in
                VStack(alignment: .leading, spacing: 6) {
                    Text(verbatim: hop.name).font(.subheadline.weight(.semibold))
                    Text(verbatim: displayEndpoint(hop.host, port: hop.port)).font(.caption.monospaced()).foregroundStyle(.secondary)
                    if let method = LocalSSHAuthentication(rawValue: hop.authMethod), method == .password || method == .publicKey {
                        SSHLoginPicker(method: method, selection: Binding(
                            get: { cloudJumpChoices.wrappedValue[hop.id] ?? .credential },
                            set: { cloudJumpChoices.wrappedValue[hop.id] = $0 }
                        ), allowsKeyboardOnly: method == .password)
                        .disabled(waitingForCredential)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            if loadingCloudJumps { ProgressView("cloud.loadingDirectory") }
            if let retryCloudJumps {
                Button("cloud.retryJumpAuth", action: retryCloudJumps).disabled(waitingForCredential)
            }

            if waitingForCredential {
                CenteredProgress(title: "cloud.receivingCredential")
                    .accessibilityIdentifier("connection-credential-progress")
                Button(role: .cancel, action: cancel) { CenteredActionLabel(title: "common.cancel") }
                    .workspaceAction()
            } else {
                if let message { Text(message).font(.subheadline).foregroundStyle(.secondary).multilineTextAlignment(.center) }
                if let recovery {
                    Button(action: recovery.perform) { CenteredActionLabel(title: recovery.title, symbol: recovery.symbol) }
                        .workspaceAction(prominent: true)
                } else {
                    Button(action: connect) { CenteredActionLabel(title: "terminal.connect") }
                        .workspaceAction(prominent: true)
                        .disabled(!canConnect)
                        .accessibilityIdentifier("connection-start")
                }
            }
        }
    }

    private func privateKeyField(_ actions: KeyActions) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Button(action: actions.importKey) {
                Label(LocalizedStringKey(actions.isLoaded ? "terminal.changePrivateKey" : "terminal.importPrivateKey"),
                      systemImage: actions.isLoaded ? "key.fill" : "key")
                    .frame(minHeight: 44)
            }
            if actions.isLoaded {
                if actions.hasCertificate {
                    Menu {
                        Button("terminal.changeCertificate", action: actions.importCertificate)
                        Button("terminal.removeCertificate", role: .destructive, action: actions.removeCertificate)
                    } label: {
                        Label("terminal.certificateLoaded", systemImage: "checkmark.seal")
                            .frame(minHeight: 44)
                    }
                } else {
                    Button(action: actions.importCertificate) {
                        Label("terminal.importCertificate", systemImage: "doc.badge.plus")
                            .frame(minHeight: 44)
                    }
                }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private func passwordField(_ entry: Binding<String>) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            SecureField("auth.password", text: entry)
                .textContentType(.password)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .privacySensitive()
                .padding(.horizontal, 14).padding(.vertical, 8)
                .frame(minHeight: 48)
                .background(Color(uiColor: .secondarySystemGroupedBackground), in: .rect(cornerRadius: 14))
            Text("terminal.passwordNote").font(.footnote).foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

struct SSHLoginPicker: View {
    let method: LocalSSHAuthentication
    @Binding var selection: SSHLoginChoice
    var allowsKeyboardOnly = false
    var credentialTitle: LocalizedStringKey?

    var body: some View {
        Picker("profile.authentication", selection: $selection) {
            Text(credentialTitle ?? LocalizedStringKey(method == .publicKey ? "auth.privateKey" : "auth.password"))
                .tag(SSHLoginChoice.credential)
            if allowsKeyboardOnly { Text("auth.keyboardInteractive").tag(SSHLoginChoice.keyboardOnly) }
            Text("auth.twoStepAutomatic").tag(SSHLoginChoice.automaticTwoStep)
            Text("auth.twoStepCredentialFirst").tag(SSHLoginChoice.credentialFirst)
            Text("auth.twoStepPromptsFirst").tag(SSHLoginChoice.promptsFirst)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

struct SSHDisconnectedPanel: View {
    @Environment(\.verticalSizeClass) private var verticalSizeClass
    let status: LocalizedStringKey
    var message: LocalizedStringKey?
    let waiting, canAct: Bool
    let reconnect, settings, cancel: () -> Void
    var recovery: SSHRecoveryAction?

    var body: some View {
        VStack(spacing: 8) {
            if waiting {
                CenteredProgress(title: "cloud.receivingCredential")
                Button("common.cancel", action: cancel)
            } else {
                Label { Text(message ?? status) } icon: { Image(systemName: "bolt.slash") }
                    .font(.subheadline.weight(.semibold))
                if recovery == nil {
                    Text("terminal.reconnectDetails")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                    if verticalSizeClass != .compact {
                        Text("terminal.tmuxNote").font(.caption).foregroundStyle(.secondary)
                    }
                }
                ViewThatFits(in: .horizontal) {
                    HStack(spacing: 12) { actions.fixedSize(horizontal: true, vertical: false) }
                    VStack(spacing: 8) { actions }
                }
                .disabled(!canAct)
            }
        }
        .multilineTextAlignment(.center)
        .frame(maxWidth: .infinity)
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        .background(Color(uiColor: .secondarySystemBackground))
    }

    @ViewBuilder private var actions: some View {
        if let recovery {
            Button(recovery.title, systemImage: recovery.symbol, action: recovery.perform)
                .buttonStyle(.borderedProminent)
        } else {
            Button("terminal.reconnect", systemImage: "arrow.clockwise", action: reconnect)
                .buttonStyle(.borderedProminent)
            Button("terminal.connectionSettings", action: settings)
                .buttonStyle(.bordered)
        }
    }
}

struct SSHSessionStatus: View {
    let usesCloudflareTunnel, usesJump: Bool
    let status: LocalizedStringKey
    let roundTrip: Int?

    var body: some View {
        let route = SSHRouteLabel(usesCloudflareTunnel: usesCloudflareTunnel, usesJump: usesJump)
        let connection = Text(status).font(.footnote).foregroundStyle(.secondary)
        ViewThatFits(in: .horizontal) {
            HStack(spacing: 12) { route.fixedSize(); Spacer(minLength: 0); connection.fixedSize(); latency.fixedSize() }
            VStack(alignment: .leading, spacing: 3) { route; connection; latency }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, 14)
        .padding(.vertical, 7)
        .background(Color(uiColor: .secondarySystemBackground))
        .accessibilityElement(children: .combine)
    }

    @ViewBuilder private var latency: some View {
        if let roundTrip {
            Text("terminal.sshRoundTrip \(roundTrip)").font(.footnote.monospacedDigit()).foregroundStyle(.secondary)
        }
    }
}

struct SSHRouteLabel: View {
    let usesCloudflareTunnel: Bool
    let usesJump: Bool

    var body: some View {
        Group {
            if usesCloudflareTunnel {
                Label("terminal.cloudflareTunnel", systemImage: "cloud")
            } else if usesJump {
                Label("terminal.jumpRoute", systemImage: "point.topleft.down.to.point.bottomright.curvepath")
            } else {
                Label("terminal.direct", systemImage: "cable.connector")
            }
        }.font(.footnote.weight(.semibold))
    }
}

struct SSHKeyUnlockPrompt: View {
    let name: String
    let unlocking: Bool
    let canUnlock: Bool
    let message: LocalizedStringKey?
    @Binding var passphrase: String
    let unlock: () -> Void
    let cancel: () -> Void

    var body: some View {
        CenteredPage {
            WorkspaceHeading(title: Text("terminal.unlockPrivateKey"), symbol: "key",
                             detail: Text(verbatim: name), tint: .indigo)
            if unlocking {
                CenteredProgress(title: "terminal.unlockingPrivateKey")
            } else {
                SecureField("terminal.privateKeyPassphrase", text: $passphrase)
                    .textInputAutocapitalization(.never).autocorrectionDisabled().privacySensitive()
                    .padding(.horizontal, 14).padding(.vertical, 8)
                    .frame(minHeight: 48)
                    .background(Color(uiColor: .secondarySystemGroupedBackground), in: .rect(cornerRadius: 14))
                if let message { Text(message).font(.subheadline).foregroundStyle(.secondary).multilineTextAlignment(.center) }
                Button(action: unlock) { CenteredActionLabel(title: "terminal.unlockPrivateKey") }
                    .workspaceAction(prominent: true)
                    .disabled(!canUnlock)
            }
            Button(role: .cancel, action: cancel) { CenteredActionLabel(title: "common.cancel") }.workspaceAction()
        }
    }
}
