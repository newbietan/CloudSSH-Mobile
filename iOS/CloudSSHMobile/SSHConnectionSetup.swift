import SwiftUI
import UIKit

/// View state only: the session keeps the credential task, direct transport and trust decisions.
struct SSHConnectionSetup: View {
    enum Login { case none, savedPassword, password }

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

    var body: some View {
        CenteredPage {
            WorkspaceHeading(title: Text(verbatim: name), symbol: "terminal",
                             detail: Text(verbatim: endpoint).monospaced(), tint: .indigo)
            VStack(spacing: 5) {
                Label("terminal.direct", systemImage: "cable.connector").font(.footnote.weight(.semibold))
                if !waitingForCredential { Text(status).font(.footnote).foregroundStyle(.secondary) }
            }
            .multilineTextAlignment(.center)
            .frame(maxWidth: .infinity)

            switch login {
            case .none: EmptyView()
            case .savedPassword:
                Label("profile.usingSavedPassword", systemImage: "key")
                    .font(.subheadline).foregroundStyle(.secondary).multilineTextAlignment(.center)
            case .password: passwordField
            }

            if waitingForCredential {
                CenteredProgress(title: "cloud.receivingCredential")
                    .accessibilityIdentifier("connection-credential-progress")
                Button(role: .cancel, action: cancel) { CenteredActionLabel(title: "common.cancel") }
                    .workspaceAction()
            } else {
                if let message { Text(message).font(.subheadline).foregroundStyle(.secondary).multilineTextAlignment(.center) }
                Button(action: connect) { CenteredActionLabel(title: "terminal.connect") }
                    .workspaceAction(prominent: true)
                    .disabled(!canConnect)
                    .accessibilityIdentifier("connection-start")
            }
        }
    }

    private var passwordField: some View {
        VStack(alignment: .leading, spacing: 8) {
            SecureField("auth.password", text: $password)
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
