import CloudSSHDirectSSH
import SwiftUI
import UIKit

struct SSHKeyboardInteractiveView: View {
    let challenge: SSHKeyboardInteractiveChallenge
    let enabled: Bool
    let submit: ([String]) -> Void
    let cancel: () -> Void
    @State private var responses: [String]

    init(challenge: SSHKeyboardInteractiveChallenge, enabled: Bool, submit: @escaping ([String]) -> Void,
         cancel: @escaping () -> Void) {
        self.challenge = challenge
        self.enabled = enabled
        self.submit = submit
        self.cancel = cancel
        _responses = State(initialValue: Array(repeating: "", count: challenge.prompts.count))
    }

    var body: some View {
        CenteredPage {
            WorkspaceHeading(title: Text("auth.interactiveTitle"), symbol: "checkmark.shield",
                             detail: Text(verbatim: challenge.address.displayText).monospaced(), tint: .indigo)
            if !challenge.name.isEmpty {
                Text(verbatim: challenge.name).font(.headline).frame(maxWidth: .infinity, alignment: .leading)
            }
            if !challenge.instruction.isEmpty {
                Text(verbatim: challenge.instruction).foregroundStyle(.secondary).frame(maxWidth: .infinity, alignment: .leading)
            }
            if challenge.prompts.isEmpty {
                Text("auth.interactiveNoPrompts").font(.subheadline).foregroundStyle(.secondary)
            }
            ForEach(challenge.prompts.indices, id: \.self) { index in
                let prompt = challenge.prompts[index]
                let label = prompt.text.isEmpty ? Text("auth.interactiveAnswer") : Text(verbatim: prompt.text)
                VStack(alignment: .leading, spacing: 5) {
                    label.font(.subheadline)
                    Group {
                        if prompt.echo { TextField("", text: response(at: index)) }
                        else { SecureField("", text: response(at: index)) }
                    }
                    .textInputAutocapitalization(.never).autocorrectionDisabled()
                    .privacySensitive()
                    .accessibilityLabel(label)
                    .disabled(!enabled)
                    .padding(.horizontal, 14).padding(.vertical, 8)
                    .frame(minHeight: 48)
                    .background(Color(uiColor: .secondarySystemGroupedBackground), in: .rect(cornerRadius: 14))
                }
            }
            Button {
                let values = responses
                reset()
                submit(values)
            } label: { CenteredActionLabel(title: "auth.interactiveContinue") }
                .workspaceAction(prominent: true)
                .disabled(!enabled || !challenge.validResponses(responses))
                .accessibilityIdentifier("ssh-submit-authentication-challenge")
            Button(role: .cancel) { reset(); cancel() } label: { CenteredActionLabel(title: "common.cancel") }
                .workspaceAction()
        }
        .onChange(of: enabled) { _, enabled in if !enabled { reset() } }
        .onDisappear(perform: reset)
    }

    private func response(at index: Int) -> Binding<String> {
        Binding(get: { responses[index] }, set: { value in
            var updated = responses
            updated[index] = value
            if challenge.validResponses(updated) { responses = updated }
        })
    }

    private func reset() { responses = Array(repeating: "", count: challenge.prompts.count) }
}
