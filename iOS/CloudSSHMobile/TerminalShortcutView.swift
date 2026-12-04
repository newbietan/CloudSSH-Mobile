import CloudSSHMobileCore
import SwiftUI

struct TerminalShortcutAccountAccess {
    let load: @MainActor () async throws -> CloudTerminalShortcuts
    let save: @MainActor ([TerminalShortcut], String) async throws -> Void
}

struct TerminalShortcutEditor: View {
    @Binding var accountLayout: [TerminalShortcut]?
    var account: TerminalShortcutAccountAccess? = nil

    @AppStorage(TerminalShortcutSettings.preferenceKey) private var data = Data()
    @State private var makingCustom = false
    @State private var label = ""
    @State private var text = ""
    @State private var remote: CloudTerminalShortcuts?
    @State private var busy = false
    @State private var error: LocalizedStringKey?

    private var settings: TerminalShortcutSettings { .restore(data) }
    private var enabled: Binding<Bool> {
        Binding { settings.enabled } set: { active in
            var value = settings
            value.enabled = active
            persist(value)
        }
    }

    var body: some View {
        List {
            Section {
                Toggle("shortcuts.enabled", isOn: enabled)
            }
            Section {
                ForEach(Array(settings.shortcuts.enumerated()), id: \.offset) { _, item in
                    LabeledContent {
                        Text(verbatim: item.type == "text" ? item.value ?? "" : "")
                            .monospaced().lineLimit(1)
                    } label: {
                        shortcutTitle(item)
                    }
                }
                .onMove { offsets, to in change { $0.move(fromOffsets: offsets, toOffset: to) } }
                .onDelete { offsets in
                    if offsets.count < settings.shortcuts.count { change { $0.remove(atOffsets: offsets) } }
                }
                Menu {
                    Button("shortcuts.custom", systemImage: "textformat") {
                        label = ""; text = ""; makingCustom = true
                    }
                    ForEach(TerminalShortcut.presets, id: \.id) { item in
                        Button { change { $0.append(item) } } label: { shortcutTitle(item) }
                    }
                } label: { Label("shortcuts.add", systemImage: "plus") }
                    .disabled(settings.shortcuts.count >= TerminalShortcutSettings.capacity)
                Button("shortcuts.reset", systemImage: "arrow.counterclockwise") {
                    change { $0 = TerminalShortcut.defaults }
                }
            } header: { Text("workspace.local") }
            if let account {
                Section("workspace.cloud") {
                    Button("shortcuts.viewAccount", systemImage: "icloud.and.arrow.down") {
                        Task { await read(account) }
                    }
                    if let remote {
                        Button("shortcuts.useAccount", systemImage: "keyboard") {
                            accountLayout = remote.shortcuts ?? TerminalShortcut.defaults
                        }
                        if let revision = remote.revision {
                            Button("shortcuts.saveAccount", systemImage: "icloud.and.arrow.up") {
                                Task { await save(account, revision: revision) }
                            }
                        }
                    }
                    if accountLayout != nil {
                        Button("shortcuts.useDevice", systemImage: "arrow.uturn.backward") { accountLayout = nil }
                    }
                    if busy { ProgressView() }
                }
                .disabled(busy)
            }
        }
        .navigationTitle("shortcuts.title")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar { EditButton() }
        .alert("shortcuts.custom", isPresented: $makingCustom) {
            TextField("shortcuts.label", text: $label)
            TextField("shortcuts.input", text: $text).textInputAutocapitalization(.never).autocorrectionDisabled()
            Button("common.cancel", role: .cancel) {}
            Button("common.save") {
                do {
                    let shortcut = try TerminalShortcut.custom(label: label, text: text)
                    change { $0.append(shortcut) }
                } catch { self.error = "shortcuts.invalid" }
            }
        }
        .alert(error ?? "cloud.failed", isPresented: Binding(get: { error != nil }, set: { if !$0 { error = nil } })) {
            Button("common.ok", role: .cancel) {}
        }
    }

    private func change(_ apply: (inout [TerminalShortcut]) -> Void) {
        var value = settings
        apply(&value.shortcuts)
        persist(value)
    }

    private func persist(_ value: TerminalShortcutSettings) {
        guard let encoded = try? JSONEncoder().encode(value), encoded.count <= TerminalShortcutSettings.maxBytes else {
            error = "shortcuts.invalid"
            return
        }
        data = encoded
    }

    private func read(_ account: TerminalShortcutAccountAccess) async {
        guard !busy else { return }
        busy = true
        defer { busy = false }
        do { remote = try await account.load() }
        catch { if !Task.isCancelled { self.error = "cloud.failed" } }
    }

    private func save(_ account: TerminalShortcutAccountAccess, revision: String) async {
        guard !busy else { return }
        busy = true
        defer { busy = false }
        do {
            try await account.save(settings.shortcuts, revision)
            remote = try await account.load()
        } catch MobileCloudError.serverChanged {
            remote = nil
            error = "shortcuts.cloudChanged"
        } catch {
            if !Task.isCancelled { self.error = "cloud.failed" }
        }
    }
}

struct TerminalShortcutBar: View {
    let layout: [TerminalShortcut]
    var shifted = false
    let use: (TerminalShortcut) -> Void

    var body: some View {
        ScrollView(.horizontal) {
            HStack(spacing: 6) {
                ForEach(Array(layout.enumerated()), id: \.offset) { _, shortcut in
                    Button { use(shortcut) } label: {
                        shortcutTitle(shortcut).font(.system(.footnote, design: .monospaced).weight(.medium))
                            .lineLimit(1)
                            .padding(.horizontal, 8)
                            .frame(minWidth: 44, minHeight: 44)
                            .background(.background, in: .rect(cornerRadius: 8))
                    }
                    .buttonStyle(.plain)
                    .accessibilityAddTraits(shifted && shortcut.id == "shift" ? .isSelected : [])
                    .disabled(!shortcut.canInsert)
                }
            }
            .padding(.horizontal, 8)
            .padding(.vertical, 4)
        }
        .scrollIndicators(.hidden)
        .background(Color(uiColor: .secondarySystemBackground))
    }
}

@ViewBuilder private func shortcutTitle(_ shortcut: TerminalShortcut) -> some View {
    switch (shortcut.id, shortcut.label) {
    case ("copy", "Copy"): Text("shortcuts.copy")
    case ("paste", "Paste"): Text("shortcuts.paste")
    case ("keyboard_hide", "Hide"): Text("terminal.hideKeyboard")
    default: Text(verbatim: shortcut.label)
    }
}
