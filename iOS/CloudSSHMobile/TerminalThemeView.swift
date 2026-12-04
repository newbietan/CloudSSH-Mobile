import CloudSSHMobileCore
import SwiftUI
import UniformTypeIdentifiers

enum TerminalThemeText {
    static let title = key("theme.title")

    static func key(_ value: String) -> LocalizedStringResource {
        LocalizedStringResource(String.LocalizationValue(value), table: "TerminalThemes")
    }
}

struct TerminalPresetView: View {
    @AppStorage(TerminalThemeLibrary.preferenceKey) private var data = Data()

    private var selection: Binding<TerminalBuiltinTheme> {
        Binding {
            TerminalThemeLibrary.restore(data).mobilePreset
        } set: { theme in
            var library = TerminalThemeLibrary.restore(data)
            library.select(theme)
            if let encoded = try? library.encoded() { data = encoded }
        }
    }

    var body: some View {
        Form {
            Picker(selection: selection) {
                Text(TerminalThemeText.key("theme.normal")).tag(TerminalBuiltinTheme.standardDark)
                Text(TerminalThemeText.key("theme.cyberpunk")).tag(TerminalBuiltinTheme.cyberpunk)
            } label: {
                Text(TerminalThemeText.title)
            }
            .pickerStyle(.inline)
            .labelsHidden()
        }
        .navigationTitle(Text(TerminalThemeText.title))
        .navigationBarTitleDisplayMode(.inline)
    }
}

struct TerminalThemeAccountAccess {
    let load: @MainActor () async throws -> CloudTerminalThemeLibrary
    let update: @MainActor (CloudTerminalThemeEdit) async throws -> Void
}

struct TerminalThemeView: View {
    @Binding var accountTheme: TerminalCustomTheme?
    let account: TerminalThemeAccountAccess?

    @AppStorage(TerminalThemeLibrary.preferenceKey) private var data = Data()
    @State private var preview: Choice?
    @State private var deleting: TerminalCustomTheme?
    @State private var showImporter = false
    @State private var importing = false
    @State private var problem: LocalizedStringResource?

    init(accountTheme: Binding<TerminalCustomTheme?> = .constant(nil),
         account: TerminalThemeAccountAccess? = nil) {
        _accountTheme = accountTheme
        self.account = account
    }

    private var library: TerminalThemeLibrary { .restore(data) }

    var body: some View {
        List {
            Section {
                ForEach(TerminalBuiltinTheme.allCases) { builtin in
                    Button { preview = .builtin(builtin) } label: {
                        themeLabel(Choice.builtin(builtin), applied: accountTheme == nil && library.selectedImport == nil && library.builtin == builtin)
                    }
                    .buttonStyle(.plain)
                }
            } header: { Text(TerminalThemeText.key("theme.builtIn")) }

            Section {
                ForEach(library.imports) { theme in
                    Button { preview = .stored(theme) } label: {
                        themeLabel(Choice.stored(theme), applied: accountTheme == nil && library.selectedImport == theme.id)
                    }
                    .buttonStyle(.plain)
                    .swipeActions {
                        Button(role: .destructive) { deleting = theme } label: {
                            Label(TerminalThemeText.key("theme.deleteAction"), systemImage: "trash")
                        }
                    }
                }
                Button { showImporter = true } label: {
                    if importing {
                        ProgressView { Text(TerminalThemeText.key("theme.importing")) }
                    } else {
                        Label(TerminalThemeText.key("theme.import"), systemImage: "square.and.arrow.down")
                    }
                }
                .disabled(importing || library.imports.count >= TerminalThemeLibrary.maximumImports)
                if let url = URL(string: "https://newbietan.github.io/CloudSSH/theme-editor/") {
                    Link(destination: url) { Label(TerminalThemeText.key("theme.editor"), systemImage: "slider.horizontal.3") }
                }
            } header: {
                Text(TerminalThemeText.key("theme.onDevice"))
            } footer: {
                Text(TerminalThemeText.key(library.imports.count >= TerminalThemeLibrary.maximumImports ? "theme.full" : "theme.importHint"))
            }

            if let account {
                CloudTerminalThemeSection(access: account, imports: library.imports, accountTheme: $accountTheme,
                                          preview: { preview = .account($0) }, restore: restoreDeviceCopy)
            }
        }
        .navigationTitle(Text(TerminalThemeText.title))
        .navigationBarTitleDisplayMode(.inline)
        .fileImporter(isPresented: $showImporter, allowedContentTypes: [.json]) { result in
            Task { await importFile(result) }
        }
        .sheet(item: $preview) { choice in
            ThemePreviewView(choice: choice, apply: { apply(choice) })
        }
        .confirmationDialog(Text(TerminalThemeText.key("theme.delete")), isPresented: Binding(
            get: { deleting != nil }, set: { if !$0 { deleting = nil } }
        ), titleVisibility: .visible, presenting: deleting) { theme in
            Button(role: .destructive) {
                deleting = nil
                var updated = library
                updated.delete(theme.id)
                _ = save(updated)
            } label: { Text(TerminalThemeText.key("theme.deleteAction")) }
            Button("common.cancel", role: .cancel) { deleting = nil }
        }
        .alert(Text(TerminalThemeText.title), isPresented: Binding(
            get: { problem != nil }, set: { if !$0 { problem = nil } }
        ), presenting: problem) { _ in
            Button("common.ok", role: .cancel) { problem = nil }
        } message: { Text($0) }
    }

    private func themeLabel(_ choice: Choice, applied: Bool) -> some View {
        HStack(spacing: 12) {
            RoundedRectangle(cornerRadius: 7)
                .fill(choice.palette.background.color)
                .overlay {
                    Text(verbatim: ">_")
                        .font(.system(.caption, design: .monospaced).weight(.semibold))
                        .foregroundStyle(choice.palette.foreground.color)
                }
                .frame(width: 40, height: 30)
                .overlay { RoundedRectangle(cornerRadius: 7).strokeBorder(.secondary.opacity(0.28)) }
                .accessibilityHidden(true)
            Text(choice.title)
            Spacer()
            Image(systemName: applied ? "checkmark.circle.fill" : "chevron.right")
                .foregroundStyle(applied ? Color.accentColor : Color.secondary)
                .font(.subheadline.weight(.semibold))
                .accessibilityHidden(true)
        }
        .contentShape(.rect)
        .accessibilityAddTraits(applied ? .isSelected : [])
    }

    private func importFile(_ result: Result<URL, Error>) async {
        importing = true
        defer { importing = false }
        do {
            let url = try result.get()
            let theme = try await Task.detached(priority: .userInitiated) { try Self.readTheme(url) }.value
            if !Task.isCancelled { preview = .new(theme) }
        } catch let error as CocoaError where error.code == .userCancelled { }
        catch TerminalThemeError.fileTooLarge { problem = TerminalThemeText.key("theme.fileTooLarge") }
        catch { problem = TerminalThemeText.key("theme.invalid") }
    }

    private nonisolated static func readTheme(_ url: URL) throws -> TerminalCustomTheme {
        let accessed = url.startAccessingSecurityScopedResource()
        defer { if accessed { url.stopAccessingSecurityScopedResource() } }
        let file = try FileHandle(forReadingFrom: url)
        defer { try? file.close() }
        var bytes = Data()
        let cap = TerminalCustomTheme.maximumFileBytes + 1
        while bytes.count < cap {
            guard let chunk = try file.read(upToCount: cap - bytes.count), !chunk.isEmpty else { break }
            bytes.append(chunk)
        }
        return try TerminalCustomTheme.decodeFile(bytes)
    }

    private func restoreDeviceCopy(_ theme: TerminalCustomTheme) {
        var updated = library
        do { try updated.add(theme) }
        catch { problem = TerminalThemeText.key("theme.full"); return }
        _ = save(updated)
    }

    private func apply(_ choice: Choice) {
        var updated = library
        switch choice {
        case .builtin(let theme): updated.select(theme)
        case .stored(let theme): updated.selectImport(theme.id)
        case .new(let theme):
            do { try updated.add(theme) }
            catch { problem = TerminalThemeText.key("theme.full"); return }
            updated.selectImport(theme.id)
        case .account(let theme):
            accountTheme = theme
            preview = nil
            return
        }
        if save(updated) {
            accountTheme = nil
            preview = nil
        }
    }

    private func save(_ library: TerminalThemeLibrary) -> Bool {
        do { data = try library.encoded(); return true }
        catch { problem = TerminalThemeText.key("theme.saveFailed"); return false }
    }

    fileprivate enum Choice: Identifiable {
        case builtin(TerminalBuiltinTheme), stored(TerminalCustomTheme), new(TerminalCustomTheme), account(TerminalCustomTheme)

        var id: String {
            switch self {
            case .builtin(let theme): theme.rawValue
            case .stored(let theme), .new(let theme), .account(let theme): theme.id.uuidString
            }
        }

        var title: LocalizedStringResource {
            switch self {
            case .builtin(let theme): TerminalThemeText.key("theme.\(theme.rawValue)")
            case .stored(let theme), .new(let theme), .account(let theme):
                if let name = theme.name { LocalizedStringResource("\(name)") }
                else { TerminalThemeText.key("theme.untitled") }
            }
        }

        var palette: TerminalPalette {
            switch self {
            case .builtin(let theme): theme.palette
            case .stored(let theme), .new(let theme), .account(let theme): theme.palette
            }
        }

        var action: LocalizedStringResource {
            switch self {
            case .new: TerminalThemeText.key("theme.importUse")
            case .account: TerminalThemeText.key("theme.useThisTerminal")
            default: TerminalThemeText.key("theme.apply")
            }
        }
    }
}

private struct CloudTerminalThemeSection: View {
    let access: TerminalThemeAccountAccess
    let imports: [TerminalCustomTheme]
    @Binding var accountTheme: TerminalCustomTheme?
    let preview: (TerminalCustomTheme) -> Void
    let restore: (TerminalCustomTheme) -> Void

    @State private var current: CloudTerminalThemeLibrary?
    @State private var pending: CloudTerminalThemeEdit?
    @State private var updating = false
    @State private var loading = false
    @State private var message: LocalizedStringResource?

    var body: some View {
        Section {
            if let current {
                if current.entries.isEmpty {
                    Text(TerminalThemeText.key("theme.noAccountTheme")).foregroundStyle(.secondary)
                }
                ForEach(current.entries) { entry in
                    Button { preview(entry.theme) } label: {
                        HStack {
                            Text(title(entry.theme))
                            Spacer()
                            if current.activeID == entry.id {
                                Text(TerminalThemeText.key("theme.activeCloud")).font(.caption).foregroundStyle(.secondary)
                            }
                            Image(systemName: "chevron.right").foregroundStyle(.tertiary).accessibilityHidden(true)
                        }
                        .contentShape(.rect)
                    }
                    .buttonStyle(.plain)
                    .contextMenu { cloudActions(entry, current: current) }
                }
                if let revision = current.revision, !imports.isEmpty,
                   current.entries.count < TerminalThemeLibrary.maximumImports {
                    Menu {
                        ForEach(imports) { theme in
                            Button { queue(.create(theme: theme, name: name(theme)), revision: revision) } label: { Text(title(theme)) }
                        }
                    } label: { Label(TerminalThemeText.key("theme.uploadCloud"), systemImage: "icloud.and.arrow.up") }
                    .disabled(updating || loading)
                }
            }
            Button { Task { await reload() } } label: {
                if loading || updating {
                    ProgressView { Text(TerminalThemeText.key(updating ? "theme.updatingAccount" : "theme.loadingAccount")) }
                } else {
                    Label(TerminalThemeText.key("theme.refreshCloud"), systemImage: "arrow.clockwise")
                }
            }
            .disabled(updating || loading)
            if accountTheme != nil {
                Button { accountTheme = nil } label: {
                    Label(TerminalThemeText.key("theme.useLocal"), systemImage: "arrow.uturn.backward")
                }
            }
            if let message { Text(message).font(.footnote).foregroundStyle(.secondary) }
        } header: {
            Text(TerminalThemeText.key("theme.account"))
        }
        .task { await reload() }
        .confirmationDialog(Text(confirmTitle), isPresented: Binding(
            get: { pending != nil }, set: { if !$0 { pending = nil } }
        ), titleVisibility: .visible, presenting: pending) { edit in
            Button(role: deleteRole(edit.operation)) { Task { await perform(edit) } } label: {
                Text(TerminalThemeText.key("theme.confirmCloud"))
            }
            Button("common.cancel", role: .cancel) { pending = nil }
        }
    }

    @ViewBuilder
    private func cloudActions(_ entry: CloudTerminalThemeLibrary.Entry, current: CloudTerminalThemeLibrary) -> some View {
        Button { restore(entry.theme) } label: {
            Label(TerminalThemeText.key("theme.restoreDevice"), systemImage: "square.and.arrow.down")
        }
        if let revision = current.revision, !loading, !updating {
            if current.activeID != entry.id {
                Button { queue(.select(id: entry.id), revision: revision) } label: {
                    Label(TerminalThemeText.key("theme.setActiveCloud"), systemImage: "checkmark.circle")
                }
            }
            if !imports.isEmpty {
                Menu {
                    ForEach(imports) { theme in
                        Button { queue(.replace(id: entry.id, theme: theme, name: name(theme)), revision: revision) } label: {
                            Text(title(theme))
                        }
                    }
                } label: { Label(TerminalThemeText.key("theme.replaceCloud"), systemImage: "arrow.triangle.2.circlepath") }
            }
            Button(role: .destructive) { queue(.delete(id: entry.id), revision: revision) } label: {
                Label(TerminalThemeText.key("theme.deleteCloud"), systemImage: "trash")
            }
        }
    }

    private var confirmTitle: LocalizedStringResource {
        let key: String
        switch pending?.operation {
        case .create: key = "theme.confirmUpload"
        case .replace: key = "theme.confirmReplace"
        case .select: key = "theme.confirmSelect"
        case .delete: key = "theme.confirmDelete"
        case nil: key = "theme.account"
        }
        return TerminalThemeText.key(key)
    }

    private func deleteRole(_ operation: CloudTerminalThemeEdit.Operation) -> ButtonRole? {
        if case .delete = operation { return .destructive }
        return nil
    }

    private func title(_ theme: TerminalCustomTheme) -> LocalizedStringResource { TerminalThemeView.Choice.account(theme).title }

    private func name(_ theme: TerminalCustomTheme) -> String {
        theme.name ?? String(localized: TerminalThemeText.key("theme.untitled"))
    }

    private func queue(_ action: CloudTerminalThemeEdit.Operation, revision: String) {
        pending = CloudTerminalThemeEdit(revision: revision, operation: action)
    }

    private func reload() async {
        guard !loading, !updating, !Task.isCancelled else { return }
        loading = true
        defer { loading = false }
        do {
            let updated = try await access.load()
            if !Task.isCancelled { current = updated; message = nil }
        } catch is CancellationError { }
        catch { if !Task.isCancelled { message = TerminalThemeText.key("theme.accountFailed") } }
    }

    private func perform(_ edit: CloudTerminalThemeEdit) async {
        guard !loading, !updating, !Task.isCancelled else { return }
        updating = true
        defer { updating = false }
        let result: String?
        do {
            try await access.update(edit)
            result = nil
        } catch is CancellationError { return }
        catch MobileCloudError.themeChanged { result = "theme.cloudChanged" }
        catch MobileCloudError.themeLimit { result = "theme.cloudFull" }
        catch { result = "theme.updateFailed" }
        let updated = try? await access.load()
        guard !Task.isCancelled else { return }
        current = updated
        message = (result ?? (updated == nil ? "theme.accountFailed" : nil)).map(TerminalThemeText.key)
    }
}

private struct ThemePreviewView: View {
    let choice: TerminalThemeView.Choice
    let apply: () -> Void

    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            ScrollView {
                let palette = choice.palette
                VStack(alignment: .leading, spacing: 14) {
                    Text(verbatim: "$ ls -la")
                    Text(verbatim: "drwxr-xr-x  notes")
                    Text(TerminalThemeText.key("theme.selectedText"))
                        .foregroundStyle(palette.selectionForeground.color)
                        .padding(.horizontal, 4)
                        .background(palette.selectionBackground.color)
                    LazyVGrid(columns: Array(repeating: GridItem(.flexible(), spacing: 4), count: 8), spacing: 4) {
                        ForEach(palette.ansi.indices, id: \.self) { index in
                            RoundedRectangle(cornerRadius: 4).fill(palette.ansi[index].color).frame(height: 18)
                        }
                    }
                    .padding(.top, 4)
                    .accessibilityHidden(true)
                }
                .font(.system(.body, design: .monospaced))
                .foregroundStyle(palette.foreground.color)
                .padding(18)
                .frame(maxWidth: 460, alignment: .leading)
                .background(palette.background.color, in: .rect(cornerRadius: 16))
                .overlay { RoundedRectangle(cornerRadius: 16).strokeBorder(.secondary.opacity(0.28)) }
                .padding(20)
                .frame(maxWidth: .infinity)
            }
            .navigationTitle(Text(choice.title))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("common.cancel", action: { dismiss() }) }
                ToolbarItem(placement: .confirmationAction) { Button(action: apply) { Text(choice.action) } }
            }
        }
        .presentationDetents([.medium, .large])
    }
}

private extension TerminalThemeColor {
    var color: Color {
        Color(.sRGB, red: Double(red) / 255, green: Double(green) / 255, blue: Double(blue) / 255, opacity: Double(alpha) / 255)
    }
}
