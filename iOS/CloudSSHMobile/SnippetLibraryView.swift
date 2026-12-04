import CloudSSHMobileCore
import SwiftUI
import UIKit

enum SnippetLibrary {
    case local(entries: [CommandSnippet], save: (CommandSnippet) throws -> Void, remove: (UUID) throws -> Void)
    case cloud(
        scope: UUID,
        read: @MainActor () async throws -> [CloudCommandSnippet],
        save: @MainActor (CloudCommandSnippet?, String, String, String) async throws -> CloudCommandSnippet,
        remove: @MainActor (CloudCommandSnippet) async throws -> Void
    )

    var scope: UUID? {
        if case .cloud(let scope, _, _, _) = self { scope } else { nil }
    }
}

private struct SnippetRow: Identifiable {
    enum ID: Hashable { case local(UUID), cloud(Int) }
    let id: ID
    let name: String
    let command: String
    let category: String?
    let local: CommandSnippet?
    let cloud: CloudCommandSnippet?
    var canEdit: Bool { local != nil || cloud?.revision != nil }

    init(_ value: CommandSnippet) {
        id = .local(value.id)
        name = value.name
        command = value.command
        category = value.category
        local = value
        cloud = nil
    }

    init(_ value: CloudCommandSnippet) {
        id = .cloud(value.id)
        name = value.name
        command = value.command
        category = value.category
        local = nil
        cloud = value
    }
}

struct SnippetLibraryView: View {
    let library: SnippetLibrary
    var submit: ((String, Bool) -> Bool)?
    @State private var cloudItems: [CloudCommandSnippet]?
    @State private var loadGeneration = UUID()
    @State private var search = ""
    @State private var loadFailed = false
    @State private var mutationInProgress = false
    @State private var deleteIssue: LocalizedStringKey?
    @State private var editing: EditorRequest?
    @State private var removing: SnippetRow?
    @State private var confirmRemove = false

    private struct EditorRequest: Identifiable {
        let id = UUID()
        let row: SnippetRow?
    }

    var body: some View {
        List {
            if case .cloud = library, cloudItems == nil {
                if loadFailed {
                    ContentUnavailableView("cloud.failed", systemImage: "cloud")
                    Button("common.retry") { Task { await load() } }
                } else {
                    CenteredProgress(title: "cloud.loadingSnippets").listRowBackground(Color.clear)
                }
            } else if rows.isEmpty {
                if search.isEmpty {
                    ContentUnavailableView("cloud.noSnippets", systemImage: "list.bullet.rectangle")
                } else {
                    ContentUnavailableView.search(text: search)
                }
            } else {
                let groups = Dictionary(grouping: rows, by: { $0.category ?? "" })
                ForEach(groups.keys.sorted(by: { $0.localizedStandardCompare($1) == .orderedAscending }), id: \.self) { key in
                    Section {
                        ForEach(groups[key] ?? []) { row in rowView(row) }
                    } header: {
                        if key.isEmpty { Text("snippets.uncategorized") }
                        else { Text(verbatim: key) }
                    }
                }
            }
        }
        .navigationTitle("cloud.snippets")
        .workspaceSearch(text: $search, prompt: "snippets.search")
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                Button("snippets.add", systemImage: "plus") { editing = EditorRequest(row: nil) }
                    .disabled(mutationInProgress || (library.scope != nil && cloudItems == nil))
            }
        }
        .task(id: library.scope) {
            cloudItems = nil
            loadFailed = false
            editing = nil
            removing = nil
            confirmRemove = false
            deleteIssue = nil
            loadGeneration = UUID()
            await load(whileMutating: true)
        }
        .refreshable { await load() }
        .sheet(item: $editing) { request in
            SnippetEditor(row: request.row) { name, command, category in
                try await save(request.row, name: name, command: command, category: category)
            }
        }
        .confirmationDialog("snippets.delete", isPresented: $confirmRemove, titleVisibility: .visible, presenting: removing) { row in
            Button("snippets.delete", role: .destructive) { Task { await remove(row) } }
            Button("common.cancel", role: .cancel) { removing = nil }
        }
        .alert(deleteIssue ?? "storage.saveFailed", isPresented: Binding(
            get: { deleteIssue != nil }, set: { if !$0 { deleteIssue = nil } }
        )) { Button("common.ok", role: .cancel) {} }
    }

    private var rows: [SnippetRow] {
        let source: [SnippetRow] = switch library {
        case .local(let entries, _, _): entries.map(SnippetRow.init)
        case .cloud: (cloudItems ?? []).map(SnippetRow.init)
        }
        let query = search.trimmingCharacters(in: .whitespacesAndNewlines)
        return source.filter { row in
            query.isEmpty || row.name.localizedStandardContains(query) || row.command.localizedStandardContains(query)
                || row.category?.localizedStandardContains(query) == true
        }
        .sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
    }

    private func rowView(_ row: SnippetRow) -> some View {
        NavigationLink {
            SnippetPreview(row: row, submit: submit)
        } label: {
            VStack(alignment: .leading, spacing: 4) {
                Text(verbatim: row.name).font(.headline)
                Text(verbatim: row.command).font(.caption.monospaced()).foregroundStyle(.secondary).lineLimit(1)
            }
        }
        .contextMenu {
            if row.canEdit && !mutationInProgress {
                Button("snippets.edit", systemImage: "pencil") { editing = EditorRequest(row: row) }
                Button("snippets.delete", systemImage: "trash", role: .destructive) { askToRemove(row) }
            }
        }
        .swipeActions(allowsFullSwipe: false) {
            if row.canEdit && !mutationInProgress {
                Button("snippets.delete", systemImage: "trash") { askToRemove(row) }.tint(.red)
                Button("snippets.edit", systemImage: "pencil") { editing = EditorRequest(row: row) }
            }
        }
    }

    private func askToRemove(_ row: SnippetRow) {
        removing = row
        confirmRemove = true
    }

    private func save(_ row: SnippetRow?, name: String, command: String, category: String) async throws {
        guard !mutationInProgress else { throw MobileCloudError.busy }
        mutationInProgress = true
        loadGeneration = UUID()
        defer { mutationInProgress = false }
        switch library {
        case .local(_, let save, _):
            let value = try CommandSnippet(id: row?.local?.id ?? UUID(), name: name, command: command, category: category)
            try save(value)
        case .cloud(_, _, let save, _):
            do {
                let result = try await save(row?.cloud, name, command, category)
                var refreshed = cloudItems ?? []
                refreshed.removeAll { $0.id == result.id }
                refreshed.append(result)
                cloudItems = refreshed
            } catch MobileCloudError.snippetChanged {
                await load(whileMutating: true)
                throw MobileCloudError.snippetChanged
            }
        }
    }

    private func remove(_ row: SnippetRow) async {
        guard !mutationInProgress else { return }
        removing = nil
        mutationInProgress = true
        loadGeneration = UUID()
        defer { mutationInProgress = false }
        do {
            switch library {
            case .local(_, _, let remove):
                if let id = row.local?.id { try remove(id) }
            case .cloud(_, _, _, let remove):
                if let snippet = row.cloud {
                    try await remove(snippet)
                    cloudItems?.removeAll { $0.id == snippet.id }
                }
            }
        } catch is CancellationError {
        } catch let error {
            if (error as? MobileCloudError) == .snippetChanged { await load(whileMutating: true) }
            deleteIssue = snippetErrorText(error)
        }
    }

    private func load(whileMutating: Bool = false) async {
        guard !mutationInProgress || whileMutating, case .cloud(_, let read, _, _) = library else { return }
        let generation = UUID()
        loadGeneration = generation
        do {
            let items = try await read()
            guard !Task.isCancelled, generation == loadGeneration else { return }
            cloudItems = items
            loadFailed = false
        } catch {
            if !Task.isCancelled && generation == loadGeneration { loadFailed = true }
        }
    }
}

private func snippetErrorText(_ error: Error) -> LocalizedStringKey {
    if (error as? LocalProfileError) == .invalidConfiguration { return "snippets.invalid" }
    switch error as? MobileCloudError {
    case .snippetChanged: return "snippets.changed"
    case .snippetLimit: return "snippets.limit"
    case .unavailable: return "snippets.upgrade"
    default: return "storage.saveFailed"
    }
}

private struct SnippetEditor: View {
    let row: SnippetRow?
    let save: @MainActor (String, String, String) async throws -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var name: String
    @State private var category: String
    @State private var command: String
    @State private var issue: LocalizedStringKey?
    @State private var saveTask: Task<Void, Never>?
    @State private var stale = false

    init(row: SnippetRow?, save: @escaping @MainActor (String, String, String) async throws -> Void) {
        self.row = row
        self.save = save
        _name = State(initialValue: row?.name ?? "")
        _category = State(initialValue: row?.category ?? "")
        _command = State(initialValue: row?.command ?? "")
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField("profile.name", text: $name)
                    TextField("snippets.category", text: $category)
                }
                .disabled(saveTask != nil)
                Section {
                    TextEditor(text: $command)
                        .font(.body.monospaced()).frame(minHeight: 130)
                        .textInputAutocapitalization(.never).autocorrectionDisabled().privacySensitive()
                        .accessibilityLabel(Text("snippets.command"))
                        .disabled(saveTask != nil)
                } header: {
                    Text("snippets.command")
                } footer: {
                    Text("snippets.templateHint")
                }
                if let issue { Text(issue).foregroundStyle(.red) }
                if saveTask != nil { CenteredProgress(title: "snippets.saving") }
            }
            .navigationTitle(row == nil ? "snippets.add" : "snippets.edit")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("common.cancel") { dismiss() }.disabled(saveTask != nil)
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("common.save", action: commit).disabled(saveTask != nil || stale)
                }
            }
        }
        .interactiveDismissDisabled(saveTask != nil)
        .onDisappear { saveTask?.cancel() }
    }

    private func commit() {
        guard saveTask == nil, !stale else { return }
        issue = nil
        saveTask = Task { @MainActor in
            defer { saveTask = nil }
            do {
                try await save(name, command, category)
                dismiss()
            } catch is CancellationError {
            } catch let failure {
                issue = snippetErrorText(failure)
                stale = (failure as? MobileCloudError) == .snippetChanged
            }
        }
    }
}

private struct SnippetPreview: View {
    let row: SnippetRow
    let submit: ((String, Bool) -> Bool)?
    @Environment(\.scenePhase) private var phase
    @State private var values: [String: String] = [:]
    @State private var confirming = false
    @State private var didCopy = false
    @State private var failed = false

    var body: some View {
        let template = SnippetTemplate(row.command)
        let variables = template.variables
        let ready = variables.allSatisfy { values[$0] != nil }
        let output = template.resolved(with: values)
        Form {
            if !variables.isEmpty {
                Section("snippets.variables") {
                    ForEach(variables, id: \.self) { name in
                        TextField(text: Binding(get: { values[name, default: ""] }, set: { values[name] = $0 })) {
                            Text(verbatim: name)
                        }
                        .textInputAutocapitalization(.never).autocorrectionDisabled().privacySensitive()
                        Button("snippets.emptyValue") { values[name] = "" }.disabled(values[name] == "")
                    }
                }
            }
            Section("snippets.command") {
                Text(verbatim: output).font(.body.monospaced()).textSelection(.enabled).privacySensitive()
            }
            Section {
                Button(didCopy ? "snippets.copied" : "snippets.copy", systemImage: didCopy ? "checkmark" : "document.on.document") {
                    UIPasteboard.general.setItems([["public.utf8-plain-text": output]], options: [.localOnly: true])
                    didCopy = true
                }
                .disabled(!ready)
                if let submit {
                    Button("snippets.insert", systemImage: "text.insert") { failed = !submit(output, false) }
                        .disabled(!ready || !SnippetTemplate.canSend(output, execute: false))
                    Button("snippets.execute", systemImage: "return") { confirming = true }
                        .disabled(!ready || !SnippetTemplate.canSend(output, execute: true))
                }
            } footer: {
                if submit != nil { Text("snippets.insertHint") }
            }
        }
        .navigationTitle(Text(verbatim: row.name))
        .navigationBarTitleDisplayMode(.inline)
        .confirmationDialog("snippets.executeConfirm", isPresented: $confirming, titleVisibility: .visible) {
            Button("snippets.execute") { failed = submit?(output, true) != true }
        }
        .alert("snippets.sendFailed", isPresented: $failed) { Button("common.ok", role: .cancel) {} }
        .onChange(of: values) { _, _ in didCopy = false; confirming = false }
        .onChange(of: phase) { _, new in if new == .background { values = [:]; confirming = false } }
    }
}
