import CloudSSHMobileCore
import SwiftUI

enum CloudMemoryText {
    static let title = key("memory.title")

    static func key(_ value: String) -> LocalizedStringResource {
        LocalizedStringResource(String.LocalizationValue(value), table: "CloudMemory")
    }
}

struct CloudMemoryView: View {
    let session: MobileDeviceSession
    let server: CloudServer
    let onUnauthorized: @MainActor () -> Void

    @Environment(\.scenePhase) private var phase
    @State private var source = Source.workLogs
    @State private var snapshot: Snapshot?
    @State private var fetching = false
    @State private var requestID = UUID()
    @State private var message: LocalizedStringResource?
    @State private var editing: EditRequest?
    @State private var deleting: EditRequest?

    private enum Source: String, CaseIterable { case workLogs, knowledge }

    private struct Snapshot {
        let revision: Int
        let workLogs: [CloudServerWorkLog]
        var knowledge: [CloudServerKnowledge]
        var nextOffset: Int?
    }

    var body: some View {
        List {
            Section {
                Picker(selection: $source) {
                    ForEach(Source.allCases, id: \.self) { source in
                        Text(CloudMemoryText.key("memory.\(source.rawValue)")).tag(source)
                    }
                } label: { Text(CloudMemoryText.title) }
                .pickerStyle(.segmented)
            } header: { Text(verbatim: server.name) }
            if let message { Text(message).font(.footnote).foregroundStyle(.secondary) }
            if let snapshot {
                if source == .workLogs { workLogs(snapshot) }
                else { knowledge(snapshot) }
            } else if fetching {
                ProgressView { Text(CloudMemoryText.key("memory.loading")) }
            } else if message != nil {
                Button("common.retry") { Task { await load() } }
            }
        }
        .privacySensitive()
        .navigationTitle(Text(CloudMemoryText.title))
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            if let snapshot {
                ToolbarItem(placement: .topBarTrailing) {
                    Button {
                        editing = EditRequest(revision: snapshot.revision, item: source == .workLogs ? .workLog(nil) : .knowledge(nil))
                    } label: { Label(CloudMemoryText.key("memory.add"), systemImage: "plus") }
                    .disabled(fetching)
                }
            }
        }
        .refreshable { await load() }
        .task(id: phase) { if phase == .active { await load() } }
        .onChange(of: phase) { _, phase in if phase != .active { clear() } }
        .onDisappear(perform: clear)
        .sheet(item: $editing, onDismiss: { Task { await load() } }) { request in
            CloudMemoryEditor(request: request, commit: commit) {
                editing = nil
            }
        }
        .confirmationDialog(Text(CloudMemoryText.key("memory.deletePrompt")), isPresented: Binding(
            get: { deleting != nil }, set: { if !$0 { deleting = nil } }
        ), titleVisibility: .visible, presenting: deleting) { item in
            Button(role: .destructive) { Task { await remove(item) } } label: { Text(CloudMemoryText.key("memory.delete")) }
            Button("common.cancel", role: .cancel) { deleting = nil }
        }
    }

    @ViewBuilder
    private func workLogs(_ data: Snapshot) -> some View {
        if data.workLogs.isEmpty { Text(CloudMemoryText.key("memory.emptyLogs")).foregroundStyle(.secondary) }
        ForEach(data.workLogs) { log in
            let edit = EditRequest(revision: data.revision, item: .workLog(log))
            Button { editing = edit } label: {
                VStack(alignment: .leading, spacing: 5) {
                    field(log.title, fallback: "memory.hiddenTitle").font(.headline)
                    field(log.summary, fallback: "memory.hiddenValue").font(.subheadline).lineLimit(5)
                    date(log.updatedAt)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .contentShape(.rect)
            }
            .buttonStyle(.plain)
            .disabled(fetching)
            .swipeActions { deleteButton(edit) }
        }
    }

    @ViewBuilder
    private func knowledge(_ data: Snapshot) -> some View {
        if data.knowledge.isEmpty { Text(CloudMemoryText.key("memory.emptyKnowledge")).foregroundStyle(.secondary) }
        ForEach(data.knowledge) { item in
            let edit = EditRequest(revision: data.revision, item: .knowledge(item))
            Button { editing = edit } label: {
                VStack(alignment: .leading, spacing: 5) {
                    field(item.key, fallback: "memory.hiddenTitle").font(.headline.monospaced())
                    Text(CloudMemoryText.key("memory.category.\(item.category.rawValue)"))
                        .font(.caption).foregroundStyle(.secondary)
                    if let value = item.value {
                        Text(verbatim: value).font(.subheadline).lineLimit(3)
                    } else {
                        Label(CloudMemoryText.key("memory.hiddenValue"), systemImage: "lock").font(.subheadline)
                    }
                    date(item.updatedAt)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .contentShape(.rect)
            }
            .buttonStyle(.plain)
            .disabled(fetching)
            .swipeActions { deleteButton(edit) }
        }
        if let offset = data.nextOffset {
            Button {
                Task { await load(offset: offset, revision: data.revision) }
            } label: {
                if fetching { ProgressView() }
                else { Label(CloudMemoryText.key("memory.more"), systemImage: "chevron.down") }
            }
            .disabled(fetching)
        }
    }

    private func deleteButton(_ edit: EditRequest) -> some View {
        Button(role: .destructive) { deleting = edit } label: {
            Label(CloudMemoryText.key("memory.delete"), systemImage: "trash")
        }
        .disabled(fetching)
    }

    private func field(_ text: String?, fallback: String) -> Text {
        if let text { return Text(verbatim: text) }
        return Text(CloudMemoryText.key(fallback))
    }

    private func date(_ ms: Int64) -> some View {
        Text(Date(timeIntervalSince1970: Double(ms) / 1000), format: .dateTime)
            .font(.caption)
            .foregroundStyle(.secondary)
    }

    private func load(offset: Int = 0, revision: Int? = nil) async {
        guard phase == .active, !fetching else { return }
        fetching = true
        message = nil
        let id = UUID()
        requestID = id
        defer { if requestID == id { fetching = false } }
        do {
            let api = CloudMobileAPI(instance: session.instance)
            let page = try await api.serverMemory(device: session.identity, server: server, offset: offset, revision: revision)
            guard requestID == id, !Task.isCancelled else { return }
            if let revision {
                guard var current = snapshot, current.revision == revision, current.nextOffset == offset else { return }
                let knownIDs = Set(current.knowledge.map(\.id))
                guard page.knowledge.allSatisfy({ !knownIDs.contains($0.id) }) else { throw MobileCloudError.invalidResponse }
                current.knowledge += page.knowledge
                current.nextOffset = page.nextOffset
                snapshot = current
            } else {
                snapshot = Snapshot(revision: page.revision, workLogs: page.workLogs, knowledge: page.knowledge, nextOffset: page.nextOffset)
            }
        } catch {
            guard requestID == id, !Task.isCancelled else { return }
            if error as? MobileCloudError == .unauthorized { onUnauthorized() }
            else {
                message = memoryError(error)
                if error as? MobileCloudError == .memoryChanged { snapshot = nil }
            }
        }
    }

    private func commit(_ operation: CloudMemoryEdit.Operation, revision: Int) async throws {
        let api = CloudMobileAPI(instance: session.instance)
        do { try await api.editServerMemory(device: session.identity, server: server, edit: .init(revision: revision, operation: operation)) }
        catch MobileCloudError.unauthorized {
            onUnauthorized()
            throw MobileCloudError.unauthorized
        }
        try Task.checkCancellation()
    }

    private func remove(_ edit: EditRequest) async {
        guard !fetching, phase == .active, let operation = edit.delete else { return }
        fetching = true
        let id = UUID()
        requestID = id
        message = nil
        do {
            try await commit(operation, revision: edit.revision)
            guard requestID == id, !Task.isCancelled else { return }
            fetching = false
            await load()
        } catch {
            guard requestID == id, !Task.isCancelled else { return }
            fetching = false
            if error as? MobileCloudError == .memoryChanged { snapshot = nil }
            message = memoryError(error)
        }
    }

    private func clear() {
        requestID = UUID()
        snapshot = nil
        fetching = false
        editing = nil
        deleting = nil
        message = nil
    }

    fileprivate struct EditRequest: Identifiable {
        enum Item {
            case workLog(CloudServerWorkLog?)
            case knowledge(CloudServerKnowledge?)
        }

        let id = UUID()
        let revision: Int
        let item: Item

        var delete: CloudMemoryEdit.Operation? {
            switch item {
            case .workLog(let row?): .deleteWorkLog(id: row.id)
            case .knowledge(let row?): .deleteKnowledge(id: row.id)
            default: nil
            }
        }
    }
}

private struct CloudMemoryEditor: View {
    let request: CloudMemoryView.EditRequest
    let commit: @MainActor (CloudMemoryEdit.Operation, Int) async throws -> Void
    let finished: @MainActor () -> Void

    @Environment(\.dismiss) private var dismiss
    @State private var title = ""
    @State private var summary = ""
    @State private var key = ""
    @State private var value = ""
    @State private var category = CloudServerKnowledge.Category.note
    @State private var allowEmptyCredential = false
    @State private var failure: LocalizedStringResource?
    @State private var stale = false
    @State private var saving: Task<Void, Never>?

    init(request: CloudMemoryView.EditRequest, commit: @escaping @MainActor (CloudMemoryEdit.Operation, Int) async throws -> Void,
         finished: @escaping @MainActor () -> Void) {
        self.request = request
        self.commit = commit
        self.finished = finished
        switch request.item {
        case .workLog(let item):
            _title = State(initialValue: item?.title ?? "")
            _summary = State(initialValue: item?.summary ?? "")
        case .knowledge(let item):
            _key = State(initialValue: item?.key ?? "")
            _value = State(initialValue: item?.value ?? "")
            _category = State(initialValue: item?.isHidden == true ? .credential : (item?.category ?? .note))
        }
    }

    var body: some View {
        NavigationStack {
            Form {
                switch request.item {
                case .workLog:
                    TextField(text: $title) { Text(CloudMemoryText.key("memory.logTitle")) }
                    TextField(text: $summary, axis: .vertical) { Text(CloudMemoryText.key("memory.logSummary")) }
                        .lineLimit(4...10)
                case .knowledge(let current): knowledgeFields(current)
                }
                if let failure { Text(failure).font(.footnote).foregroundStyle(.secondary) }
                if saving != nil { ProgressView() }
            }
            .privacySensitive()
            .navigationTitle(Text(CloudMemoryText.key(header)))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("common.cancel", action: { dismiss() }) }
                ToolbarItem(placement: .confirmationAction) {
                    Button("common.save", action: save).disabled(operation == nil || saving != nil || stale)
                }
            }
            .onDisappear {
                saving?.cancel()
                saving = nil
                value = ""
            }
        }
    }

    @ViewBuilder
    private func knowledgeFields(_ current: CloudServerKnowledge?) -> some View {
        if let current {
            if let key = current.key { Text(verbatim: key).font(.body.monospaced()) }
            else { Text(CloudMemoryText.key("memory.hiddenTitle")) }
        } else {
            TextField(text: $key) { Text(CloudMemoryText.key("memory.knowledgeKey")) }
                .textInputAutocapitalization(.never).autocorrectionDisabled()
        }
        if current?.isHidden != true {
            Picker(selection: $category) {
                ForEach(CloudServerKnowledge.Category.allCases, id: \.self) { category in
                    Text(CloudMemoryText.key("memory.category.\(category.rawValue)")).tag(category)
                }
            } label: { Text(CloudMemoryText.key("memory.category")) }
        }
        if category == .credential {
            SecureField(text: $value) { Text(CloudMemoryText.key("memory.credentialValue")) }
                .autocorrectionDisabled().textInputAutocapitalization(.never)
            if value.isEmpty {
                Toggle(isOn: $allowEmptyCredential) { Text(CloudMemoryText.key("memory.emptyCredential")) }
            }
        } else {
            TextField(text: $value, axis: .vertical) { Text(CloudMemoryText.key("memory.knowledgeValue")) }
                .lineLimit(4...10)
        }
    }

    private var operation: CloudMemoryEdit.Operation? {
        let title = title.trimmingCharacters(in: .whitespacesAndNewlines)
        let summary = summary.trimmingCharacters(in: .whitespacesAndNewlines)
        switch request.item {
        case .workLog(let current):
            guard (1...CloudServerMemoryPage.maximumLogTitle).contains(title.unicodeScalars.count),
                  (1...CloudServerMemoryPage.maximumLogSummary).contains(summary.unicodeScalars.count) else { return nil }
            if let current { return .editWorkLog(id: current.id, title: title, summary: summary) }
            return .createWorkLog(title: title, summary: summary)
        case .knowledge(let current):
            guard value.unicodeScalars.count <= CloudServerMemoryPage.maximumKnowledgeValue,
                  (category == .credential ? (!value.isEmpty || allowEmptyCredential) : !value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty) else { return nil }
            if let current { return .editKnowledge(id: current.id, category: category, value: value) }
            let key = key.trimmingCharacters(in: .whitespacesAndNewlines)
            guard (1...CloudServerMemoryPage.maximumKnowledgeKey).contains(key.unicodeScalars.count) else { return nil }
            return .createKnowledge(category: category, key: key, value: value)
        }
    }

    private var header: String {
        switch request.item {
        case .workLog(nil): "memory.addLog"
        case .workLog: "memory.editLog"
        case .knowledge(nil): "memory.addKnowledge"
        case .knowledge: "memory.editKnowledge"
        }
    }

    private func save() {
        guard let operation, saving == nil else { return }
        failure = nil
        saving = Task { @MainActor in
            defer { saving = nil }
            do {
                try await commit(operation, request.revision)
                if !Task.isCancelled { finished() }
            } catch {
                guard !Task.isCancelled else { return }
                failure = memoryError(error)
                stale = error as? MobileCloudError == .memoryChanged
            }
        }
    }
}

private func memoryError(_ error: Error) -> LocalizedStringResource {
    switch error as? MobileCloudError {
    case .memoryChanged: CloudMemoryText.key("memory.changed")
    case .memoryKeyExists: CloudMemoryText.key("memory.keyExists")
    case .serverChanged, .unavailable: CloudMemoryText.key("memory.unavailable")
    default: CloudMemoryText.key("memory.failed")
    }
}
