import CloudSSHMobileCore
import SwiftUI

struct TerminalAnalysisView: View {
    @Environment(\.scenePhase) private var phase
    @Binding private var conversation: TerminalAnalysisConversation
    @State private var settings: TerminalAnalysisSettings?
    @State private var question = ""
    @State private var excerpt: String
    @State private var answer = ""
    @State private var request: Task<Void, Never>?
    @State private var showingSettings = false
    @State private var issue: LocalizedStringKey?
    @State private var loaded = false
    @State private var includeHistory = false

    init(excerpt: String, conversation: Binding<TerminalAnalysisConversation>) {
        _conversation = conversation
        // Leave space for replacement of a partial UTF-8 sequence at the boundary.
        _excerpt = State(initialValue: String(decoding: excerpt.utf8.prefix(TerminalAnalysisClient.maximumInputBytes - 3), as: UTF8.self))
    }

    var body: some View {
        Form {
            if let settings {
                let context = conversation.context(for: settings)
                if !conversation.turns.isEmpty { history(context) }
                Section {
                    TextField("analysis.question", text: $question, axis: .vertical)
                        .lineLimit(2...5).privacySensitive()
                    TextEditor(text: $excerpt)
                        .font(.body.monospaced()).frame(minHeight: 100).privacySensitive()
                        .accessibilityLabel(Text("analysis.excerpt"))
                } header: {
                    Text("analysis.excerpt")
                } footer: {
                    Text("analysis.destination \(settings.endpoint.host() ?? settings.endpoint.absoluteString)")
                }
                Section {
                    if request != nil {
                        Button("analysis.stop", systemImage: "stop.circle", action: stop)
                    } else {
                        Button("analysis.send", systemImage: "paperplane", action: send)
                            .disabled(phase != .active || question.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    }
                    if let issue { Text(issue).font(.footnote).foregroundStyle(.secondary) }
                }
                if !answer.isEmpty || conversation.turns.last != nil {
                    Section("analysis.answer") {
                        Text(verbatim: answer.isEmpty ? (conversation.turns.last?.answer ?? "") : answer)
                            .textSelection(.enabled).privacySensitive()
                        if request == nil && !answer.isEmpty {
                            Text("analysis.partialAnswer").font(.footnote).foregroundStyle(.secondary)
                        }
                    }
                }
            } else if loaded {
                Section {
                    if let issue { Text(issue) }
                    Button("analysis.configure", systemImage: "gearshape") { showingSettings = true }
                }
            } else {
                ProgressView()
            }
        }
        .navigationTitle("analysis.title")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            if settings != nil {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("analysis.configure", systemImage: "gearshape") { showingSettings = true }
                        .disabled(request != nil)
                }
            }
        }
        .sheet(isPresented: $showingSettings, onDismiss: load) {
            TerminalAnalysisSettingsView()
        }
        .task { if !loaded { load() } }
        .onChange(of: phase) { _, phase in
            if phase == .background {
                stop()
                excerpt = ""
                question = ""
                answer = ""
                settings = nil
            } else if phase == .active {
                load()
            }
        }
        .onDisappear(perform: stop)
    }

    private func history(_ context: [TerminalAnalysisConversation.Turn]) -> some View {
        Section {
            DisclosureGroup("analysis.history") {
                ForEach(conversation.turns) { turn in
                    VStack(alignment: .leading, spacing: 6) {
                        Text(verbatim: turn.question).font(.subheadline.weight(.semibold))
                        Text(verbatim: turn.answer).font(.subheadline).textSelection(.enabled)
                    }
                    .privacySensitive()
                }
            }
            if !context.isEmpty {
                Toggle("analysis.reuseHistory", isOn: $includeHistory).disabled(request != nil)
                if includeHistory { Text("analysis.reuseCount \(context.count)").font(.footnote).foregroundStyle(.secondary) }
            }
            Button("analysis.clearHistory", systemImage: "trash", role: .destructive) {
                conversation = .init()
                answer = ""
                includeHistory = false
            }
            .disabled(request != nil)
        }
    }

    private func load() {
        do {
            settings = try KeychainTerminalAnalysis().load()
            if let settings { conversation.prepare(for: settings) }
            else { conversation = .init() }
            issue = nil
        } catch {
            settings = nil
            issue = "storage.unavailable"
        }
        loaded = true
    }

    private func send() {
        guard phase == .active, request == nil, let settings else { return }
        answer = ""
        issue = nil
        let prompt = question
        let selected = excerpt
        let previous = includeHistory ? conversation : nil
        request = Task { @MainActor in
            defer { if !Task.isCancelled { request = nil } }
            do {
                try await TerminalAnalysisClient(settings: settings).analyze(question: prompt, excerpt: selected,
                                                                            conversation: previous) { delta in
                    if !Task.isCancelled { answer += delta }
                }
                guard !Task.isCancelled, phase == .active else { return }
                conversation.appendCompleted(question: prompt, answer: answer, settings: settings)
                answer = ""
                if question == prompt { question = "" }
                if excerpt == selected { excerpt = "" }
            } catch TerminalAnalysisError.invalidConfiguration {
                if !Task.isCancelled { issue = "analysis.inputLimit" }
            } catch {
                if !Task.isCancelled { issue = "analysis.requestFailed" }
            }
        }
    }

    private func stop() {
        request?.cancel()
        request = nil
    }
}

struct TerminalAnalysisSettingsView: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var phase
    @State private var saved: TerminalAnalysisSettings?
    @State private var endpoint = ""
    @State private var model = ""
    @State private var token = ""
    @State private var models: [String]?
    @State private var loadingModels: Task<Void, Never>?
    @State private var choosingModel = false
    @State private var issue: LocalizedStringKey?
    @State private var loaded = false
    @State private var removing = false

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField("analysis.endpoint", text: provider, prompt: Text(verbatim: "https://provider.example/v1"))
                        .keyboardType(.URL).textInputAutocapitalization(.never).autocorrectionDisabled()
                        .accessibilityLabel(Text("analysis.endpoint"))
                    TextField("analysis.model", text: $model)
                        .textInputAutocapitalization(.never).autocorrectionDisabled()
                        .accessibilityLabel(Text("analysis.model"))
                    SecureField("analysis.apiKey", text: credential)
                        .textInputAutocapitalization(.never).autocorrectionDisabled().privacySensitive()
                        .accessibilityLabel(Text("analysis.apiKey"))
                } footer: {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("analysis.keyNote")
                        if let saved, let destination = try? TerminalAnalysisSettings.responsesEndpoint(endpoint),
                           destination != saved.endpoint, token.isEmpty {
                            Text("analysis.providerChanged")
                        }
                    }
                }
                Section {
                    if loadingModels != nil {
                        ProgressView("analysis.loadingModels")
                        Button("analysis.cancelLoadingModels", systemImage: "xmark", action: clearModelList)
                    } else {
                        Button("analysis.loadModels", systemImage: "list.bullet", action: loadModels)
                            .disabled(phase != .active)
                    }
                    if let models {
                        if models.isEmpty {
                            Text("analysis.noModels").foregroundStyle(.secondary)
                        } else {
                            Button("analysis.chooseModel", systemImage: "magnifyingglass") { choosingModel = true }
                        }
                    }
                }
                if saved != nil {
                    Button("analysis.clearSettings", role: .destructive) { removing = true }
                }
                if let issue { Text(issue).foregroundStyle(.secondary) }
            }
            .navigationTitle("analysis.configure")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("common.cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) { Button("common.save", action: save).disabled(phase != .active) }
            }
            .confirmationDialog("analysis.clearSettings", isPresented: $removing, titleVisibility: .visible) {
                Button("analysis.clearSettings", role: .destructive) {
                    do { try KeychainTerminalAnalysis().remove(); dismiss() }
                    catch { issue = "storage.saveFailed" }
                }
            }
            .sheet(isPresented: $choosingModel) {
                TerminalModelPicker(models: models ?? [], selection: $model)
            }
        }
        .task {
            guard !loaded else { return }
            loaded = true
            do {
                saved = try KeychainTerminalAnalysis().load()
                endpoint = saved?.endpoint.absoluteString ?? ""
                model = saved?.model ?? ""
            } catch { issue = "storage.unavailable" }
        }
        .onChange(of: phase) { _, phase in if phase == .background { discardDraftSecrets() } }
        .onDisappear(perform: discardDraftSecrets)
    }

    private var provider: Binding<String> {
        Binding { endpoint } set: { value in
            let previous = try? TerminalAnalysisSettings.responsesEndpoint(endpoint)
            endpoint = value
            if previous != (try? TerminalAnalysisSettings.responsesEndpoint(value)) {
                discardDraftSecrets()
            }
        }
    }

    private var credential: Binding<String> {
        Binding { token } set: { value in
            guard value != token else { return }
            token = value
            clearModelList()
        }
    }

    private func draft(model id: String) throws -> TerminalAnalysisSettings {
        if let saved { return try saved.replacing(endpoint: endpoint, model: id, key: token) }
        return try TerminalAnalysisSettings(endpoint: endpoint, model: id, key: token)
    }

    private func save() {
        guard phase == .active else { return }
        do {
            try KeychainTerminalAnalysis().save(draft(model: model))
            discardDraftSecrets()
            dismiss()
        } catch TerminalAnalysisError.invalidConfiguration {
            issue = "analysis.invalidSettings"
        } catch {
            issue = "storage.saveFailed"
        }
    }

    private func loadModels() {
        guard phase == .active, loadingModels == nil else { return }
        guard let settings = try? draft(model: "model") else { issue = "analysis.invalidModelLookup"; return }
        clearModelList()
        loadingModels = Task { @MainActor in
            defer { if !Task.isCancelled { loadingModels = nil } }
            do {
                try Task.checkCancellation()
                let response = try await TerminalAnalysisClient(settings: settings).models()
                if !Task.isCancelled { models = response }
            } catch {
                if !Task.isCancelled { issue = "analysis.modelLoadFailed" }
            }
        }
    }

    private func discardDraftSecrets() {
        token = ""
        clearModelList()
    }

    private func clearModelList() {
        loadingModels?.cancel()
        loadingModels = nil
        models = nil
        choosingModel = false
        issue = nil
    }
}

private struct TerminalModelPicker: View {
    @Environment(\.dismiss) private var dismiss
    let models: [String]
    @Binding var selection: String
    @State private var search = ""

    var body: some View {
        let query = search.trimmingCharacters(in: .whitespacesAndNewlines)
        let matches = query.isEmpty ? models : models.filter { $0.localizedStandardContains(query) }
        NavigationStack {
            List {
                ForEach(matches, id: \.self) { id in
                    Button {
                        selection = id
                        dismiss()
                    } label: {
                        HStack {
                            Text(verbatim: id).foregroundStyle(.primary)
                            Spacer()
                            if id == selection { Image(systemName: "checkmark").accessibilityHidden(true) }
                        }
                    }
                    .accessibilityAddTraits(id == selection ? .isSelected : [])
                }
            }
            .overlay { if matches.isEmpty { ContentUnavailableView.search(text: query) } }
            .navigationTitle("analysis.chooseModel")
            .navigationBarTitleDisplayMode(.inline)
            .searchable(text: $search, placement: .navigationBarDrawer(displayMode: .always), prompt: "analysis.searchModels")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("common.cancel") { dismiss() } }
            }
        }
    }
}
