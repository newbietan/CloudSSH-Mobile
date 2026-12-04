import CloudSSHMobileCore
import SwiftUI
import UIKit
import UniformTypeIdentifiers

enum TerminalTarget {
    case local(LocalServerProfile)
    case cloud(CloudServer)

    var name: String {
        switch self {
        case .local(let profile): profile.name
        case .cloud(let server): server.name
        }
    }

    var isCloud: Bool {
        if case .cloud = self { true } else { false }
    }
}

struct WorkspaceSession: Identifiable {
    let id = UUID()
    let target: TerminalTarget
    var name: String

    init(target: TerminalTarget) {
        self.target = target
        self.name = target.name
    }
}

struct SessionStack {
    static let limit = 8
    private(set) var sessions: [WorkspaceSession] = []
    private(set) var selection: WorkspaceSession.ID?
    var showingTerminals = false

    mutating func open(_ target: TerminalTarget) -> Bool {
        guard sessions.count < Self.limit else { return false }
        let session = WorkspaceSession(target: target)
        sessions.append(session)
        select(session.id)
        return true
    }

    mutating func select(_ id: WorkspaceSession.ID) {
        guard sessions.contains(where: { $0.id == id }) else { return }
        selection = id
        showingTerminals = true
    }

    mutating func close(_ id: WorkspaceSession.ID) {
        guard let index = sessions.firstIndex(where: { $0.id == id }) else { return }
        sessions.remove(at: index)
        if selection == id {
            selection = sessions.isEmpty ? nil : sessions[min(index, sessions.count - 1)].id
        }
        if selection == nil { showingTerminals = false }
    }

    mutating func closeOthers(keeping id: WorkspaceSession.ID) {
        guard let remaining = sessions.first(where: { $0.id == id }) else { return }
        sessions = [remaining]
        select(id)
    }

    mutating func closeCloudSessions() {
        for session in sessions.filter({ $0.target.isCloud }) { close(session.id) }
    }

    mutating func rename(_ id: WorkspaceSession.ID, to name: String) {
        let title = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !title.isEmpty, title.utf16.count <= 80,
              let index = sessions.firstIndex(where: { $0.id == id }) else { return }
        sessions[index].name = title
    }
}

extension EnvironmentValues {
    @Entry var terminalWorkspaceActive = true
    @Entry var terminalSessionTitle: String? = nil
    @Entry var terminalSnippets: SnippetLibrary? = nil
    @Entry var terminalShortcutAccount: TerminalShortcutAccountAccess? = nil
}

struct TerminalWorkspace<Destination: View>: View {
    @Environment(\.verticalSizeClass) private var verticalSizeClass
    @Binding var stack: SessionStack
    let open: (TerminalTarget) -> Void
    @ViewBuilder let destination: (TerminalTarget) -> Destination
    @State private var renaming: WorkspaceSession?
    @State private var keeping: WorkspaceSession?
    @State private var name = ""

    var body: some View {
        ZStack {
            ForEach(stack.sessions) { session in
                let active = stack.showingTerminals && stack.selection == session.id
                NavigationStack {
                    destination(session.target)
                        .safeAreaInset(edge: .top, spacing: 0) {
                            if verticalSizeClass != .compact || stack.sessions.count > 1 { tabStrip }
                        }
                        .toolbar {
                            ToolbarItem(placement: .topBarLeading) {
                                Button {
                                    stack.showingTerminals = false
                                } label: {
                                    Label("sessions.servers", systemImage: "server.rack")
                                }
                            }
                            if verticalSizeClass == .compact && stack.sessions.count == 1 {
                                ToolbarItem(placement: .topBarLeading) {
                                    Menu { sessionActions(session) } label: {
                                        Label("sessions.manage", systemImage: "ellipsis")
                                    }
                                }
                            }
                        }
                }
                .environment(\.terminalWorkspaceActive, active)
                .environment(\.terminalSessionTitle, session.name)
                .opacity(active ? 1 : 0)
                .allowsHitTesting(active)
                .accessibilityHidden(!active)
                .zIndex(active ? 1 : 0)
            }
        }
        .alert("sessions.rename", isPresented: Binding(get: { renaming != nil }, set: { if !$0 { renaming = nil } })) {
            TextField("profile.name", text: $name)
            Button("common.save") {
                if let renaming { stack.rename(renaming.id, to: name) }
                renaming = nil
            }
            Button("common.cancel", role: .cancel) { renaming = nil }
        }
        .alert("sessions.closeOthersConfirm", isPresented: Binding(get: { keeping != nil }, set: { if !$0 { keeping = nil } }),
               presenting: keeping) { session in
            Button("sessions.closeOthers", role: .destructive) { stack.closeOthers(keeping: session.id) }
            Button("common.cancel", role: .cancel) {}
        } message: { session in
            Text("sessions.keepSession \(session.name)")
        }
    }

    private var tabStrip: some View {
        HStack(spacing: 0) {
            ScrollViewReader { scroll in
                ScrollView(.horizontal) {
                    HStack(spacing: 2) {
                        ForEach(stack.sessions) { session in
                            let selected = stack.selection == session.id
                            Button { stack.select(session.id) } label: {
                                HStack(spacing: 5) {
                                    Image(systemName: session.target.isCloud ? "cloud" : "terminal")
                                        .font(.caption)
                                    Text(verbatim: session.name)
                                        .font(.subheadline.weight(selected ? .semibold : .medium))
                                        .lineLimit(1)
                                }
                                .foregroundStyle(selected ? Color.primary : Color.secondary)
                                .padding(.horizontal, 8)
                                .frame(maxWidth: 180, minHeight: 44)
                                .contentShape(.rect)
                                .overlay(alignment: .bottom) {
                                    if selected {
                                        Capsule()
                                            .fill(Color.accentColor)
                                            .frame(height: 2)
                                            .padding(.horizontal, 8)
                                            .allowsHitTesting(false)
                                    }
                                }
                            }
                            .buttonStyle(.plain)
                            .accessibilityAddTraits(selected ? .isSelected : [])
                            .contextMenu { sessionActions(session) }
                            .id(session.id)
                        }
                    }
                    .padding(.horizontal, 8)
                }
                .scrollIndicators(.hidden)
                .onChange(of: stack.selection, initial: true) { _, id in
                    if let id { scroll.scrollTo(id, anchor: .center) }
                }
            }
            if let session = stack.sessions.first(where: { $0.id == stack.selection }) {
                Menu { sessionActions(session) } label: {
                    Image(systemName: "ellipsis")
                        .frame(width: 44, height: 44)
                        .accessibilityLabel(Text("sessions.manage"))
                }
            }
        }
        .background(.bar, ignoresSafeAreaEdges: [])
        .overlay(alignment: .bottom) { Divider().allowsHitTesting(false) }
    }

    @ViewBuilder
    private func sessionActions(_ session: WorkspaceSession) -> some View {
        Button("sessions.rename", systemImage: "pencil") {
            name = session.name
            renaming = session
        }
        Button("sessions.clone", systemImage: "plus.square.on.square") { open(session.target) }
        if stack.sessions.count > 1 {
            Button("sessions.closeOthers", systemImage: "xmark.square.on.square", role: .destructive) {
                keeping = session
            }
        }
        Button("sessions.close", systemImage: "xmark", role: .destructive) { stack.close(session.id) }
    }
}

struct TerminalMCPSharingSheet: View {
    @Environment(\.dismiss) private var dismiss
    let context: MobileMCPContext?
    let serverID: Int
    let pending: Bool
    let canStart: Bool
    let message: LocalizedStringKey?
    let start: () -> Void
    let stop: () -> Void
    @State private var copied = false

    var body: some View {
        NavigationStack {
            Form {
                Text("mcp.terminalSharingDetails")
                if let context {
                    Section {
                        Text(context.toolArguments(serverID: serverID))
                            .font(.footnote.monospaced())
                            .textSelection(.enabled)
                        Button(LocalizedStringKey(copied ? "mcp.terminalCopied" : "mcp.terminalCopy"), systemImage: "doc.on.doc") {
                            UIPasteboard.general.setItems(
                                [[UTType.utf8PlainText.identifier: context.toolArguments(serverID: serverID)]],
                                options: [.expirationDate: context.deadline]
                            )
                            copied = true
                        }
                        LabeledContent("mcp.terminalExpires") { Text(context.deadline, style: .time) }
                    }
                }
                if let message { Text(message).foregroundStyle(.secondary) }
                if context != nil || pending {
                    Button("mcp.terminalStop", role: .destructive, action: stop)
                } else {
                    Button("mcp.terminalStart", action: start).disabled(!canStart)
                }
                if pending { CenteredProgress(title: "mcp.terminalStarting") }
            }
            .navigationTitle("mcp.terminalSharing")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("common.close") { dismiss() } }
            }
            .onChange(of: context?.contextID) { _, _ in copied = false }
        }
    }
}

enum TerminalTool: Identifiable {
    case snippets(UUID)
    case transcript(Data)
    case theme
    case clipboard(String)
    case shortcutSettings
    case paste(String, UUID)
    case analyze(String)

    var id: String {
        switch self {
        case .snippets: "snippets"
        case .transcript: "transcript"
        case .theme: "theme"
        case .clipboard: "clipboard"
        case .shortcutSettings: "shortcutSettings"
        case .paste: "paste"
        case .analyze: "analyze"
        }
    }
}

struct TerminalPastePreview: View {
    let text: String
    let destination: String
    let paste: () -> Void

    var body: some View {
        Form {
            Section {
                Text(verbatim: text).monospaced().textSelection(.enabled).privacySensitive()
            } header: {
                Text(verbatim: destination)
            }
            Section {
                Button("shortcuts.pasteSend", systemImage: "doc.on.clipboard", action: paste)
            } footer: {
                Text("shortcuts.pasteNote")
            }
        }
        .navigationTitle("shortcuts.paste")
        .navigationBarTitleDisplayMode(.inline)
    }
}

struct TerminalClipboardPreview: View {
    let text: String
    let copied: () -> Void

    var body: some View {
        Form {
            Section {
                Text(verbatim: text).font(.body.monospaced()).textSelection(.enabled).privacySensitive()
            }
            Section {
                Button("terminal.remoteClipboardCopy", systemImage: "document.on.document") {
                    UIPasteboard.general.setItems([["public.utf8-plain-text": text]], options: [.localOnly: true])
                    copied()
                }
            }
        }
        .navigationTitle("terminal.remoteClipboard")
        .navigationBarTitleDisplayMode(.inline)
    }
}

struct TerminalTranscriptView: View {
    let contents: Data
    @State private var query = ""
    @State private var exporting = false
    @State private var failed = false

    var body: some View {
        ScrollView {
            if filtered.isEmpty {
                ContentUnavailableView.search(text: query)
            } else {
                Text(verbatim: filtered)
                    .font(.body.monospaced())
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding()
                    .privacySensitive()
            }
        }
        .navigationTitle("terminal.transcript")
        .navigationBarTitleDisplayMode(.inline)
        .searchable(text: $query, placement: .navigationBarDrawer(displayMode: .always))
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Button("terminal.exportTranscript", systemImage: "square.and.arrow.up") { exporting = true }
            }
        }
        .fileExporter(isPresented: $exporting, document: TranscriptFile(contents: contents), contentType: .plainText,
                      defaultFilename: "CloudSSH.txt") { result in
            if case .failure = result { failed = true }
        }
        .alert("terminal.exportFailed", isPresented: $failed) { Button("common.ok", role: .cancel) {} }
    }

    private var filtered: String {
        let text = String(decoding: contents, as: UTF8.self)
        guard !query.isEmpty else { return text }
        return text.split(separator: "\n", omittingEmptySubsequences: false)
            .filter { $0.localizedStandardContains(query) }.joined(separator: "\n")
    }
}

private struct TranscriptFile: FileDocument {
    static let readableContentTypes: [UTType] = [.plainText]
    let contents: Data

    init(contents: Data) { self.contents = contents }
    init(configuration: ReadConfiguration) throws {
        guard let data = configuration.file.regularFileContents else { throw CocoaError(.fileReadCorruptFile) }
        contents = data
    }

    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper { FileWrapper(regularFileWithContents: contents) }
}
