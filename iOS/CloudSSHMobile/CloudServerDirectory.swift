import CloudSSHMobileCore
import SwiftUI

struct CloudServerDirectory<Destination: View>: View {
    @Binding var kind: ServerProtocol
    let servers: [CloudServer]
    let windows: [CloudWindowsServer]
    let busy: Bool
    let loadedSSH: Bool
    let loadedWindows: Bool
    let message: LocalizedStringKey?
    let hasNextPage: Bool
    let loadMore: () -> Void
    let refresh: @MainActor () async -> Void
    let edit: (CloudServer) -> Void
    @ViewBuilder let destination: (CloudServer) -> Destination
    @State private var search = ""
    @ScaledMetric(relativeTo: .subheadline) private var pickerWidth = 172.0

    var body: some View {
        let query = search.trimmingCharacters(in: .whitespacesAndNewlines)
        let loaded = kind == .ssh ? loadedSSH : loadedWindows
        VStack(spacing: 0) {
            directoryHeader

            List {
                if let message {
                    Section { Text(message).multilineTextAlignment(.center).frame(maxWidth: .infinity) }
                }
                if !loaded && busy {
                    CenteredProgress(title: "cloud.loadingDirectory").listRowBackground(Color.clear)
                } else if loaded {
                    Section {
                        switch kind {
                        case .ssh: sshRows(query)
                        case .windows: windowsRows(query)
                        }
                    } footer: {
                        if kind == .windows { Text("cloud.windowsPreview") }
                    }
                }
            }
            .listStyle(.insetGrouped)
            .contentMargins(.top, 10, for: .scrollContent)
            .workspaceSearch(text: $search, prompt: "cloud.search")
            .refreshable { await refresh() }
        }
    }

    private var directoryHeader: some View {
        let title = Text(kind.title).font(.headline).accessibilityAddTraits(.isHeader)
        let selector = Picker("workspace.protocol", selection: $kind) {
            Text(verbatim: "SSH").tag(ServerProtocol.ssh)
            Text(verbatim: "Windows").tag(ServerProtocol.windows)
        }
        .pickerStyle(.segmented)
        .frame(minHeight: 44)
        .accessibilityIdentifier("workspace-protocol")

        return ViewThatFits(in: .horizontal) {
            HStack(spacing: 12) {
                title.fixedSize(horizontal: true, vertical: false)
                Spacer(minLength: 0)
                selector.frame(width: pickerWidth)
            }
            VStack(alignment: .leading, spacing: 4) { title; selector }
        }
        .padding(.horizontal, 20)
        .padding(.top, 6)
    }

    @ViewBuilder
    private func sshRows(_ query: String) -> some View {
        let rows = servers.filter { matches(query, name: $0.name, host: $0.host, tags: $0.tags) }
        if rows.isEmpty { empty(query, title: "cloud.empty", symbol: ServerProtocol.ssh.symbol) }
        ForEach(rows) { row in
            Group {
                if row.status == .ready {
                    NavigationLink {
                        destination(row)
                    } label: { sshRow(row) }.disabled(busy)
                } else { sshRow(row) }
            }
            .contextMenu {
                Button("cloud.editServer", systemImage: "pencil") { edit(row) }.disabled(busy)
            }
        }
        if hasNextPage {
            Button(action: loadMore) {
                if busy { CenteredProgress(title: "cloud.loadingDirectory") }
                else { CenteredActionLabel(title: "cloud.more") }
            }
            .buttonStyle(.borderless)
            .disabled(busy)
        }
    }

    @ViewBuilder
    private func windowsRows(_ query: String) -> some View {
        let rows = windows.filter { matches(query, name: $0.name, host: $0.host, tags: $0.tags) }
        if rows.isEmpty { empty(query, title: "cloud.emptyWindows", symbol: ServerProtocol.windows.symbol) }
        ForEach(rows) { row in
            ServerDirectoryRow(kind: .windows, name: row.name,
                               address: row.route == .connector ? nil : displayEndpoint(row.host, port: row.port), tags: row.tags)
        }
    }

    @ViewBuilder
    private func empty(_ query: String, title: LocalizedStringKey, symbol: String) -> some View {
        if query.isEmpty {
            ContentUnavailableView(title, systemImage: symbol, description: Text("cloud.manageServersNote"))
                .listRowBackground(Color.clear)
        } else {
            ContentUnavailableView.search(text: query).listRowBackground(Color.clear)
        }
    }

    private func sshRow(_ row: CloudServer) -> some View {
        let note: LocalizedStringKey? = switch row.status {
        case .ready: nil
        case .hostUnverified: "cloud.hostUnverified"
        case .unsupported: "cloud.unsupported"
        }
        return ServerDirectoryRow(kind: .ssh, name: row.name, address: displayEndpoint(row.host, port: row.port), tags: row.tags, note: note)
    }

    private func matches(_ query: String, name: String, host: String, tags: [String]) -> Bool {
        query.isEmpty || name.localizedStandardContains(query) || host.localizedStandardContains(query)
            || tags.contains(where: { $0.localizedStandardContains(query) })
    }
}
