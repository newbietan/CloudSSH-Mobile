import CloudSSHMobileCore
import SwiftUI
import UIKit

// Standard controls adopt the system's Liquid Glass. Keep content surfaces opaque.
let workspaceBackground = Color(uiColor: .systemGroupedBackground)

enum WorkspaceSource: Hashable { case local, cloud }

enum ServerProtocol: Hashable {
    case ssh, windows

    var symbol: String { self == .ssh ? "terminal" : "desktopcomputer" }
    var tint: Color { self == .ssh ? .indigo : .blue }
    var title: LocalizedStringKey { self == .ssh ? "cloud.ssh" : "cloud.windows" }
}

struct ServerWorkspace<Content: View>: View {
    @Binding var source: WorkspaceSource
    @ViewBuilder let content: (WorkspaceSource) -> Content

    var body: some View {
        VStack(spacing: 0) {
            Picker("workspace.source", selection: $source) {
                Text("workspace.local").tag(WorkspaceSource.local)
                Text("workspace.cloud").tag(WorkspaceSource.cloud)
            }
            .pickerStyle(.segmented)
            .controlSize(.large)
            .frame(maxWidth: 480, minHeight: 44)
            .padding(.horizontal, 20)
            .padding(.vertical, 4)
            .accessibilityIdentifier("workspace-source")
            content(source)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(workspaceBackground)
    }
}

struct LocalServerDirectory<Destination: View>: View {
    let profiles: [LocalServerProfile]
    let add: () -> Void
    let edit: (LocalServerProfile) -> Void
    let remove: ([UUID]) -> Void
    @ViewBuilder let destination: (LocalServerProfile) -> Destination
    @State private var search = ""

    var body: some View {
        if profiles.isEmpty {
            CenteredPage {
                WorkspaceHeading(title: Text("workspace.localEmpty"), symbol: "server.rack", detail: Text("profile.empty"), tint: .indigo)
                Button(action: add) { CenteredActionLabel(title: "profile.add", symbol: "plus") }
                    .workspaceAction(prominent: true)
            }
        } else {
            let query = search.trimmingCharacters(in: .whitespacesAndNewlines)
            let matches = profiles.filter {
                query.isEmpty || $0.name.localizedStandardContains(query) || $0.address.displayText.localizedStandardContains(query)
            }
            List {
                Section {
                    if matches.isEmpty {
                        ContentUnavailableView.search(text: query).listRowBackground(Color.clear)
                    }
                    ForEach(matches) { profile in
                        NavigationLink {
                            destination(profile)
                        } label: {
                            ServerDirectoryRow(kind: .ssh, name: profile.name, address: profile.address.displayText)
                        }
                        .contextMenu {
                            Button("profile.edit", systemImage: "pencil") { edit(profile) }
                        }
                    }
                    .onDelete { indices in remove(indices.map { matches[$0].id }) }
                } header: {
                    Text("cloud.ssh").accessibilityAddTraits(.isHeader)
                } footer: {
                    Text("workspace.localNote")
                }
            }
            .listStyle(.insetGrouped)
            .contentMargins(.top, 10, for: .scrollContent)
            .workspaceSearch(text: $search, prompt: "workspace.localSearch")
        }
    }
}

struct ServerDirectoryRow: View {
    let kind: ServerProtocol
    let name: String
    let address: String?
    var tags: [String] = []
    var note: LocalizedStringKey?

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            WorkspaceGlyph(symbol: kind.symbol, tint: kind.tint, size: 38)
            VStack(alignment: .leading, spacing: 4) {
                Text(verbatim: name).font(.headline).foregroundStyle(.primary)
                if let address {
                    Text(verbatim: address).font(.footnote.monospaced()).foregroundStyle(.secondary)
                }
                if !tags.isEmpty {
                    Label { Text(verbatim: tags.joined(separator: " · ")) } icon: { Image(systemName: "tag") }
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                if let note {
                    Text(note).font(.caption).foregroundStyle(.secondary)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding(.vertical, 4)
        .frame(minHeight: 46, alignment: .center)
        .accessibilityElement(children: .combine)
    }
}

struct WorkspaceGlyph: View {
    let symbol: String
    var tint: Color = .accentColor
    var size: CGFloat = 56

    var body: some View {
        Image(systemName: symbol)
            .font(.system(size: size * 0.46, weight: .semibold))
            .foregroundStyle(tint)
            .frame(width: size, height: size)
            .background(tint.opacity(0.12), in: RoundedRectangle(cornerRadius: size * 0.29))
            .accessibilityHidden(true)
    }
}

/// Scrolls on short screens and at accessibility text sizes, without making a CTA full-tablet-width.
struct CenteredPage<Content: View>: View {
    @ViewBuilder let content: () -> Content

    var body: some View {
        ScrollView {
            VStack(spacing: 20, content: content)
                .frame(maxWidth: 420)
                .padding(.horizontal, 20)
                .padding(.vertical, 28)
                .frame(maxWidth: .infinity)
        }
        .scrollDismissesKeyboard(.interactively)
        .background(workspaceBackground)
    }
}

struct WorkspaceHeading: View {
    let title: Text
    let symbol: String
    var detail: Text?
    var tint: Color = .accentColor

    var body: some View {
        VStack(spacing: 10) {
            WorkspaceGlyph(symbol: symbol, tint: tint)
            title.font(.title2.weight(.semibold)).accessibilityAddTraits(.isHeader)
            if let detail { detail.font(.subheadline).foregroundStyle(.secondary) }
        }
        .multilineTextAlignment(.center)
        .frame(maxWidth: .infinity)
    }
}

struct CenteredActionLabel: View {
    let title: LocalizedStringKey
    var symbol: String?

    var body: some View {
        Group {
            if let symbol { Label(title, systemImage: symbol).labelStyle(.titleAndIcon) }
            else { Text(title) }
        }
        .font(.headline)
        .multilineTextAlignment(.center)
        .padding(.vertical, 3)
        .frame(maxWidth: .infinity, minHeight: 44, alignment: .center)
        .contentShape(.rect)
    }
}

extension View {
    @ViewBuilder
    func workspaceSearch(text: Binding<String>, prompt: LocalizedStringKey) -> some View {
        if #available(iOS 26.0, *) {
            searchable(text: text, placement: .toolbar, prompt: Text(prompt))
                .searchToolbarBehavior(.minimize)
                .toolbar { DefaultToolbarItem(kind: .search, placement: .topBarTrailing) }
        } else {
            searchable(text: text, placement: .navigationBarDrawer(displayMode: .automatic), prompt: Text(prompt))
        }
    }

    @ViewBuilder
    func workspaceAction(prominent: Bool = false) -> some View {
        if #available(iOS 26.0, *) {
            if prominent { buttonStyle(.glassProminent) }
            else { buttonStyle(.glass) }
        } else {
            if prominent { buttonStyle(.borderedProminent) }
            else { buttonStyle(.bordered) }
        }
    }
}

struct CenteredProgress: View {
    let title: LocalizedStringKey

    var body: some View {
        VStack(spacing: 10) {
            ProgressView().accessibilityHidden(true)
            Text(title).font(.subheadline.weight(.medium)).multilineTextAlignment(.center)
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 8)
    }
}

func displayEndpoint(_ host: String, port: Int?) -> String {
    guard let port else { return host }
    return host.contains(":") && !host.hasPrefix("[") ? "[\(host)]:\(port)" : "\(host):\(port)"
}
