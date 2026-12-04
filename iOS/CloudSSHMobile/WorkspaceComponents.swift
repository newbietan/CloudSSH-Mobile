import CloudSSHMobileCore
import SwiftUI
import UIKit

// Standard controls adopt the system's Liquid Glass. Keep content surfaces opaque.
let workspaceBackground = Color(uiColor: .systemGroupedBackground)
let serverAddressPrivacyKey = "cloudssh.servers.hideAddresses"
let localServerSortKey = "cloudssh.servers.sort"

enum WorkspaceSource: Hashable { case local, cloud }

enum ServerProtocol: Hashable {
    case ssh, windows

    var symbol: String { self == .ssh ? "terminal" : "desktopcomputer" }
    var tint: Color { self == .ssh ? .indigo : .blue }
    var title: LocalizedStringKey { self == .ssh ? "cloud.ssh" : "cloud.windows" }
}

struct ServerProtocolHeader: View {
    @Binding var kind: ServerProtocol
    @ScaledMetric(relativeTo: .subheadline) private var pickerWidth = 172.0

    var body: some View {
        let title = Text(kind == .windows ? "rdp.directoryPreview" : kind.title)
            .font(.headline).accessibilityAddTraits(.isHeader)
        let selector = Picker("workspace.protocol", selection: $kind) {
            Text(verbatim: "SSH").tag(ServerProtocol.ssh)
            Text(verbatim: "Win").accessibilityLabel(Text("rdp.directoryPreview")).tag(ServerProtocol.windows)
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

protocol LocalDirectoryProfile: Identifiable where ID == UUID {
    var name: String { get }
    var address: SSHAddress { get }
    var tags: [String] { get }
}

extension LocalServerProfile: LocalDirectoryProfile {}
extension LocalDesktopProfile: LocalDirectoryProfile {}

struct LocalServerDirectory<Profile: LocalDirectoryProfile>: View {
    let profiles: [Profile]
    var kind: ServerProtocol = .ssh
    let add: () -> Void
    let edit: (Profile) -> Void
    var remove: (([UUID]) -> Void)? = nil
    var requestRemoval: ((Profile) -> Void)? = nil
    var duplicate: ((Profile) -> Void)? = nil
    var lastConnected: (UUID) -> Date? = { _ in nil }
    var operatingSystem: (Profile) -> ServerOperatingSystem? = { _ in nil }
    let connect: (Profile) -> Void
    @State private var search = ""
    @AppStorage(localServerSortKey) private var sorting = Sort.name

    private enum Sort: String { case name, recent }

    var body: some View {
        if profiles.isEmpty {
            CenteredPage {
                WorkspaceHeading(title: Text(kind == .ssh ? "workspace.localEmpty" : "cloud.emptyWindows"),
                                 symbol: kind == .ssh ? "server.rack" : kind.symbol,
                                 detail: kind == .ssh ? Text("profile.empty") : nil, tint: kind.tint)
                Button(action: add) { CenteredActionLabel(title: kind == .ssh ? "profile.add" : "rdp.add", symbol: "plus") }
                    .workspaceAction(prominent: true)
            }
        } else {
            let query = search.trimmingCharacters(in: .whitespacesAndNewlines)
            let matches = profiles.filter {
                query.isEmpty || $0.name.localizedStandardContains(query) || $0.address.displayText.localizedStandardContains(query)
                    || $0.tags.contains(where: { $0.localizedStandardContains(query) })
            }
            .sorted {
                if sorting == .recent, lastConnected($0.id) != lastConnected($1.id) {
                    return (lastConnected($0.id) ?? .distantPast) > (lastConnected($1.id) ?? .distantPast)
                }
                return $0.name.localizedStandardCompare($1.name) == .orderedAscending
            }
            List {
                Section {
                    if matches.isEmpty {
                        ContentUnavailableView.search(text: query).listRowBackground(Color.clear)
                    }
                    ForEach(matches) { profile in
                        Button { connect(profile) } label: {
                            HStack {
                                ServerDirectoryRow(kind: kind, name: profile.name, address: profile.address.displayText,
                                                   tags: profile.tags, lastConnected: lastConnected(profile.id),
                                                   operatingSystem: operatingSystem(profile))
                                Image(systemName: "chevron.right").font(.caption.weight(.semibold)).foregroundStyle(.tertiary)
                            }
                        }
                        .buttonStyle(.plain)
                        .contextMenu {
                            Button("profile.edit", systemImage: "pencil") { edit(profile) }
                            if let duplicate {
                                Button("profile.duplicate", systemImage: "plus.square.on.square") { duplicate(profile) }
                            }
                            if let requestRemoval {
                                Button("common.delete", systemImage: "trash", role: .destructive) { requestRemoval(profile) }
                            }
                        }
                    }
                    .onDelete(perform: remove.map { removeProfiles in
                        { offsets in
                            let ids = offsets.map { matches[$0].id }
                            removeProfiles(ids)
                        }
                    })
                } header: {
                    HStack {
                        Spacer()
                        Menu {
                            Picker("profile.sort", selection: $sorting) {
                                Text("profile.name").tag(Sort.name)
                                Text("profile.sortRecent").tag(Sort.recent)
                            }
                        } label: { Label("profile.sort", systemImage: "arrow.up.arrow.down") }
                            .textCase(nil)
                    }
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
    var lastConnected: Date? = nil
    var operatingSystem: ServerOperatingSystem? = nil
    @Environment(\.locale) private var locale
    @AppStorage(serverAddressPrivacyKey) private var hideAddresses = false

    var body: some View {
        HStack(alignment: .top, spacing: 8) {
            if let system = kind == .windows ? .windows : operatingSystem {
                Image("ServerOS-" + system.iconName)
                    .renderingMode(.original)
                    .resizable()
                    .scaledToFit()
                    .frame(width: 22, height: 22)
                    .frame(width: 32, height: 32)
                    .background(.background, in: .rect(cornerRadius: 8))
                    .accessibilityHidden(true)
            } else {
                WorkspaceGlyph(symbol: kind.symbol, tint: kind.tint, size: 32)
            }
            VStack(alignment: .leading, spacing: 3) {
                Text(verbatim: name).font(.headline).foregroundStyle(.primary)
                if let address, !hideAddresses {
                    Text(verbatim: address).font(.footnote.monospaced()).foregroundStyle(.secondary)
                }
                if !tags.isEmpty {
                    metadata(Text(verbatim: tags.joined(separator: " · ")), symbol: "tag")
                }
                if let note {
                    Text(note).font(.caption).foregroundStyle(.secondary)
                }
                if let lastConnected {
                    let timestamp = lastConnected.formatted(.dateTime.year().month().day().hour().minute().locale(locale))
                    metadata(Text("profile.lastConnected \(timestamp)"), symbol: "clock")
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding(.vertical, 2)
        .frame(minHeight: 44, alignment: .center)
        .accessibilityElement(children: .combine)
    }

    private func metadata(_ text: Text, symbol: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 4) {
            Image(systemName: symbol)
                .imageScale(.small)
                .accessibilityHidden(true)
            text
        }
        .font(.caption)
        .foregroundStyle(.secondary)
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
