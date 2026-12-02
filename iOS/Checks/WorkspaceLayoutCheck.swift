import CloudSSHMobileCore
import Foundation
import SwiftUI

// Separate, offline simulator app. The production app has no fixture launch arguments.
@main
struct WorkspaceLayoutCheck: App {
    var body: some Scene {
        WindowGroup {
            FixtureScreen(arguments: ProcessInfo.processInfo.arguments)
                .tint(Color("AccentColor"))
        }
    }
}

private struct FixtureScreen: View {
    let scenario: String
    @State private var source: WorkspaceSource
    @State private var kind: ServerProtocol
    @State private var readingCredential: Bool

    init(arguments: [String]) {
        let scenario = arguments.first { $0.hasPrefix("--scene=") }.map { String($0.dropFirst(8)) } ?? "local"
        self.scenario = scenario
        _source = State(initialValue: ["ssh", "windows"].contains(scenario) ? .cloud : .local)
        _kind = State(initialValue: scenario == "windows" ? .windows : .ssh)
        _readingCredential = State(initialValue: scenario == "credential")
    }

    var body: some View {
        NavigationStack {
            Group {
                if scenario == "connect" || scenario == "credential" {
                    SSHConnectionSetup(name: "Cloud Cedar", endpoint: "cedar.example.org:22", status: "terminal.idle", login: .none,
                                       waitingForCredential: readingCredential, message: nil, canConnect: true, password: .constant(""),
                                       connect: { readingCredential = true }, cancel: { readingCredential = false })
                } else {
                    ServerWorkspace(source: $source) { selected in
                        switch selected {
                        case .local:
                            LocalServerDirectory(profiles: [Self.local], add: {}, edit: { _ in }, remove: { _ in }) { _ in
                                Text(verbatim: "Local Atlas")
                            }
                        case .cloud:
                            CloudServerDirectory(kind: $kind, servers: [Self.ssh], windows: [Self.windows], busy: false,
                                                 loadedSSH: true, loadedWindows: true, message: nil, hasNextPage: false,
                                                 loadMore: {}, refresh: {}, edit: { _ in }) { _ in Text(verbatim: "Cloud Cedar") }
                        }
                    }
                    .toolbar {
                        ToolbarItem(placement: .topBarLeading) {
                            Menu { Button("profile.clearData", role: .destructive) {} } label: {
                                Label("profile.settings", systemImage: "gearshape")
                            }
                        }
                        ToolbarItem(placement: .topBarTrailing) {
                            if source == .local {
                                Button {} label: { Label("profile.add", systemImage: "plus") }
                            } else {
                                Menu { Button("cloud.accountDetails") {} } label: { Label("cloud.actions", systemImage: "ellipsis.circle") }
                            }
                        }
                    }
                }
            }
            .navigationTitle(scenario == "connect" || scenario == "credential" ? Text("terminal.connectionTitle") : Text(verbatim: "CloudSSH"))
            .navigationBarTitleDisplayMode(.inline)
        }
    }

    private static let local = try! LocalServerProfile(name: "Local Atlas", address: SSHAddress(host: "atlas.example.org", port: "22"),
                                                       username: "fixture", authentication: .none)
    private static let ssh: CloudServer = decode("""
        {"id":1,"name":"Cloud Cedar","host":"cedar.example.org","port":22,"authMethod":"password",
         "tags":["Production","Linux"],"os":"debian","status":"ready","revision":"fixture","editRevision":"fixture"}
        """)
    private static let windows: CloudWindowsServer = decode("""
        {"id":"fixture","name":"Windows Quartz","host":"quartz.example.org","route":"direct","port":3389,
         "revision":1,"fingerprint":null,"tags":["Office"],"hasLogin":false}
        """)

    private static func decode<T: Decodable>(_ text: String) -> T {
        try! JSONDecoder().decode(T.self, from: Data(text.utf8))
    }
}
