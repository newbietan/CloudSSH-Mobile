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
    @State private var tabs: SessionStack

    init(arguments: [String]) {
        let scenario = arguments.first { $0.hasPrefix("--scene=") }.map { String($0.dropFirst(8)) } ?? "local"
        self.scenario = scenario
        let showsWindows = ["windows", "windows-recent"].contains(scenario)
        _source = State(initialValue: showsWindows || ["ssh", "ssh-trust"].contains(scenario) ? .cloud : .local)
        _kind = State(initialValue: showsWindows ? .windows : .ssh)
        _readingCredential = State(initialValue: scenario == "credential")
        var stack = SessionStack()
        if scenario == "sessions" {
            precondition(stack.open(.local(Self.local)))
            let localID = stack.selection!
            precondition(stack.open(.cloud(Self.ssh)))
            let cloudID = stack.selection!
            stack.rename(cloudID, to: "Cloud Cedar")
            stack.select(localID)
            precondition(stack.open(.local(Self.local)))
            stack.close(stack.selection!)
            precondition(stack.selection == cloudID)
            precondition(stack.sessions.count == 2)

            var remaining = stack
            remaining.closeOthers(keeping: localID)
            precondition(remaining.sessions.map(\.id) == [localID] && remaining.selection == localID && remaining.showingTerminals)
            remaining.closeOthers(keeping: cloudID)
            precondition(remaining.sessions.map(\.id) == [localID] && remaining.selection == localID)
        }
        _tabs = State(initialValue: stack)
    }

    var body: some View {
        if scenario == "sessions" {
            TerminalWorkspace(stack: $tabs, open: { _ in }) { target in
                Text(verbatim: target.isCloud ? "Cedar terminal active" : "Atlas terminal background")
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .background(Color(uiColor: .systemBackground))
                    .navigationTitle("Sessions")
                    .navigationBarTitleDisplayMode(.inline)
            }
        } else if scenario == "windows-edit" {
            CloudWindowsProfileEditor(mode: .edit(Self.windowsDetails.server), load: { _ in Self.windowsDetails },
                                      save: { _, _ in })
        } else if scenario == "ssh-tunnel-edit" {
            CloudSSHProfileEditor(mode: .edit(Self.tunnelServer), load: { _ in Self.tunnelDetails },
                                  save: { _, _ in }, canManageRoutes: true)
        } else if scenario == "ssh-ca-edit" {
            CloudSSHProfileEditor(mode: .edit(Self.certificateServer), load: { _ in Self.certificateDetails },
                                  save: { _, _ in }, canManageRoutes: true, canManageSSHCA: true)
        } else if scenario == "ssh-status" {
            VStack(spacing: 0) {
                SSHSessionStatus(usesCloudflareTunnel: true, usesJump: false, status: "terminal.ready", roundTrip: 24)
                Spacer()
            }
        } else if scenario == "ssh-disconnected" {
            CenteredPage {
                SSHDisconnectedPanel(status: "terminal.disconnected", waiting: false, canAct: true,
                                     reconnect: {}, settings: {}, cancel: {})
            }
        } else if ["mcp-consent", "mcp-sharing"].contains(scenario) {
            TerminalMCPSharingSheet(context: scenario == "mcp-sharing" ? Self.context : nil, serverID: 1,
                                    pending: false, canStart: true, message: nil, start: {}, stop: {})
        } else {
            directory
        }
    }

    private static let context: MobileMCPContext = decode("""
        {"contextID":"mobile:1c44c91c-5af5-45e4-a97e-ed11e84438be","expiresAt":1796268000000}
        """)

    private var directory: some View {
        NavigationStack {
            Group {
                if ["connect", "credential", "interactive", "two-step"].contains(scenario) {
                    SSHConnectionSetup(name: "Cloud Cedar", endpoint: "cedar.example.org:22", status: "terminal.idle", login: .none,
                                       waitingForCredential: readingCredential, message: nil, canConnect: true, password: .constant(""),
                                       connect: { readingCredential = true }, cancel: { readingCredential = false },
                                       authenticationMethod: scenario == "two-step" ? .publicKey : nil,
                                       authenticationChoice: scenario == "two-step" ? .constant(.credentialFirst) : nil,
                                       usesKeyboardInteractive: scenario == "interactive")
                } else {
                    ServerWorkspace(source: $source) { selected in
                        switch selected {
                        case .local:
                            LocalServerDirectory(profiles: [Self.local], add: {}, edit: { _ in }, remove: { _ in }, connect: { _ in })
                        case .cloud:
                            CloudServerDirectory(kind: $kind, servers: [scenario == "ssh-trust" ? Self.unverifiedJump : Self.ssh],
                                                 windows: scenario == "windows-recent" ? [Self.olderWindows, Self.windows] : [Self.windows],
                                                 busy: false,
                                                 loadedSSH: true, loadedWindows: true, message: nil, hasNextPage: false,
                                                 loadMore: {}, refresh: {}, edit: { _ in }, ordersByRecent: scenario == "windows-recent",
                                                 verify: { _ in }, connect: { _ in })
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
            .navigationTitle(["connect", "credential", "interactive", "two-step"].contains(scenario) ? Text("terminal.connectionTitle") : Text(verbatim: "CloudSSH"))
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
         "revision":1,"fingerprint":null,"tags":["Office"],"hasLogin":false,"lastConnectedAtMS":1750000000000}
        """)
    private static let olderWindows: CloudWindowsServer = decode("""
        {"id":"older","name":"Windows Amber","host":"amber.example.org","route":"direct","port":3389,
         "revision":1,"fingerprint":null,"tags":["Office"],"hasLogin":false,"lastConnectedAtMS":1740000000000}
        """)

    private static let unverifiedJump: CloudServer = decode("""
        {"id":3,"name":"Private Cedar","host":"cedar.example.org","port":22,"authMethod":"password",
         "tags":[],"status":"unsupported","routeStatus":"host_unverified","revision":"fixture","editRevision":"fixture",
         "jumpServerID":2,"hostProbe":true}
        """)

    private static let windowsDetails: CloudWindowsProfileDetails = decode("""
        {"server":{"id":"2a0ed2a8-223e-45eb-8c3f-4490358ef13d","name":"Windows Quartz",
           "host":"quartz.example.org","route":"direct","port":3389,"revision":1,
           "fingerprint":null,"tags":["Office"],"hasLogin":true},
         "username":"desktop-operator","domain":""}
        """)

    private static let tunnelServer: CloudServer = decode("""
        {"id":4,"name":"Tunnel Juniper","host":"edge.example.org","port":22,
         "authMethod":"password","tags":["Test"],"status":"unsupported","revision":"test","editRevision":"test",
         "profileRevision":1,"profileEditable":false,"profileRouteEditable":true}
        """)

    private static let tunnelDetails: CloudSSHProfileDetails = decode("""
        {"id":4,"name":"Tunnel Juniper","host":"edge.example.org","port":22,"username":"operator",
         "tags":["Test"],"authMethod":"password","profileRevision":1,"transport":"tunnel",
         "tunnelHost":"edge.example.org","hasAccessSecret":true}
        """)

    private static let certificateServer: CloudServer = decode("""
        {"id":5,"name":"Certificate Maple","host":"maple.example.org","port":22,
         "authMethod":"cloudflare-ca","tags":["Test"],"status":"unsupported","sshCaStatus":"ready",
         "revision":"test","editRevision":"test","profileRevision":1,"profileSSHCAEditable":true}
        """)

    private static let certificateDetails: CloudSSHProfileDetails = decode("""
        {"id":5,"name":"Certificate Maple","host":"maple.example.org","port":22,"username":"operator",
         "tags":["Test"],"authMethod":"cloudflare-ca","profileRevision":1,"transport":"direct"}
        """)

    private static func decode<T: Decodable>(_ text: String) -> T {
        try! JSONDecoder().decode(T.self, from: Data(text.utf8))
    }
}
