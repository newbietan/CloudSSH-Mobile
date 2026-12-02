import SwiftUI

@main
struct CloudSSHMobileApp: App {
    @Environment(\.scenePhase) private var scenePhase
    @State private var obscured = false

    var body: some Scene {
        WindowGroup {
            MobileHomeView()
                .overlay {
                    if obscured {
                        LaunchCover(loading: false)
                    }
                }
                .onChange(of: scenePhase) { _, phase in
                    obscured = phase != .active
                }
        }
    }
}

/// Matches the bundled static launch screen. The wordless privacy cover never reveals device data.
struct LaunchCover: View {
    let loading: Bool
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var showCaption = false

    var body: some View {
        ZStack {
            Color("CloudLaunchBackground")
            Image("CloudLaunchMark")
                .resizable()
                .frame(width: 80, height: 80)
            if loading {
                Text("launch.loadingLocalProfiles")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .padding(.horizontal, 24)
                    .offset(y: 65)
                    .opacity(showCaption ? 1 : 0)
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .ignoresSafeArea()
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(Text("launch.loadingLocalProfiles"))
        .accessibilityIdentifier("startup-cover")
        .accessibilityHidden(!loading)
        .onAppear {
            if loading { withAnimation(reduceMotion ? nil : .easeOut(duration: 0.22)) { showCaption = true } }
        }
    }
}
