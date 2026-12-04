import SwiftUI
import UIKit

@main
struct CloudSSHMobileApp: App {
    @Environment(\.scenePhase) private var scenePhase
    @State private var obscured = false

    var body: some Scene {
        WindowGroup {
            MobileHomeView()
                .background(PrivacyWindowAnchor(obscured: obscured).allowsHitTesting(false))
                .onChange(of: scenePhase, initial: true) { _, phase in
                    obscured = phase != .active
                }
        }
    }
}

private struct PrivacyWindowAnchor: UIViewRepresentable {
    let obscured: Bool

    func makeUIView(context: Context) -> Anchor { Anchor() }
    func updateUIView(_ view: Anchor, context: Context) { view.obscured = obscured }

    final class Anchor: UIView {
        var obscured = false { didSet { refresh() } }
        private var cover: UIWindow?

        override func didMoveToWindow() {
            super.didMoveToWindow()
            refresh()
        }

        private func refresh() {
            guard obscured, let scene = window?.windowScene else {
                cover?.isHidden = true
                if window == nil { cover = nil }
                return
            }
            if cover?.windowScene !== scene {
                cover?.isHidden = true
                let cover = UIWindow(windowScene: scene)
                cover.windowLevel = .alert + 1
                cover.isUserInteractionEnabled = false
                cover.accessibilityElementsHidden = true
                cover.rootViewController = UIHostingController(rootView: LaunchCover(loading: false))
                self.cover = cover
            }
            cover?.isHidden = false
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
