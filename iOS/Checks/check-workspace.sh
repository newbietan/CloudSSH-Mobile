#!/usr/bin/env bash
set -euo pipefail

# Renders the production views with offline fixtures, never with saved or real remote data.
root="$(cd "$(dirname "$0")/../.." && pwd)"
src="$root/iOS/CloudSSHMobile"
products="${1:-$root/DerivedData/Build/Products/Debug-iphonesimulator}"
type="${CLOUDSSH_CHECK_DEVICE_TYPE:-com.apple.CoreSimulator.SimDeviceType.iPhone-17e}"
version="$(xcrun --sdk iphonesimulator --show-sdk-version)"
runtime="${CLOUDSSH_CHECK_RUNTIME:-com.apple.CoreSimulator.SimRuntime.iOS-${version//./-}}"
fixture='org.cloudssh.mobile.workspace-check'
scratch="$(mktemp -d /tmp/cloudssh-workspace.XXXXXX)"
shots="${CLOUDSSH_WORKSPACE_SCREENSHOTS:-$scratch/screenshots}"
simulator=''
cleanup() {
    if [[ -n "$simulator" ]]; then
        xcrun simctl shutdown "$simulator" >/dev/null 2>&1 || true
        xcrun simctl delete "$simulator" >/dev/null 2>&1 || true
    fi
    rm -rf "$scratch"
}
trap cleanup EXIT

mkdir -p "$shots" "$scratch/Workspace.app"
app="$scratch/Workspace.app"
xcrun --sdk iphonesimulator swiftc -parse-as-library -target arm64-apple-ios17.0-simulator \
    -sdk "$(xcrun --sdk iphonesimulator --show-sdk-path)" -I "$products" \
    "$root/iOS/Checks/WorkspaceLayoutCheck.swift" "$src/WorkspaceComponents.swift" "$src/CloudServerDirectory.swift" \
    "$src/SSHConnectionSetup.swift" "$src/CloudWindowsProfileView.swift" "$src/TerminalWorkspace.swift" "$src/SnippetLibraryView.swift" \
    "$src/TerminalThemeView.swift" "$src/TerminalShortcutView.swift" "$products/CloudSSHMobileCore.o" -o "$app/Workspace"
ditto "$products/CloudSSHMobile.app/Assets.car" "$app/Assets.car"
for locale in en zh-Hans zh-Hant; do
    mkdir "$app/$locale.lproj"
    cp "$products/CloudSSHMobile.app/$locale.lproj/Localizable.strings" "$app/$locale.lproj/"
done
plutil -create xml1 "$app/Info.plist"
plutil -insert CFBundleIdentifier -string "$fixture" "$app/Info.plist"
plutil -insert CFBundleExecutable -string Workspace "$app/Info.plist"
plutil -insert CFBundlePackageType -string APPL "$app/Info.plist"
plutil -insert CFBundleName -string WorkspaceCheck "$app/Info.plist"
plutil -insert CFBundleDevelopmentRegion -string en "$app/Info.plist"
plutil -insert CFBundleVersion -string 1 "$app/Info.plist"
plutil -insert CFBundleSupportedPlatforms -json '["iPhoneSimulator"]' "$app/Info.plist"
plutil -insert UILaunchScreen -json '{}' "$app/Info.plist"
plutil -insert UIApplicationSceneManifest -json '{"UIApplicationSupportsMultipleScenes":false}' "$app/Info.plist"
codesign --force --sign - "$app" >/dev/null 2>&1

simulator="$(xcrun simctl create 'CloudSSH Workspace Check' "$type" "$runtime")"
xcrun simctl boot "$simulator"
xcrun simctl bootstatus "$simulator" -b >"$scratch/boot.log" 2>&1 || { tail -18 "$scratch/boot.log" >&2; exit 1; }
xcrun simctl install "$simulator" "$app"
xcrun simctl ui "$simulator" appearance light
xcrun simctl ui "$simulator" content_size large
capture() {
    local scene="$1" file="$2" lang="$3"
    xcrun simctl launch --terminate-running-process "$simulator" "$fixture" "--scene=$scene" -AppleLanguages "($lang)" >/dev/null
    # Allow the first rendered frame and system transitions to settle. Not a timing assertion.
    sleep 2
    xcrun simctl io "$simulator" screenshot "$shots/$file.png" >/dev/null 2>&1
}
for scene in local ssh ssh-trust windows windows-recent connect interactive two-step ssh-tunnel-edit ssh-ca-edit ssh-status ssh-disconnected mcp-consent mcp-sharing windows-edit sessions; do capture "$scene" "$scene" en; done
xcrun simctl ui "$simulator" appearance dark
capture credential credential-dark zh-Hans
xcrun simctl ui "$simulator" content_size accessibility-medium
capture credential credential-large en
xcrun --sdk macosx swift "$root/iOS/Checks/CheckWorkspaceScreenshots.swift" "$shots"
if [[ -n "${CLOUDSSH_WORKSPACE_SCREENSHOTS:-}" ]]; then printf 'Simulator screenshots: %s\n' "$shots"; fi
