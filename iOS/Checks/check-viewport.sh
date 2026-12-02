#!/usr/bin/env bash
set -euo pipefail

# Uses an existing arm64 simulator build. Creates and deletes only its own test simulator.
root="$(cd "$(dirname "$0")/../.." && pwd)"
products="${1:-$root/DerivedData/Build/Products/Debug-iphonesimulator}"
type="${CLOUDSSH_CHECK_DEVICE_TYPE:-com.apple.CoreSimulator.SimDeviceType.iPhone-17e}"
version="$(xcrun --sdk iphonesimulator --show-sdk-version)"
runtime="${CLOUDSSH_CHECK_RUNTIME:-com.apple.CoreSimulator.SimRuntime.iOS-${version//./-}}"
actual="org.cloudssh.mobile.development"
fixture="org.cloudssh.mobile.viewport-check"

scratch="$(mktemp -d /tmp/cloudssh-ios-viewport.XXXXXX)"
simulator=''
cleanup() {
  if [[ -n "$simulator" ]]; then
    xcrun simctl shutdown "$simulator" >/dev/null 2>&1 || true
    xcrun simctl delete "$simulator" >/dev/null 2>&1 || true
  fi
  rm -rf "$scratch"
}
trap cleanup EXIT

for item in CloudSSHMobileCore.o SwiftTerm.o CloudSSHMobile.app; do
  if [[ ! -e "$products/$item" ]]; then
    printf 'Missing simulator build artifact: %s\n' "$products/$item" >&2
    exit 1
  fi
done
app="$scratch/Viewport.app"
mkdir "$app"
xcrun --sdk iphonesimulator swiftc -parse-as-library -target arm64-apple-ios17.0-simulator \
  -sdk "$(xcrun --sdk iphonesimulator --show-sdk-path)" -I "$products" \
  "$root/iOS/Checks/TerminalViewportCheck.swift" "$root/Sources/CloudSSHMobileTerminal/TerminalViewport.swift" \
  "$products/CloudSSHMobileCore.o" "$products/SwiftTerm.o" -o "$app/Viewport"
if [[ -d "$products/SwiftTerm_SwiftTerm.bundle" ]]; then
  ditto "$products/SwiftTerm_SwiftTerm.bundle" "$app/SwiftTerm_SwiftTerm.bundle"
fi
for resource in Assets.car LaunchScreen.storyboardc; do
  ditto "$products/CloudSSHMobile.app/$resource" "$app/$resource"
done
plutil -create xml1 "$app/Info.plist"
plutil -insert CFBundleIdentifier -string "$fixture" "$app/Info.plist"
plutil -insert CFBundleExecutable -string Viewport "$app/Info.plist"
plutil -insert CFBundlePackageType -string APPL "$app/Info.plist"
plutil -insert CFBundleName -string ViewportCheck "$app/Info.plist"
plutil -insert CFBundleVersion -string 1 "$app/Info.plist"
plutil -insert CFBundleSupportedPlatforms -json '["iPhoneSimulator"]' "$app/Info.plist"
plutil -insert UILaunchScreen -json '{}' "$app/Info.plist"
plutil -insert UIApplicationSceneManifest -json '{"UIApplicationSupportsMultipleScenes":false}' "$app/Info.plist"
codesign --force --sign - "$app" >/dev/null 2>&1

simulator="$(xcrun simctl create 'CloudSSH Viewport Check' "$type" "$runtime")"
xcrun simctl boot "$simulator"
xcrun simctl bootstatus "$simulator" -b >"$scratch/boot.log" 2>&1 || { tail -16 "$scratch/boot.log" >&2; exit 1; }
xcrun simctl install "$simulator" "$app"
xcrun simctl launch --stdout="$scratch/fixture.out" --stderr="$scratch/fixture.err" "$simulator" "$fixture"
container="$(xcrun simctl get_app_container "$simulator" "$fixture" data)"
for ((i=0; i<50; i++)); do
  if [[ -s "$container/Documents/viewport-result.txt" ]]; then break; fi
  sleep .2
done
if [[ ! -s "$container/Documents/viewport-result.txt" ]]; then
  echo 'Viewport fixture did not return a result.' >&2
  tail -20 "$scratch/fixture.err" >&2 || true
  exit 1
fi
grep -E '^(PASS|FAIL):' "$container/Documents/viewport-result.txt"
grep -q '^PASS:' "$container/Documents/viewport-result.txt"

# Smoke test the actual app separately, without cloud state or saved local data.
# When requested, capture the ready home screen for inspection before cleanup.
xcrun simctl terminate "$simulator" "$fixture"
xcrun simctl install "$simulator" "$products/CloudSSHMobile.app"
xcrun simctl launch --stdout="$scratch/app.out" --stderr="$scratch/app.err" "$simulator" "$actual"
if [[ -n "${CLOUDSSH_CHECK_SCREENSHOT:-}" ]]; then
  # Allow a cold simulator's SpringBoard and system services to settle; this is not a performance threshold.
  sleep 4
  xcrun simctl io "$simulator" screenshot "$CLOUDSSH_CHECK_SCREENSHOT"
  if [[ -s "$scratch/app.err" ]]; then tail -12 "$scratch/app.err" >&2; fi
fi
xcrun simctl terminate "$simulator" "$actual"
printf '%s\n' 'PASS: CloudSSH launches on a fresh simulator.'
