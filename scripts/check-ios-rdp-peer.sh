#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
PACKAGE=${CLOUDSSH_RDP_BUILD_ROOT:-"$ROOT/DerivedData/freerdp-static"}/CloudRDPEngine.xcframework
SLICE="$PACKAGE/ios-arm64-simulator"
PION_MODULE=${CLOUDSSH_RDP_PION_MODULE:-"$ROOT/../CloudSSH/tools/rdp-peer"}
SDK=$(xcrun --sdk iphonesimulator --show-sdk-path)
RUNTIME=${CLOUDSSH_RDP_SIMULATOR_RUNTIME:-com.apple.CoreSimulator.SimRuntime.iOS-27-2}
DEVICE_TYPE=${CLOUDSSH_RDP_SIMULATOR_DEVICE:-com.apple.CoreSimulator.SimDeviceType.iPhone-18-Pro}
TMP=$(mktemp -d -t cloudssh-rdp-peer-check)
DEVICE=''
PION=''

cleanup() {
  if [[ -n "$PION" ]]; then kill "$PION" 2>/dev/null || true; fi
  if [[ -n "$DEVICE" ]]; then
    xcrun simctl shutdown "$DEVICE" 2>/dev/null || true
    xcrun simctl delete "$DEVICE" 2>/dev/null || true
  fi
  rm -rf "$TMP"
}
trap cleanup EXIT

if [[ ! -f "$SLICE/Headers/CloudSSHPeer.h" ]]; then
  echo 'Build the Connector-enabled engine with scripts/package-ios-rdp.sh first.' >&2
  exit 1
fi
if [[ ! -f "$PION_MODULE/go.mod" ]]; then
  echo 'Set CLOUDSSH_RDP_PION_MODULE to the CloudSSH tools/rdp-peer directory.' >&2
  exit 1
fi
xcrun --sdk iphonesimulator clang -std=c23 -target arm64-apple-ios17.0-simulator -isysroot "$SDK" \
  -Wall -Wextra -Werror -I "$SLICE/Headers" "$ROOT/iOS/RDP/CheckPeer.c" "$SLICE/libCloudSSHRDPShim.a" \
  -lc++ -lz -framework Foundation -framework CoreFoundation -o "$TMP/CheckPeer"
(cd "$PION_MODULE" && go build -mod=readonly -o "$TMP/Pion" "$ROOT/iOS/RDP/check-peer-pion.go")

DEVICE=$(xcrun simctl create "CloudSSH Connector Check $$" "$DEVICE_TYPE" "$RUNTIME")
xcrun simctl boot "$DEVICE"
xcrun simctl bootstatus "$DEVICE" -b >/dev/null
xcrun simctl spawn "$DEVICE" "$TMP/CheckPeer" ready

for mode in roundtrip reject; do
  PORT_FILE="$TMP/port-$mode"
  "$TMP/Pion" "$PORT_FILE" "$mode" &
  PION=$!
  for attempt in $(seq 1 40); do
    if [[ -s "$PORT_FILE" ]]; then break; fi
    sleep 0.1
  done
  if [[ ! -s "$PORT_FILE" ]]; then echo 'The Pion fixture did not start.' >&2; exit 1; fi
  xcrun simctl spawn "$DEVICE" "$TMP/CheckPeer" "$(cat "$PORT_FILE")" "$mode"
  wait "$PION"
  PION=''
done

echo 'Native Connector selected a direct Pion ICE pair, exchanged 2 MiB of ordered frames, and rejected relay SDP and a mismatched DTLS fingerprint.'
