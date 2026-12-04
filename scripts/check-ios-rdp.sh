#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
OUTPUT=${CLOUDSSH_RDP_BUILD_ROOT:-"$ROOT/DerivedData/freerdp-static"}/iphonesimulator
LIBRARY="$OUTPUT/libCloudSSHRDPShim.a"
SDK=$(xcrun --sdk iphonesimulator --show-sdk-path)
RUNTIME=${CLOUDSSH_RDP_SIMULATOR_RUNTIME:-com.apple.CoreSimulator.SimRuntime.iOS-27-2}
DEVICE_TYPE=${CLOUDSSH_RDP_SIMULATOR_DEVICE:-com.apple.CoreSimulator.SimDeviceType.iPhone-18-Pro}
TMP=$(mktemp -d -t cloudssh-rdp-check)
DEVICE=''
PEER=''

cleanup() {
  if [[ -n "$PEER" ]]; then kill "$PEER" 2>/dev/null || true; fi
  if [[ -n "$DEVICE" ]]; then
    xcrun simctl shutdown "$DEVICE" 2>/dev/null || true
    xcrun simctl delete "$DEVICE" 2>/dev/null || true
  fi
  rm -rf "$TMP"
}
trap cleanup EXIT

if [[ ! -f "$LIBRARY" ]]; then
  echo 'Build the simulator archive with scripts/build-ios-rdp.sh first.' >&2
  exit 1
fi
xcrun --sdk iphonesimulator clang -std=c23 -target arm64-apple-ios17.0-simulator -isysroot "$SDK" \
  -Wall -Wextra -Werror -I "$ROOT/iOS/RDP" "$ROOT/iOS/RDP/CheckRDP.c" "$LIBRARY" \
  -lz -framework Foundation -framework CoreFoundation -o "$TMP/CheckRDP"
xcrun --sdk iphonesimulator clang -std=c23 -target arm64-apple-ios17.0-simulator -isysroot "$SDK" \
  -Wall -Wextra -Werror -I "$ROOT/iOS/RDP" -isystem "$OUTPUT/rdp/include/freerdp3" \
  -isystem "$OUTPUT/rdp/include/winpr3" -isystem "$OUTPUT/openssl/include" \
  "$ROOT/iOS/RDP/CheckInputQueue.c" "$LIBRARY" -lz -framework Foundation -framework CoreFoundation -o "$TMP/CheckInputQueue"
xcrun --sdk iphonesimulator swiftc -swift-version 6 -warnings-as-errors -sdk "$SDK" \
  -target arm64-apple-ios17.0-simulator -I "$ROOT/iOS/RDP" -typecheck "$ROOT/iOS/RDP/RDPDirectSurface.swift"

openssl req -newkey rsa:2048 -x509 -sha256 -nodes -days 1 -subj '/CN=CloudSSH Loopback RDP CA' \
  -keyout "$TMP/ca.key" -out "$TMP/ca.pem" >"$TMP/openssl.log" 2>&1
openssl req -newkey rsa:2048 -sha256 -nodes -subj '/CN=CloudSSH Loopback RDP leaf' \
  -keyout "$TMP/key.pem" -out "$TMP/leaf.csr" >>"$TMP/openssl.log" 2>&1
openssl x509 -req -sha256 -days 1 -in "$TMP/leaf.csr" -CA "$TMP/ca.pem" -CAkey "$TMP/ca.key" \
  -set_serial 1 -out "$TMP/certificate.pem" >>"$TMP/openssl.log" 2>&1
cat "$TMP/certificate.pem" "$TMP/ca.pem" >"$TMP/chain.pem"
PIN=$(openssl x509 -in "$TMP/certificate.pem" -outform der | shasum -a 256 | cut -d ' ' -f1)
DEVICE=$(xcrun simctl create "CloudSSH RDP Check $$" "$DEVICE_TYPE" "$RUNTIME")
xcrun simctl boot "$DEVICE"
xcrun simctl bootstatus "$DEVICE" -b >/dev/null
xcrun simctl spawn "$DEVICE" "$TMP/CheckRDP" ready
xcrun simctl spawn "$DEVICE" "$TMP/CheckInputQueue"

for transport in direct socketpair; do
  for mode in tls-only reject match observe observe-tls-only observe-timeout observe-cancel; do
    PORT_FILE="$TMP/port-$transport-$mode"
    python3 "$ROOT/iOS/RDP/check-pin-server.py" "$TMP/chain.pem" "$TMP/key.pem" "$PORT_FILE" "$mode" &
    PEER=$!
    for attempt in $(seq 1 40); do
      if [[ -s "$PORT_FILE" ]]; then break; fi
      sleep 0.1
    done
    if [[ ! -s "$PORT_FILE" ]]; then echo 'The loopback RDP fixture did not start.' >&2; exit 1; fi
    TEST_PIN="$PIN"
    if [[ "$mode" == reject ]]; then TEST_PIN=$(printf '%064d' 0); fi
    if [[ "$transport" == direct ]]; then
      xcrun simctl spawn "$DEVICE" "$TMP/CheckRDP" "$(cat "$PORT_FILE")" "$TEST_PIN" "$mode"
    else
      xcrun simctl spawn "$DEVICE" "$TMP/CheckRDP" "$(cat "$PORT_FILE")" "$TEST_PIN" "$mode" socketpair
    fi
    wait "$PEER"
    PEER=''
  done
done

echo 'Direct and socketpair RDP refused TLS-only negotiation, rejected a mismatched certificate before CredSSP, and started CredSSP with the exact leaf pin.'
echo 'Both credentialless probes returned the signed leaf digest without CredSSP and rejected TLS-only, stalled and cancelled handshakes.'
