#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=${CLOUDSSH_RDP_BUILD_ROOT:-"$ROOT/DerivedData/freerdp-static"}
FREERDP_SOURCE=${CLOUDSSH_FREERDP_SOURCE:-"$ROOT/DerivedData/FreeRDP-iOS"}
PEER_SOURCE=${CLOUDSSH_DATACHANNEL_SOURCE:-"$ROOT/DerivedData/libdatachannel-iOS"}
NAME=CloudRDPEngine.xcframework
mkdir -p "$WORK"
STAGING=$(mktemp -d "$WORK/package.XXXXXX")
trap 'rm -rf "$STAGING"' EXIT

bash "$ROOT/scripts/build-ios-rdp.sh" iphoneos
bash "$ROOT/scripts/build-ios-rdp.sh" iphonesimulator

mkdir -p "$STAGING/headers"
cp "$ROOT/iOS/RDP/CloudSSHRDP.h" "$ROOT/iOS/RDP/CloudSSHPeer.h" "$ROOT/iOS/RDP/module.modulemap" "$STAGING/headers/"
xcodebuild -create-xcframework \
  -library "$WORK/iphoneos/libCloudSSHRDPShim.a" -headers "$STAGING/headers" \
  -library "$WORK/iphonesimulator/libCloudSSHRDPShim.a" -headers "$STAGING/headers" \
  -output "$STAGING/$NAME"
mkdir -p "$STAGING/$NAME/Licenses"
cp "$FREERDP_SOURCE/LICENSE" "$STAGING/$NAME/Licenses/FreeRDP-LICENSE.txt"
cp "$WORK/openssl-4.0.1/LICENSE.txt" "$STAGING/$NAME/Licenses/OpenSSL-LICENSE.txt"
cp "$PEER_SOURCE/LICENSE" "$STAGING/$NAME/Licenses/libdatachannel-LICENSE.txt"
cp "$PEER_SOURCE/deps/libjuice/LICENSE" "$STAGING/$NAME/Licenses/libjuice-LICENSE.txt"
cp "$PEER_SOURCE/deps/usrsctp/LICENSE.md" "$STAGING/$NAME/Licenses/usrsctp-LICENSE.md"
cp "$PEER_SOURCE/deps/plog/LICENSE" "$STAGING/$NAME/Licenses/plog-LICENSE.txt"
ditto "$STAGING/$NAME" "$WORK/$NAME"

echo "$WORK/$NAME"
