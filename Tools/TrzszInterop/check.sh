#!/usr/bin/env bash
set -euo pipefail

# Optional checks independent of the production App and Package.swift.
src="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$src/../.." && pwd)"
action="${1:-host}"
case "$action" in
  host | tmux | native | native-simulator | simulator | device-build) ;;
  *) printf 'Usage: %s [host|tmux|native|native-simulator|simulator|device-build]\n' "$0" >&2; exit 2 ;;
esac

mkdir -p "$root/DerivedData"
work="$(mktemp -d "$root/DerivedData/trzsz-check.XXXXXX")"
cleanup() {
  if [[ "${CLOUDSSH_TRZSZ_KEEP_BUILD:-0}" == 1 ]]; then
    printf 'Fixture build: %s\n' "$work"
  else
    rm -rf "$work"
  fi
}
trap cleanup EXIT

mkdir -p "$work/archive"
cp "$src/go.mod" "$src/go.sum" "$src/protocol_test.go" "$src/clang-ios" "$work/"
cp "$src/archive/main.go" "$work/archive/"
cd "$work"

if [[ "$action" != device-build ]]; then
  go build -mod=readonly -o trz github.com/trzsz/trzsz-go/cmd/trz
  go build -mod=readonly -o tsz github.com/trzsz/trzsz-go/cmd/tsz
fi

case "$action" in
  host)
    go test -mod=readonly -v -timeout 45s
    ;;
  tmux)
    tmux_bin="${TRZSZ_TEST_TMUX:-$(command -v tmux || true)}"
    if [[ -z "$tmux_bin" || ! -x "$tmux_bin" ]]; then
      printf 'Set TRZSZ_TEST_TMUX to the absolute path of an executable tmux binary.\n' >&2
      exit 2
    fi
    export PATH="$(dirname "$tmux_bin"):$PATH"
    TRZSZ_TEST_TMUX="$tmux_bin" go test -mod=readonly -v -timeout 45s
    ;;
  native)
    cp "$src/native_roundtrip.py" "$src/negative_peer.py" "$work/"
    direct="$root/Sources/CloudSSHDirectSSH"
    swiftc -parse-as-library -swift-version 6 "$src/NativeProbe.swift" \
      "$direct/TerminalFileTransfer.swift" "$direct/SFTPDownload.swift" "$direct/SFTPTypes.swift" -o NativeProbe
    python3 native_roundtrip.py
    ;;
  native-simulator)
    cp "$src/ios_roundtrip.py" "$work/"
    mkdir Probe.app
    direct="$root/Sources/CloudSSHDirectSSH"
    xcrun --sdk iphonesimulator swiftc -target arm64-apple-ios17.0-simulator \
      -sdk "$(xcrun --sdk iphonesimulator --show-sdk-path)" -parse-as-library -swift-version 6 \
      "$src/NativeProbeApp.swift" "$direct/TerminalFileTransfer.swift" "$direct/SFTPDownload.swift" \
      "$direct/SFTPTypes.swift" -o Probe.app/TerminalTransferProbe
    python3 ios_roundtrip.py native
    ;;
  simulator)
    cp "$src/ProbeApp.swift" "$src/ios_roundtrip.py" "$work/"
    mkdir Probe.app
    TRZSZ_SPIKE_SDK=iphonesimulator GOOS=ios GOARCH=arm64 CGO_ENABLED=1 CC="$work/clang-ios" \
      go build -mod=readonly -buildmode=c-archive -o archive/libtrzsz-simulator.a ./archive
    xcrun --sdk iphonesimulator swiftc -target arm64-apple-ios17.0-simulator \
      -sdk "$(xcrun --sdk iphonesimulator --show-sdk-path)" -parse-as-library \
      -import-objc-header archive/libtrzsz-simulator.h ProbeApp.swift archive/libtrzsz-simulator.a \
      -framework Security -o Probe.app/TerminalTransferProbe
    python3 ios_roundtrip.py
    ;;
  device-build)
    cp "$src/ProbeApp.swift" "$work/"
    TRZSZ_SPIKE_SDK=iphoneos GOOS=ios GOARCH=arm64 CGO_ENABLED=1 CC="$work/clang-ios" \
      go build -mod=readonly -buildmode=c-archive -o archive/libtrzsz-device.a ./archive
    xcrun --sdk iphoneos swiftc -target arm64-apple-ios17.0 \
      -sdk "$(xcrun --sdk iphoneos --show-sdk-path)" -parse-as-library \
      -import-objc-header archive/libtrzsz-device.h ProbeApp.swift archive/libtrzsz-device.a \
      -framework Security -o archive/TerminalTransferProbe
    printf 'arm64 iPhoneOS fixture linked for iOS 17 or later.\n'
    ;;
esac
