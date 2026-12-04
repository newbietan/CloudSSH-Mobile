#!/usr/bin/env bash
set -euo pipefail

# Build the optional native RDP engine without invoking the app's Xcode targets.
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=${CLOUDSSH_RDP_BUILD_ROOT:-"$ROOT/DerivedData/freerdp-static"}
FREERDP_SOURCE=${CLOUDSSH_FREERDP_SOURCE:-"$ROOT/DerivedData/FreeRDP-iOS"}
PEER_SOURCE=${CLOUDSSH_DATACHANNEL_SOURCE:-"$ROOT/DerivedData/libdatachannel-iOS"}
CMAKE=${CLOUDSSH_RDP_CMAKE:-cmake}
NINJA=${CLOUDSSH_RDP_NINJA:-ninja}
JOBS=${CLOUDSSH_RDP_JOBS:-6}
SDK=${1:-iphonesimulator}
FREERDP_REVISION=f79a19def003495423a7b2e6a59a2252b2e37795
PEER_REVISION=6b1e2e620f1e37f0eafeee702eaea0043cb305fd
OPENSSL_RELEASE=openssl-4.0.1
OPENSSL_SHA256=2db3f3a0d6ea4b59e1f094ace2c8cd536dffb87cdc39084c5afa1e6f7f37dd09

case "$SDK" in
  iphonesimulator) PLATFORM=iPhoneSimulator; TARGET=arm64-apple-ios17.0-simulator ;;
  iphoneos) PLATFORM=iPhoneOS; TARGET=arm64-apple-ios17.0 ;;
  *) echo "Usage: $0 [iphonesimulator|iphoneos]" >&2; exit 2 ;;
esac

command -v "$CMAKE" >/dev/null
NINJA=$(command -v "$NINJA")
SDK_ROOT=$(xcrun --sdk "$SDK" --show-sdk-path)
CLANG=$(xcrun --sdk "$SDK" --find clang)
mkdir -p "$WORK"

if [[ ! -d "$FREERDP_SOURCE/.git" ]]; then
  git init -q "$FREERDP_SOURCE"
  git -C "$FREERDP_SOURCE" fetch --depth=1 https://github.com/FreeRDP/FreeRDP.git "$FREERDP_REVISION"
  git -C "$FREERDP_SOURCE" checkout --detach FETCH_HEAD
fi
if [[ "$(git -C "$FREERDP_SOURCE" rev-parse HEAD)" != "$FREERDP_REVISION" ]] || ! git -C "$FREERDP_SOURCE" diff --quiet HEAD; then
  echo 'FreeRDP must be an unmodified 3.34.0 checkout at the pinned revision.' >&2
  exit 1
fi

if [[ ! -d "$PEER_SOURCE/.git" ]]; then
  git init -q "$PEER_SOURCE"
  git -C "$PEER_SOURCE" fetch --depth=1 https://github.com/paullouisageneau/libdatachannel.git "$PEER_REVISION"
  git -C "$PEER_SOURCE" checkout --detach FETCH_HEAD
fi
if [[ "$(git -C "$PEER_SOURCE" rev-parse HEAD)" != "$PEER_REVISION" ]] ||
  ! git -C "$PEER_SOURCE" diff --quiet HEAD --ignore-submodules=all; then
  echo 'libdatachannel must be an unmodified 0.24.6 checkout at the pinned revision.' >&2
  exit 1
fi
PEER_DEPS=(deps/libjuice deps/usrsctp deps/plog)
for dependency in "${PEER_DEPS[@]}"; do
  if [[ ! -f "$PEER_SOURCE/$dependency/CMakeLists.txt" ]]; then
    git -C "$PEER_SOURCE" submodule update --init --depth=1 -- "$dependency"
  fi
  expected=$(git -C "$PEER_SOURCE" ls-tree HEAD "$dependency" | awk '{print $3}')
  if [[ "$(git -C "$PEER_SOURCE/$dependency" rev-parse HEAD)" != "$expected" ]] ||
    ! git -C "$PEER_SOURCE/$dependency" diff --quiet HEAD; then
    echo "libdatachannel dependency $dependency must match its unmodified pinned gitlink." >&2
    exit 1
  fi
done

OPENSSL_ARCHIVE="$WORK/$OPENSSL_RELEASE.tar.gz"
if [[ ! -f "$OPENSSL_ARCHIVE" ]]; then
  curl --fail --silent --show-error --location --continue-at - --max-time 300 --retry 2 --retry-all-errors \
    "https://github.com/openssl/openssl/releases/download/$OPENSSL_RELEASE/$OPENSSL_RELEASE.tar.gz" \
    --output "$OPENSSL_ARCHIVE.partial"
  mv "$OPENSSL_ARCHIVE.partial" "$OPENSSL_ARCHIVE"
fi
if [[ "$(shasum -a 256 "$OPENSSL_ARCHIVE" | cut -d ' ' -f1)" != "$OPENSSL_SHA256" ]]; then
  echo 'The OpenSSL release archive checksum does not match.' >&2
  exit 1
fi
if [[ ! -f "$WORK/$OPENSSL_RELEASE/Configure" ]]; then
  tar -xf "$OPENSSL_ARCHIVE" -C "$WORK"
fi

OUTPUT="$WORK/$SDK"
OPENSSL_PREFIX="$OUTPUT/openssl"
RDP_BUILD="$OUTPUT/freerdp-build"
PEER_BUILD="$OUTPUT/libdatachannel-build"
if [[ ! -f "$OPENSSL_PREFIX/lib/libssl.a" || ! -f "$OPENSSL_PREFIX/lib/libcrypto.a" ]]; then
  mkdir -p "$OUTPUT/openssl-build"
  (
    cd "$OUTPUT/openssl-build"
    export CC="$CLANG -target $TARGET -isysroot $SDK_ROOT"
    export CROSS_TOP="$(xcode-select -p)/Platforms/$PLATFORM.platform/Developer"
    export CROSS_SDK="$(basename "$SDK_ROOT")"
    perl "$WORK/$OPENSSL_RELEASE/Configure" iphoneos-cross no-asm no-shared no-module no-tests no-apps no-docs \
      --prefix="$OPENSSL_PREFIX" --libdir=lib
    make -j"$JOBS" build_sw
    make -j"$JOBS" install_sw
  )
fi

"$CMAKE" -S "$PEER_SOURCE" -B "$PEER_BUILD" -G Ninja \
  -DCMAKE_MAKE_PROGRAM="$NINJA" -DCMAKE_SYSTEM_NAME=iOS -DCMAKE_OSX_SYSROOT="$SDK_ROOT" \
  -DCMAKE_OSX_ARCHITECTURES=arm64 -DCMAKE_OSX_DEPLOYMENT_TARGET=17.0 \
  -DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_INTERPROCEDURAL_OPTIMIZATION=OFF -DCMAKE_POLICY_VERSION_MINIMUM=3.5 \
  -DOPENSSL_ROOT_DIR="$OPENSSL_PREFIX" -DOPENSSL_USE_STATIC_LIBS=ON -DOPENSSL_INCLUDE_DIR="$OPENSSL_PREFIX/include" \
  -DBUILD_SHARED_LIBS=OFF -DPREFER_SYSTEM_LIB=OFF -DUSE_NICE=OFF -DUSE_MBEDTLS=OFF -DUSE_GNUTLS=OFF \
  -DNO_MEDIA=ON -DNO_WEBSOCKET=ON -DNO_TESTS=ON -DNO_EXAMPLES=ON -DNO_SERVER=ON
"$CMAKE" --build "$PEER_BUILD" --parallel "$JOBS" --target datachannel
"$CLANG" -std=c23 -target "$TARGET" -isysroot "$SDK_ROOT" \
  -DRTC_STATIC -DRTC_ENABLE_MEDIA=0 -DRTC_ENABLE_WEBSOCKET=0 -isystem "$PEER_SOURCE/include" \
  -Wall -Wextra -Werror -c "$ROOT/iOS/RDP/CloudSSHPeer.c" -o "$OUTPUT/CloudSSHPeer.o"

CHANNEL_OPTIONS=()
for definition in "$FREERDP_SOURCE"/channels/*/ChannelOptions.cmake; do
  directory=$(basename "$(dirname "$definition")")
  channel=$(printf '%s' "$directory" | tr '[:lower:]' '[:upper:]')
  case "$directory" in
    disp|drdynvc) CHANNEL_OPTIONS+=("-DCHANNEL_$channel=ON" "-DCHANNEL_${channel}_CLIENT=ON" "-DCHANNEL_${channel}_SERVER=OFF") ;;
    *) CHANNEL_OPTIONS+=("-DCHANNEL_$channel=OFF") ;;
  esac
done

"$CMAKE" -S "$FREERDP_SOURCE" -B "$RDP_BUILD" -G Ninja \
  -DCMAKE_MAKE_PROGRAM="$NINJA" -DCMAKE_SYSTEM_NAME=iOS -DCMAKE_OSX_SYSROOT="$SDK_ROOT" \
  -DCMAKE_OSX_ARCHITECTURES=arm64 -DCMAKE_OSX_DEPLOYMENT_TARGET=17.0 \
  -DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_INTERPROCEDURAL_OPTIMIZATION=OFF \
  -DOPENSSL_ROOT_DIR="$OPENSSL_PREFIX" -DOPENSSL_USE_STATIC_LIBS=ON \
  -DOPENSSL_INCLUDE_DIR="$OPENSSL_PREFIX/include" -DOPENSSL_SSL_LIBRARY="$OPENSSL_PREFIX/lib/libssl.a" \
  -DOPENSSL_CRYPTO_LIBRARY="$OPENSSL_PREFIX/lib/libcrypto.a" -DWITH_OPENSSL=ON \
  -DBUILD_SHARED_LIBS=OFF -DBUILD_TESTING=OFF -DWITH_SAMPLE=OFF -DWITH_MANPAGES=OFF \
  -DWITH_CLIENT=OFF -DWITH_CLIENT_COMMON=ON -DWITH_SERVER=OFF -DWITH_CHANNELS=ON \
  -DWITH_CLIENT_CHANNELS=ON -DWITH_SERVER_CHANNELS=OFF "${CHANNEL_OPTIONS[@]}" \
  -DWITH_FFMPEG=OFF -DWITH_SWSCALE=OFF -DWITH_OPENH264=OFF -DWITH_APPLE_VIDEOTOOLBOX=OFF -DWITH_KRB5=OFF \
  -DWITH_INTERNAL_MD4=ON -DWITH_WEBVIEW=OFF -DWITH_CUPS=OFF -DWITH_PCSC=OFF \
  -DWITH_JPEG=OFF -DWITH_PNG=OFF -DWITH_WEBP=OFF -DWITH_URIPARSER=OFF -DWITH_AAD=OFF
# FreeRDP 3.34's common desktop client requires RAIL at compile time. Link only its
# upstream channel-loader sources and the two pinned channel object targets for iOS.
"$CMAKE" --build "$RDP_BUILD" --parallel "$JOBS" --target freerdp winpr drdynvc-client disp-client
RDP_INCLUDES=(
  -isystem "$FREERDP_SOURCE/include" -isystem "$RDP_BUILD/include"
  -isystem "$FREERDP_SOURCE/winpr/include" -isystem "$RDP_BUILD/winpr/include"
)
CHANNEL_SOURCE="$FREERDP_SOURCE/channels/client"
CHANNEL_BUILD="$RDP_BUILD/channels"
CHANNEL_OBJECTS=(
  "$CHANNEL_BUILD/drdynvc/client/CMakeFiles/drdynvc-client.dir/drdynvc_main.c.o"
  "$CHANNEL_BUILD/disp/client/CMakeFiles/disp-client.dir/disp_main.c.o"
  "$CHANNEL_BUILD/disp/client/CMakeFiles/disp-client.dir/__/disp_common.c.o"
)
for source in "$CHANNEL_BUILD/client/tables.c" "$CHANNEL_SOURCE/addin.c" "$CHANNEL_SOURCE/generic_dynvc.c"; do
  object="$OUTPUT/rdp-channel-$(basename "$source" .c).o"
  "$CLANG" -std=c23 -target "$TARGET" -isysroot "$SDK_ROOT" \
    "${RDP_INCLUDES[@]}" -I "$CHANNEL_SOURCE" -c "$source" -o "$object"
  CHANNEL_OBJECTS+=("$object")
done

"$CLANG" -std=c23 -target "$TARGET" -isysroot "$SDK_ROOT" \
  "${RDP_INCLUDES[@]}" \
  -isystem "$OPENSSL_PREFIX/include" -Wall -Wextra -Werror \
  -c "$ROOT/iOS/RDP/CloudSSHRDP.c" -o "$OUTPUT/CloudSSHRDP.o"
xcrun --sdk "$SDK" libtool -static -o "$OUTPUT/libCloudSSHRDPShim.a" \
  "$OUTPUT/CloudSSHRDP.o" "${CHANNEL_OBJECTS[@]}" "$RDP_BUILD/libfreerdp/libfreerdp3.a" "$RDP_BUILD/winpr/libwinpr/libwinpr3.a" \
  "$OUTPUT/CloudSSHPeer.o" "$PEER_BUILD/libdatachannel.a" "$PEER_BUILD/deps/libjuice/libjuice.a" \
  "$PEER_BUILD/deps/usrsctp/usrsctplib/libusrsctp.a" \
  "$OPENSSL_PREFIX/lib/libssl.a" "$OPENSSL_PREFIX/lib/libcrypto.a"

echo "CloudSSH RDP static ${SDK} archive: $OUTPUT/libCloudSSHRDPShim.a"
