#!/usr/bin/env bash
set -euo pipefail

fail() { printf 'iOS archive: %s\n' "$*" >&2; exit 1; }
[[ $# == 1 ]] || fail 'usage: build-ios-ipa.sh OUTPUT_DIR'
mkdir -p -- "$1"
out="$(cd -- "$1" && pwd -P)"
cd "$(dirname "$0")/.."

config=iOS/Development.xcconfig
setting() { awk -v name="$1" '$1 == name && $2 == "=" {print $3}' "$config"; }
version="$(setting MARKETING_VERSION)"
build="$(setting CURRENT_PROJECT_VERSION)"
bundle="$(setting PRODUCT_BUNDLE_IDENTIFIER)"
[[ "$version" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] || fail 'expected a committed X.Y.Z version'
[[ "$build" =~ ^[1-9][0-9]*$ ]] || fail 'expected a positive integer build number'
[[ "${IOS_RELEASE_TAG:-ios-v$version}" == "ios-v$version" ]] || fail "tag does not match $config ($version)"
[[ -z "$(find iOS -name '*.entitlements' -print)" ]] || fail 'review entitlements before distributing this app'

name="CloudSSH-iOS-$version-unsigned.ipa"
[[ ! -e "$out/$name" && ! -L "$out/$name" ]] || fail "will not replace $out/$name"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
args=(archive -project iOS/CloudSSHMobile.xcodeproj -scheme CloudSSHMobile
  -configuration Release -destination 'generic/platform=iOS'
  -archivePath "$work/CloudSSH.xcarchive" -derivedDataPath "$work/DerivedData"
  -clonedSourcePackagesDirPath "$work/SourcePackages"
  -disableAutomaticPackageResolution -onlyUsePackageVersionsFromResolvedFile)
# Only for disposable CI runners, after review of the plugins at the committed pins.
if [[ "${CLOUDSSH_CI_TRUST_LOCKED_PLUGINS:-0}" == 1 ]]; then
  args+=(-skipPackagePluginValidation)
fi
rdp_framework=''
if [[ "${CLOUDSSH_INCLUDE_RDP:-0}" == 1 ]]; then
  bash scripts/package-ios-rdp.sh
  rdp_framework="${CLOUDSSH_RDP_BUILD_ROOT:-"$PWD/DerivedData/freerdp-static"}/CloudRDPEngine.xcframework"
  rdp_slice="$rdp_framework/ios-arm64"
  [[ -f "$rdp_slice/Headers/module.modulemap" && -f "$rdp_slice/libCloudSSHRDPShim.a" ]] || fail 'missing iOS RDP engine'
  args+=("CLOUDSSH_RDP_SWIFT_INCLUDES=\"$rdp_slice/Headers\""
    "CLOUDSSH_RDP_LINK_FLAGS=\"$rdp_slice/libCloudSSHRDPShim.a\" -lc++ -lz -framework Foundation -framework CoreFoundation")
fi
xcodebuild -version
xcodebuild "${args[@]}" CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO \
  CODE_SIGN_IDENTITY='' DEVELOPMENT_TEAM='' PROVISIONING_PROFILE_SPECIFIER=''

shopt -s nullglob
apps=("$work/CloudSSH.xcarchive/Products/Applications/"*.app)
[[ ${#apps[@]} == 1 ]] || fail 'expected one app in the device archive'
app="${apps[0]}"
info() { /usr/libexec/PlistBuddy -c "Print :$1" "$app/Info.plist"; }
[[ "$(info CFBundleIdentifier)" == "$bundle" ]] || fail 'Bundle ID mismatch'
[[ "$(info CFBundleShortVersionString)" == "$version" ]] || fail 'version mismatch'
[[ "$(info CFBundleVersion)" == "$build" ]] || fail 'build number mismatch'
[[ "$(info CFBundleSupportedPlatforms:0)" == iPhoneOS ]] || fail 'not an iOS device app'
min_os="$(info MinimumOSVersion)"
exe="$(info CFBundleExecutable)"
[[ -n "$exe" && "$exe" != */* && -f "$app/$exe" ]] || fail 'missing app executable'
[[ "$(xcrun lipo -archs "$app/$exe")" == arm64 ]] || fail 'expected arm64 only'
build_info="$(xcrun vtool -show-build "$app/$exe")"
printf '%s\n' "$build_info"
[[ "$(awk '$1=="platform" {print $2}' <<< "$build_info")" == IOS ]] || fail 'Mach-O platform is not IOS'
[[ "$(awk '$1=="minos" {print $2}' <<< "$build_info")" == "$min_os" ]] || fail 'Mach-O and plist minimum iOS differ'
links="$(xcrun otool -L "$app/$exe")"
printf '%s\n' "$links"
if codesign -d "$app" >/dev/null 2>&1; then
  fail 'archive app is signed'
fi

# Xcode back-deploys Span with this SDK runtime. SideStore must re-sign it with the app.
span="$app/Frameworks/libswiftCompatibilitySpan.dylib"
[[ ! -L "$span" ]] || fail 'symlinked Swift runtime'
if grep -Fq '@rpath/libswiftCompatibilitySpan.dylib ' <<< "$links"; then
  [[ -f "$span" ]] || fail 'Swift compatibility runtime was not embedded'
  xcrun lipo "$span" -verify_arch arm64 || fail 'Swift runtime is missing arm64'
  span_info="$(xcrun vtool -arch arm64 -show-build "$span")"
  printf '%s\n' "$span_info"
  [[ "$(awk '$1=="platform" {print $2}' <<< "$span_info")" == IOS ]] || fail 'Swift runtime is not for iOS devices'
  span_id="$(xcrun otool -arch arm64 -D "$span" | tail -n 1)"
  [[ "$span_id" == /usr/lib/swift/libswiftCompatibilitySpan.dylib || \
     "$span_id" == @rpath/libswiftCompatibilitySpan.dylib ]] || fail 'unexpected Swift runtime install name'
  if codesign -d "$span" >/dev/null 2>&1; then
    [[ -z "$(codesign -d --entitlements - "$span" 2>/dev/null)" ]] || fail 'unexpected Swift runtime entitlements'
  fi
elif [[ -e "$span" ]]; then
  fail 'unexpected unlinked Swift runtime'
fi
unexpected="$(find "$app" -mindepth 1 ! -path "$span" \( -name '*.app' -o -name '*.appex' -o -name '*.framework' \
  -o -name '*.dylib' -o -name 'embedded.mobileprovision' -o -name '_CodeSignature' -o -type l \) -print)"
[[ -z "$unexpected" ]] || fail "unexpected nested app, code, signing data or symlink: $unexpected"
files="$(find "$app" -type f ! -path "$app/$exe" ! -path "$span" -exec file {} +)"
if grep -F 'Mach-O' <<< "$files"; then
  fail 'review embedded executables before distributing this app'
fi

staged="$work/stage/Payload/$(basename "$app")"
mkdir -p "$work/stage/Payload"
ditto "$app" "$staged"
licenses="$staged/CloudSSH-Licenses"
mkdir "$licenses"
cp LICENSE NOTICE "$licenses/"
mkdir "$licenses/swift-nio-ssh"
cp Vendor/swift-nio-ssh/LICENSE.txt Vendor/swift-nio-ssh/NOTICE "$licenses/swift-nio-ssh/"
if [[ -n "$rdp_framework" ]]; then
  cp "$rdp_framework"/Licenses/* "$licenses/"
fi
packages=("$work/SourcePackages/checkouts/"*)
[[ ${#packages[@]} -gt 0 ]] || fail 'no locked dependency checkouts for license attribution'
for package in "${packages[@]}"; do
  root_licenses=("$package"/LICENSE*)
  [[ ${#root_licenses[@]} -gt 0 ]] || fail "missing license in $(basename "$package")"
  while IFS= read -r -d '' text; do
    target="$licenses/$(basename "$package")/${text#"$package/"}"
    mkdir -p "$(dirname "$target")"
    cp "$text" "$target"
  done < <(find "$package" -type f \( -name 'LICENSE*' -o -name 'NOTICE*' -o -name 'COPYING*' \) -print0)
done

(cd "$work/stage" && zip -qry "$work/$name" Payload)
unzip -tq "$work/$name"
# Publish the finished file only after verification; an output directory is single-use.
mv -n "$work/$name" "$out/$name"
[[ ! -e "$work/$name" ]] || fail "will not replace $out/$name"
printf 'IPA: %s (build %s, %s, deployment target iOS %s)\n' "$out/$name" "$build" "$bundle" "$min_os"
