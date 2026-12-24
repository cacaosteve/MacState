#!/bin/bash
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"

identity="${MACSTATE_DEVELOPER_ID_APPLICATION:-}"
installer_identity="${MACSTATE_DEVELOPER_ID_INSTALLER:-}"
team="${MACSTATE_DEVELOPMENT_TEAM:-}"
host_profile="${MACSTATE_HOST_PROFILE_UUID:-}"
extension_profile="${MACSTATE_EXTENSION_PROFILE_UUID:-}"
notary_profile="${MACSTATE_NOTARY_PROFILE:-macstate-notary}"
output_dir="${MACSTATE_RELEASE_OUTPUT_DIR:-$root/dist}"
version="${MACSTATE_RELEASE_VERSION:-0.2.0}"

if [[ -z "$identity" || -z "$installer_identity" || -z "$team" || -z "$host_profile" || -z "$extension_profile" ]]; then
    echo 'Set MACSTATE_DEVELOPER_ID_APPLICATION, MACSTATE_DEVELOPER_ID_INSTALLER, MACSTATE_DEVELOPMENT_TEAM, MACSTATE_HOST_PROFILE_UUID, and MACSTATE_EXTENSION_PROFILE_UUID.' >&2
    exit 2
fi
case "$output_dir" in /*) ;; *) echo 'MACSTATE_RELEASE_OUTPUT_DIR must be an absolute path.' >&2; exit 2;; esac
[[ "$team" =~ ^[A-Z0-9]{10}$ ]] || { echo 'MACSTATE_DEVELOPMENT_TEAM must be a 10-character Apple team ID.' >&2; exit 2; }
[[ "$host_profile" =~ ^[A-Fa-f0-9-]{36}$ && "$extension_profile" =~ ^[A-Fa-f0-9-]{36}$ ]] || {
    echo 'Provisioning profile values must be UUIDs.' >&2; exit 2;
}
[[ "$host_profile" != "$extension_profile" ]] || { echo 'Host and extension need distinct profiles.' >&2; exit 2; }
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo 'MACSTATE_RELEASE_VERSION must use three numeric components.' >&2; exit 2; }

python3 scripts/release-preflight.py --product endpoint-security --notary-profile "$notary_profile" \
    --application-identity "$identity" --installer-identity "$installer_identity" \
    --host-profile-uuid "$host_profile" --extension-profile-uuid "$extension_profile"

mkdir -p "$root/.build" "$output_dir"
work="$(mktemp -d "$root/.build/endpoint-release.XXXXXX")"
trap 'rm -rf "$work"' EXIT
archive="$work/MacState-Endpoint-Security.xcarchive"
export_dir="$work/Export"
options="$work/ExportOptions.plist"
app="$export_dir/MacState Endpoint Security.app"
pkg="$work/MacState-Endpoint-Security-$version.pkg"
destination="$output_dir/MacState-Endpoint-Security-$version.pkg"
[[ ! -e "$destination" && ! -L "$destination" ]] || {
    echo "Refusing to overwrite existing release artifact: $destination" >&2; exit 2;
}

MACSTATE_HOST_PROFILE_UUID="$host_profile" MACSTATE_EXTENSION_PROFILE_UUID="$extension_profile" \
xcodebuild -project MacState.xcodeproj -scheme 'MacState Endpoint Security' -configuration Release \
    -destination 'generic/platform=macOS' -derivedDataPath "$work/DerivedData" -archivePath "$archive" \
    "MARKETING_VERSION=$version" OTHER_CODE_SIGN_FLAGS=--timestamp archive

python3 scripts/endpoint-export-options.py --output "$options" --team "$team" \
    --certificate "$identity" --host-profile "$host_profile" --extension-profile "$extension_profile"

xcodebuild -exportArchive -archivePath "$archive" -exportPath "$export_dir" -exportOptionsPlist "$options"
[[ -d "$app" ]] || { echo 'Xcode did not export the expected application.' >&2; exit 1; }
"$root/scripts/verify-endpoint.sh" "$app" --signed
codesign --verify --deep --strict --verbose=2 "$app"

app_submission="$work/MacState-Endpoint-Security-app.zip"
ditto -c -k --keepParent "$app" "$app_submission"
xcrun notarytool submit "$app_submission" --keychain-profile "$notary_profile" --wait
xcrun stapler staple "$app"
xcrun stapler validate "$app"
spctl --assess --type execute --verbose=2 "$app"

productbuild --component "$app" /Applications --sign "$installer_identity" "$pkg"
pkgutil --check-signature "$pkg"
xcrun notarytool submit "$pkg" --keychain-profile "$notary_profile" --wait
xcrun stapler staple "$pkg"
xcrun stapler validate "$pkg"
spctl --assess --type install --verbose=2 "$pkg"

install -m 0644 "$pkg" "$destination"
shasum -a 256 "$destination"
echo "Notarized MacState Endpoint Security installer: $destination"
