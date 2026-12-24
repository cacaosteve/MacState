#!/bin/bash
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"

identity="${MACSTATE_DEVELOPER_ID_APPLICATION:-}"
team="${MACSTATE_DEVELOPMENT_TEAM:-}"
notary_profile="${MACSTATE_NOTARY_PROFILE:-macstate-notary}"
output_dir="${MACSTATE_RELEASE_OUTPUT_DIR:-$root/dist}"
version="${MACSTATE_RELEASE_VERSION:-0.1.0}"

if [[ -z "$identity" || -z "$team" ]]; then
    echo 'Set MACSTATE_DEVELOPER_ID_APPLICATION and MACSTATE_DEVELOPMENT_TEAM to the signing identity and Apple team ID.' >&2
    exit 2
fi
case "$output_dir" in
    /*) ;;
    *) echo 'MACSTATE_RELEASE_OUTPUT_DIR must be an absolute path.' >&2; exit 2 ;;
esac
case "$team" in
    [A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9]) ;;
    *) echo 'MACSTATE_DEVELOPMENT_TEAM must be a 10-character Apple team ID.' >&2; exit 2 ;;
esac
if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo 'MACSTATE_RELEASE_VERSION must use three numeric components, such as 0.1.0.' >&2
    exit 2
fi

# Do not build or publish a non-notarized candidate as if it were releasable.
python3 scripts/release-preflight.py --product standard-app --notary-profile "$notary_profile"

mkdir -p "$root/.build" "$output_dir"
work="$(mktemp -d "$root/.build/standard-release.XXXXXX")"
trap 'rm -rf "$work"' EXIT
archive="$work/MacState.xcarchive"
app="$archive/Products/Applications/MacState.app"
zip_name="MacState-$version.zip"
destination="$output_dir/$zip_name"
if [[ -e "$destination" || -L "$destination" ]]; then
    echo "Refusing to overwrite existing release artifact: $destination" >&2
    exit 2
fi

xcodebuild -project MacState.xcodeproj -scheme MacState -configuration Release \
    -destination 'generic/platform=macOS' -derivedDataPath "$work/DerivedData" -archivePath "$archive" \
    CODE_SIGN_STYLE=Manual "CODE_SIGN_IDENTITY=$identity" "DEVELOPMENT_TEAM=$team" \
    "MARKETING_VERSION=$version" OTHER_CODE_SIGN_FLAGS=--timestamp archive

codesign --verify --deep --strict --verbose=2 "$app"
for binary in "$app" "$app/Contents/Helpers/macstate" "$app/Contents/Helpers/macstated" "$app/Contents/Helpers/macstatesync"; do
    signature="$(codesign -dv --verbose=4 "$binary" 2>&1)"
    grep -Fqx "TeamIdentifier=$team" <<<"$signature" || {
        echo "Unexpected signing team in $binary" >&2
        exit 1
    }
    grep -Fqx "Authority=$identity" <<<"$signature" || {
        echo "Unexpected signing identity in $binary" >&2
        exit 1
    }
done

candidate="$work/MacState-notarization.zip"
ditto -c -k --keepParent "$app" "$candidate"
xcrun notarytool submit "$candidate" --keychain-profile "$notary_profile" --wait
xcrun stapler staple "$app"
xcrun stapler validate "$app"
spctl --assess --type execute --verbose=2 "$app"
ditto -c -k --keepParent "$app" "$destination"
shasum -a 256 "$destination"
echo "Notarized MacState app release: $destination"
