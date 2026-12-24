#!/bin/bash
# Check the actual built product. --unsigned verifies layout only.
set -euo pipefail
cd "$(dirname "$0")/.."
product="${1:?Pass the path to MacState Endpoint Security.app}"
mode="${2:---signed}"
[[ "$mode" == --signed || "$mode" == --unsigned ]] || exit 2
host=com.nexatrode.macstate
identifier="$host.endpoint"
extension="$product/Contents/Library/SystemExtensions/$identifier.systemextension"

check_key() {
    local value
    value=$(/usr/libexec/PlistBuddy -c "Print :$2" "$1")
    if [[ "$value" != "$3" ]]; then
        echo "$1 $2 expected $3, found $value" >&2
        exit 1
    fi
}

info="$product/Contents/Info.plist"
ext_info="$extension/Contents/Info.plist"
check_key "$info" CFBundleIdentifier "$host"
check_key "$info" CFBundlePackageType APPL
check_key "$ext_info" CFBundleIdentifier "$identifier"
check_key "$ext_info" CFBundlePackageType SYSX
team=$(/usr/libexec/PlistBuddy -c 'Print :MacStateTeam' "$info")
[[ "$team" =~ ^[A-Z0-9]{10}$ ]]
check_key "$ext_info" MacStateTeam "$team"
check_key "$ext_info" NSEndpointSecurityMachServiceName "$team.$host.events"
[[ -n "$(/usr/libexec/PlistBuddy -c 'Print :NSSystemExtensionUsageDescription' "$ext_info")" ]]
executable="$extension/Contents/MacOS/$(/usr/libexec/PlistBuddy -c 'Print :CFBundleExecutable' "$ext_info")"
[[ -x "$executable" ]]
otool -L "$executable" | grep 'libEndpointSecurity'
for helper in macstate macstated macstatesync; do
    [[ -x "$product/Contents/Helpers/$helper" ]]
done
if [[ "$mode" == --unsigned ]]; then
    echo "Bundle layout and linkage verified. Signing and activation unchecked."
    exit 0
fi

tmp=$(mktemp -d)
trap 'rm -f "$tmp/host.plist" "$tmp/extension.plist"; rmdir "$tmp"' EXIT
codesign --verify --strict --deep "$product"
codesign --verify --strict "$extension"
# Request a property list explicitly. Newer codesign versions default to a text dump.
codesign -d --entitlements - --xml "$product" > "$tmp/host.plist"
codesign -d --entitlements - --xml "$extension" > "$tmp/extension.plist"
check_key "$tmp/host.plist" com.apple.developer.system-extension.install true
check_key "$tmp/extension.plist" com.apple.developer.endpoint-security.client true
if /usr/libexec/PlistBuddy -c 'Print :com.apple.developer.endpoint-security.client' "$tmp/host.plist" >/dev/null 2>&1; then
    echo "Only the extension should have the Endpoint Security client entitlement." >&2
    exit 1
fi
for plist in "$tmp/host.plist" "$tmp/extension.plist"; do
    check_key "$plist" com.apple.developer.team-identifier "$team"
    check_key "$plist" com.apple.security.application-groups:0 "$team.$host"
done
echo "Signed host and extension verified. Activation and Full Disk Access require a live check."
