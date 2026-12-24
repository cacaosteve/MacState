#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
root="$PWD"
mkdir -p .build
xcodebuild -project MacState.xcodeproj -scheme MacState -configuration Debug \
    -derivedDataPath .build/XcodeApp build > .build/app-smoke-build.log 2>&1 || {
    tail -60 .build/app-smoke-build.log; exit 1;
}
runtime=$(PYTHONPATH="$root/scripts" /usr/bin/python3 -c 'from dev_paths import development_directory; print(development_directory())')
harness="$runtime/AppSmoke-$$.app"
state="$runtime/app-smoke-state-$$"
trap '/bin/rm -rf "$harness" "$state"' EXIT
mkdir -p "$harness/Contents/MacOS"
/usr/bin/ditto .build/XcodeApp/Build/Products/Debug/MacState.app/Contents/Helpers "$harness/Contents/Helpers"
cat > "$harness/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>CFBundleExecutable</key><string>AppSmoke</string><key>CFBundleIdentifier</key><string>dev.macstate.smoke</string><key>CFBundlePackageType</key><string>APPL</string></dict></plist>
PLIST
swiftc -parse-as-library -target "$(uname -m)-apple-macos13.0" \
    App/AgentClient.swift Sources/MacStateCore/Contract.swift Sources/MacStateCore/FleetLaunchAgentStore.swift Sources/MacStateCore/FleetConnectionStatus.swift Sources/MacStateCore/FleetStatusReader.swift Tests/AppSmoke/Smoke.swift \
    -o "$harness/Contents/MacOS/AppSmoke"
"$harness/Contents/MacOS/AppSmoke" "$state"
