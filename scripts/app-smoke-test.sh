#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
root="$PWD"
mkdir -p .build
xcodebuild -project MacState.xcodeproj -scheme MacState -configuration Debug \
    -derivedDataPath .build/XcodeApp build > .build/app-smoke-build.log 2>&1 || {
    tail -60 .build/app-smoke-build.log; exit 1;
}
harness="$root/.build/AppSmoke.app"
mkdir -p "$harness/Contents/MacOS"
/usr/bin/ditto .build/XcodeApp/Build/Products/Debug/MacState.app/Contents/Helpers "$harness/Contents/Helpers"
cat > "$harness/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>CFBundleExecutable</key><string>AppSmoke</string><key>CFBundleIdentifier</key><string>dev.macstate.smoke</string><key>CFBundlePackageType</key><string>APPL</string></dict></plist>
PLIST
swiftc -parse-as-library -target "$(uname -m)-apple-macos13.0" \
    App/AgentClient.swift Sources/MacStateCore/Contract.swift Tests/AppSmoke/Smoke.swift \
    -o "$harness/Contents/MacOS/AppSmoke"
"$harness/Contents/MacOS/AppSmoke" "$root/.build/app-smoke-state-$$"
