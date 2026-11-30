#!/bin/bash
set -euo pipefail
cd "$SRCROOT"
# Use a separate build directory so Xcode and command-line builds do not contend.
swift build --package-path "$SRCROOT" --scratch-path "$SRCROOT/.build/xcode-helpers" -c release --product macstate
swift build --package-path "$SRCROOT" --scratch-path "$SRCROOT/.build/xcode-helpers" -c release --product macstated
swift build --package-path "$SRCROOT" --scratch-path "$SRCROOT/.build/xcode-helpers" -c release --product macstatesync
helpers="$TARGET_BUILD_DIR/$CONTENTS_FOLDER_PATH/Helpers"
mkdir -p "$helpers"
for binary in macstate macstated macstatesync; do
    install -m 755 "$SRCROOT/.build/xcode-helpers/release/$binary" "$helpers/$binary"
    codesign --force --sign - --options runtime --identifier "dev.macstate.$binary" "$helpers/$binary"
    codesign --verify --strict "$helpers/$binary"
done
