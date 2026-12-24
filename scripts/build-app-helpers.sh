#!/bin/bash
set -euo pipefail
cd "$SRCROOT"
scratch_path="${MACSTATE_XCODE_HELPER_SCRATCH_PATH:-$HOME/Library/Caches/MacStateXcodeHelpers}"
case "$scratch_path" in
    /*) ;;
    *) echo "MACSTATE_XCODE_HELPER_SCRATCH_PATH must be absolute" >&2; exit 1 ;;
esac
# Keep SwiftPM products out of Documents and separate from command-line builds.
swift build --package-path "$SRCROOT" --scratch-path "$scratch_path" -c release --product macstate
swift build --package-path "$SRCROOT" --scratch-path "$scratch_path" -c release --product macstated
swift build --package-path "$SRCROOT" --scratch-path "$scratch_path" -c release --product macstatesync
helpers="$TARGET_BUILD_DIR/$CONTENTS_FOLDER_PATH/Helpers"
mkdir -p "$helpers"
for binary in macstate macstated macstatesync; do
    install -m 755 "$scratch_path/release/$binary" "$helpers/$binary"
    codesign --force --sign "${EXPANDED_CODE_SIGN_IDENTITY:--}" --options runtime --identifier "dev.macstate.$binary" "$helpers/$binary"
    codesign --verify --strict "$helpers/$binary"
done
