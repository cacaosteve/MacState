#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
swift build -c release
mkdir -p .stage/bin
install -m 755 .build/release/macstate .stage/bin/macstate
install -m 755 .build/release/macstated .stage/bin/macstated
install -m 755 .build/release/macstatesync .stage/bin/macstatesync
# Ad hoc signatures plus exact cdhash pins are a local-development trust model.
# Runtime hardening disables unsigned library injection; no debug entitlements.
codesign --force --sign - --options runtime --identifier dev.macstate.cli .stage/bin/macstate
codesign --force --sign - --options runtime --identifier dev.macstate.daemon .stage/bin/macstated
codesign --force --sign - --options runtime --identifier dev.macstate.sync .stage/bin/macstatesync
codesign --verify --strict .stage/bin/macstate
codesign --verify --strict .stage/bin/macstated
printf 'Signed local build ready in .stage/bin\n'
