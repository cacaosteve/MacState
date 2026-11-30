#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ $EUID -ne 0 ]]; then echo 'Run with sudo after build.sh and prepare.py.' >&2; exit 1; fi
[[ -f .stage/system/config.json ]] || { echo 'Run python3 scripts/prepare.py as your normal user first.' >&2; exit 1; }
/usr/bin/codesign --verify --strict .stage/bin/macstate
/usr/bin/codesign --verify --strict .stage/bin/macstated
client_requirement=$(/usr/bin/plutil -extract clientRequirement raw .stage/system/config.json)
server_requirement=$(/usr/bin/plutil -extract serverRequirement raw .stage/system/config.json)
/usr/bin/codesign --verify --strict -R "=$client_requirement" .stage/bin/macstate
/usr/bin/codesign --verify --strict -R "=$server_requirement" .stage/bin/macstated
# This is intentionally an explicit, reviewable local installer. Not invoked by build/tests.
base='/Library/Application Support/MacState'
for path in "$base" "$base/state" "$base/bin" "$base/config.json" \
    "$base/bin/macstate" /Library/PrivilegedHelperTools/dev.macstate.macstated \
    /Library/LaunchDaemons/dev.macstate.agent.plist; do
    [[ ! -L "$path" ]] || { echo "Refusing symlink: $path" >&2; exit 1; }
done
/usr/bin/install -d -o root -g wheel -m 755 "$base" "$base/bin"
/usr/bin/install -d -o root -g wheel -m 700 "$base/state"
/bin/launchctl bootout system/dev.macstate.agent 2>/dev/null || true
/usr/bin/install -o root -g wheel -m 755 .stage/bin/macstated /Library/PrivilegedHelperTools/dev.macstate.macstated
/usr/bin/install -o root -g wheel -m 755 .stage/bin/macstate "$base/bin/macstate"
/usr/bin/install -o root -g wheel -m 644 .stage/system/config.json "$base/config.json"
/usr/bin/install -o root -g wheel -m 644 .stage/system/dev.macstate.agent.plist /Library/LaunchDaemons/dev.macstate.agent.plist
/bin/launchctl bootstrap system /Library/LaunchDaemons/dev.macstate.agent.plist
printf 'Installed MacState. Run ./scripts/macstate.sh status as the user who prepared the build.\n'
