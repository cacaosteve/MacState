#!/bin/bash
set -euo pipefail
if [[ $EUID -ne 0 ]]; then echo 'Run with sudo.' >&2; exit 1; fi
/bin/launchctl bootout system/dev.macstate.agent 2>/dev/null || true
/bin/rm -f /Library/LaunchDaemons/dev.macstate.agent.plist
/bin/rm -f /Library/PrivilegedHelperTools/dev.macstate.macstated
# Only remove known artifacts. Preserve any unexpected files for review.
base='/Library/Application Support/MacState'
if [[ -d "$base" && ! -L "$base" ]]; then
    /bin/rm -f "$base/config.json"
    if [[ -d "$base/bin" && ! -L "$base/bin" ]]; then
        /bin/rm -f "$base/bin/macstate"
        /bin/rmdir "$base/bin" || true
    fi
    if [[ -d "$base/state" && ! -L "$base/state" ]]; then
        /bin/rm -f "$base/state/managed.json"
        /bin/rmdir "$base/state" || true
    fi
    /bin/rmdir "$base" || true
fi
printf 'Removed MacState components.\n'
