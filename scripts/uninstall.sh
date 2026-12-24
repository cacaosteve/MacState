#!/bin/bash
set -euo pipefail
if [[ $EUID -ne 0 ]]; then echo 'Run with sudo.' >&2; exit 1; fi
script_dir="$(cd "$(dirname "$0")" && pwd)"
base='/Library/Application Support/MacState'
lock="$base/.install-lock"
if [[ "${MACSTATE_UNINSTALL_LOCK_HELD:-0}" != 1 && -e "$base" ]]; then
    [[ -d "$base" && ! -L "$base" ]] || { echo "Unsafe MacState directory: $base" >&2; exit 1; }
    [[ ! -L "$lock" ]] || { echo "Refusing symlinked install lock: $lock" >&2; exit 1; }
    if [[ ! -e "$lock" ]]; then /usr/bin/touch "$lock"; /bin/chmod 600 "$lock"; fi
    [[ -f "$lock" && $(/usr/bin/stat -f %u "$lock") == 0 && $(/usr/bin/stat -f %Lp "$lock") == 600 && $(/usr/bin/stat -f %l "$lock") == 1 && $(/bin/ls -lde "$lock" | /usr/bin/wc -l | /usr/bin/tr -d ' ') == 1 ]] || {
        echo "Unsafe install lock: $lock" >&2; exit 1;
    }
    exec /usr/bin/lockf -k -t 0 "$lock" /usr/bin/env MACSTATE_UNINSTALL_LOCK_HELD=1 /bin/bash "$script_dir/uninstall.sh" "$@"
fi
if [[ -e '/Library/Application Support/MacState/fleet-system.json' || -L '/Library/Application Support/MacState/fleet-system.json' || -e '/Library/LaunchDaemons/dev.macstate.fleet-sync.plist' || -L '/Library/LaunchDaemons/dev.macstate.fleet-sync.plist' || -e '/Library/Application Support/MacState/bin/macstatesync' || -L '/Library/Application Support/MacState/bin/macstatesync' ]]; then
    MACSTATE_UNINSTALL_LOCK_HELD=1 /usr/bin/python3 "$script_dir/system-sync-install.py" uninstall --parent-lock-held
fi
/bin/launchctl bootout system/dev.macstate.agent 2>/dev/null || true
/bin/rm -f /Library/LaunchDaemons/dev.macstate.agent.plist
/bin/rm -f /Library/PrivilegedHelperTools/dev.macstate.macstated
# Only remove known artifacts. Preserve any unexpected files for review.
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
    if [[ -d "$base/monitor" && ! -L "$base/monitor" ]]; then
        /bin/rm -f "$base/monitor/activity.json"
        /bin/rmdir "$base/monitor" || true
    fi
    /bin/rmdir "$base" || true
fi
printf 'Removed MacState components. The persistent install lock remains for safe future install/uninstall serialization.\n'
