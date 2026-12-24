#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ $EUID -ne 0 ]]; then echo 'Run with sudo after build.sh and prepare.py.' >&2; exit 1; fi
[[ -f .stage/system/config.json ]] || { echo 'Run python3 scripts/prepare.py as your normal user first.' >&2; exit 1; }
if [[ "${MACSTATE_PREPARED_INSTALL:-0}" != 1 ]]; then
    echo 'Installing existing .stage artifacts; this command does not rebuild. Use ./scripts/install-dev.sh to build and install the current source.' >&2
fi
source ./scripts/install-transaction.sh
# This is intentionally an explicit, reviewable local installer. Not invoked by build/tests.
base='/Library/Application Support/MacState'
for path in "$base" "$base/state" "$base/bin" "$base/monitor" "$base/config.json" \
    "$base/bin/macstate" /Library/PrivilegedHelperTools/dev.macstate.macstated \
    /Library/LaunchDaemons/dev.macstate.agent.plist; do
    [[ ! -L "$path" ]] || { echo "Refusing symlink: $path" >&2; exit 1; }
done
# Do not install through a pre-existing directory that another user can modify.
for path in "$base" "$base/state" "$base/bin" "$base/monitor"; do
    if [[ -e "$path" ]]; then
        [[ -d "$path" && $(/usr/bin/stat -f %u "$path") == 0 ]] || { echo "Unsafe directory: $path" >&2; exit 1; }
        mode=$(/usr/bin/stat -f %Lp "$path")
        (( (8#$mode & 8#022) == 0 )) || { echo "Writable directory: $path" >&2; exit 1; }
        [[ $(/bin/ls -lde "$path" | /usr/bin/wc -l | /usr/bin/tr -d ' ') == 1 ]] || { echo "Directory has an access control list: $path" >&2; exit 1; }
        if [[ "$path" == "$base/state" || "$path" == "$base/monitor" ]]; then
            [[ "$mode" == 700 ]] || { echo "Private directory must have mode 700: $path" >&2; exit 1; }
        fi
    fi
done
[[ -d "$base" ]] || /usr/bin/install -d -o root -g wheel -m 755 "$base"
[[ -d "$base/bin" ]] || /usr/bin/install -d -o root -g wheel -m 755 "$base/bin"
[[ -d "$base/state" ]] || /usr/bin/install -d -o root -g wheel -m 700 "$base/state"
[[ -d "$base/monitor" ]] || /usr/bin/install -d -o root -g wheel -m 700 "$base/monitor"
lock="$base/.install-lock"
if [[ "${MACSTATE_INSTALL_LOCK_HELD:-0}" != 1 ]]; then
    [[ ! -L "$lock" ]] || { echo "Refusing symlinked install lock: $lock" >&2; exit 1; }
    if [[ ! -e "$lock" ]]; then /usr/bin/touch "$lock"; /bin/chmod 600 "$lock"; fi
    [[ -f "$lock" && $(/usr/bin/stat -f %u "$lock") == 0 && $(/usr/bin/stat -f %Lp "$lock") == 600 && $(/usr/bin/stat -f %l "$lock") == 1 && $(/bin/ls -lde "$lock" | /usr/bin/wc -l | /usr/bin/tr -d ' ') == 1 ]] || {
        echo "Unsafe install lock needs manual review: $lock" >&2; exit 1;
    }
    exec /usr/bin/lockf -k -t 0 "$lock" /usr/bin/env MACSTATE_INSTALL_LOCK_HELD=1 /bin/bash "$PWD/$0" "$@"
fi
if [[ -e "$base/.install-lock" || -L "$base/.install-lock" ]]; then
    echo "Legacy install lock needs manual review: $base/.install-lock" >&2; exit 1
fi
stage=''
cleanup_install() {
    if [[ -n "$stage" ]]; then /bin/rm -rf "$stage"; fi
}
trap cleanup_install EXIT
recover_install_transaction "$base" /Library/PrivilegedHelperTools/dev.macstate.macstated \
    /Library/LaunchDaemons/dev.macstate.agent.plist /bin/launchctl root wheel
stage=$(/usr/bin/mktemp -d "$base/.install-stage.XXXXXXXX")
/bin/chmod 700 "$stage"
# Validate private copies so an edited build artifact cannot change after validation.
/usr/bin/install -o root -g wheel -m 700 .stage/bin/macstate "$stage/macstate"
/usr/bin/install -o root -g wheel -m 700 .stage/bin/macstated "$stage/macstated"
/usr/bin/install -o root -g wheel -m 600 .stage/system/config.json "$stage/config.json"
/usr/bin/install -o root -g wheel -m 600 .stage/system/dev.macstate.agent.plist "$stage/job.plist"
/usr/bin/python3 ./scripts/verify-staged-install.py "$stage"
/usr/bin/codesign --verify --strict "$stage/macstate"
/usr/bin/codesign --verify --strict "$stage/macstated"
client_requirement=$(/usr/bin/plutil -extract clientRequirement raw "$stage/config.json")
server_requirement=$(/usr/bin/plutil -extract serverRequirement raw "$stage/config.json")
/usr/bin/codesign --verify --strict -R "=$client_requirement" "$stage/macstate"
/usr/bin/codesign --verify --strict -R "=$server_requirement" "$stage/macstated"
verify_install_operator "$base/config.json" "$stage/config.json"

verify_install_health() {
    check_install_health "$1" "$2" /usr/bin/sudo /bin/sleep
}
install_transaction "$stage" "$base" /Library/PrivilegedHelperTools/dev.macstate.macstated \
    /Library/LaunchDaemons/dev.macstate.agent.plist /bin/launchctl root wheel verify_install_health
printf 'Installed MacState. Run ./scripts/macstate.sh status as the user who prepared the build.\n'
