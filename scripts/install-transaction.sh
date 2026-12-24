#!/bin/bash
# Internal installation primitive. The privileged entry point supplies fixed paths;
# tests can supply private fixture paths and a simulated launchctl.

write_install_marker() {
    local directory="$1" name="$2" payload="$3"
    printf '%b' "$payload" | /usr/bin/python3 "$(dirname "${BASH_SOURCE[0]}")/install-journal.py" write "$directory" "$name"
}

install_file_hash() {
    /usr/bin/shasum -a 256 "$1" | /usr/bin/awk '{print $1}'
}

restore_install_file_for_recovery() {
    local source="$1" target="$2" temp
    temp=$(/usr/bin/mktemp "${target}.macstate.XXXXXXXX") || return 1
    if ! /bin/cp -p "$source" "$temp"; then /bin/rm -f "$temp"; return 1; fi
    if ! /bin/mv -f "$temp" "$target"; then /bin/rm -f "$temp"; return 1; fi
}

recover_install_transaction() {
    local base="$1" daemon="$2" plist="$3" launchctl="$4" owner="$5" group="$6"
    local backup version manifest committed loaded loaded_seen name existed old_hash new_hash current target i rollback_failed seen
    local targets=("$daemon" "$base/bin/macstate" "$base/config.json" "$plist")
    local names=(macstated macstate config.json job.plist)
    local leftovers=() candidate
    for candidate in "$base"/.install-rollback.*; do
        [[ -e "$candidate" || -L "$candidate" ]] && leftovers+=("$candidate")
    done
    (( ${#leftovers[@]} )) || return 0
    (( ${#leftovers[@]} == 1 )) || { printf 'Multiple install journals need manual review.\n' >&2; return 1; }
    backup="${leftovers[0]}"
    [[ -d "$backup" && ! -L "$backup" && $(/usr/bin/stat -f %u "$backup") == $(/usr/bin/id -u "$owner") && $(/usr/bin/stat -f %Lp "$backup") == 700 ]] || {
        printf 'Unsafe install journal needs manual review: %s\n' "$backup" >&2; return 1;
    }
    version="$backup/journal-version" manifest="$backup/manifest" committed="$backup/committed"
    if [[ ! -e "$version" && ! -L "$version" ]]; then
        printf 'Legacy install backup needs manual review: %s\n' "$backup" >&2; return 1
    fi
    [[ -f "$version" && ! -L "$version" && $(/usr/bin/stat -f %u "$version") == $(/usr/bin/id -u "$owner") && $(/usr/bin/stat -f %Lp "$version") == 600 && $(/usr/bin/stat -f %l "$version") == 1 && $(/bin/ls -lde "$version" | /usr/bin/wc -l | /usr/bin/tr -d ' ') == 1 && $(/bin/cat "$version") == 1 ]] || { printf 'Invalid install journal.\n' >&2; return 1; }
    if [[ -e "$committed" || -L "$committed" ]]; then
        [[ -f "$committed" && ! -L "$committed" && $(/usr/bin/stat -f %u "$committed") == $(/usr/bin/id -u "$owner") && $(/usr/bin/stat -f %Lp "$committed") == 600 && $(/usr/bin/stat -f %l "$committed") == 1 && $(/bin/ls -lde "$committed" | /usr/bin/wc -l | /usr/bin/tr -d ' ') == 1 && $(/bin/cat "$committed") == 1 ]] || { printf 'Invalid commit marker.\n' >&2; return 1; }
        /bin/rm -rf "$backup"
        return 0
    fi
    if [[ ! -e "$manifest" && ! -L "$manifest" ]]; then
        # The journal is written before snapshots and before any live change.
        /bin/rm -rf "$backup"
        return 0
    fi
    [[ -f "$manifest" && ! -L "$manifest" && $(/usr/bin/stat -f %u "$manifest") == $(/usr/bin/id -u "$owner") && $(/usr/bin/stat -f %Lp "$manifest") == 600 && $(/usr/bin/stat -f %l "$manifest") == 1 && $(/bin/ls -lde "$manifest" | /usr/bin/wc -l | /usr/bin/tr -d ' ') == 1 ]] || { printf 'Invalid install manifest.\n' >&2; return 1; }
    loaded=0 loaded_seen=0
    seen='|'
    while IFS='|' read -r name existed old_hash new_hash; do
        if [[ "$name" == loaded ]]; then
            [[ "$loaded_seen" == 0 && ( "$existed" == 0 || "$existed" == 1 ) && "$old_hash" == - && "$new_hash" == - ]] || return 1
            loaded="$existed" loaded_seen=1
            continue
        fi
        case "$name" in macstated|macstate|config.json|job.plist) ;; *) printf 'Invalid install manifest entry.\n' >&2; return 1 ;; esac
        [[ "$seen" != *"|$name|"* ]] || { printf 'Duplicate install manifest entry.\n' >&2; return 1; }
        seen="${seen}${name}|"
        [[ "$existed" == 0 || "$existed" == 1 ]] || return 1
        [[ "$new_hash" =~ ^[0-9a-f]{64}$ ]] || return 1
        if [[ "$existed" == 1 ]]; then
            [[ "$old_hash" =~ ^[0-9a-f]{64}$ && -f "$backup/$name" && ! -L "$backup/$name" && $(/usr/bin/stat -f %u "$backup/$name") == $(/usr/bin/id -u "$owner") && $(/usr/bin/stat -f %l "$backup/$name") == 1 && $(/bin/ls -lde "$backup/$name" | /usr/bin/wc -l | /usr/bin/tr -d ' ') == 1 ]] || return 1
            [[ "$(install_file_hash "$backup/$name")" == "$old_hash" ]] || { printf 'Backup content changed: %s\n' "$name" >&2; return 1; }
        else
            [[ "$old_hash" == - ]] || return 1
        fi
        target=''
        for i in 0 1 2 3; do [[ "${names[i]}" == "$name" ]] && target="${targets[i]}"; done
        [[ -n "$target" ]] || return 1
        if [[ -e "$target" || -L "$target" ]]; then
            [[ -f "$target" && ! -L "$target" && $(/usr/bin/stat -f %l "$target") == 1 ]] || { printf 'Refusing unexpected recovery target: %s\n' "$target" >&2; return 1; }
            current=$(install_file_hash "$target")
            [[ "$current" == "$new_hash" || ( "$existed" == 1 && "$current" == "$old_hash" ) ]] || {
                printf 'Recovery target changed outside the interrupted install: %s\n' "$target" >&2; return 1;
            }
        elif [[ "$existed" == 1 ]]; then
            # A missing old target is recoverable from its verified backup.
            :
        fi
    done < "$manifest"
    [[ "$loaded_seen" == 1 && ( "$loaded" == 0 || "$loaded" == 1 ) ]] || { printf 'Install journal is missing service state.\n' >&2; return 1; }
    for name in macstated macstate config.json job.plist; do [[ "$seen" == *"|$name|"* ]] || { printf 'Install journal is incomplete.\n' >&2; return 1; }; done
    if "$launchctl" print system/dev.macstate.agent >/dev/null 2>&1; then
        "$launchctl" bootout system/dev.macstate.agent || return 1
    fi
    rollback_failed=0
    for i in 0 1 2 3; do
        name="${names[i]}" target="${targets[i]}"
        existed=$(awk -F '|' -v key="$name" '$1 == key {print $2}' "$manifest")
        if [[ "$existed" == 1 ]]; then
            restore_install_file_for_recovery "$backup/$name" "$target" || rollback_failed=1
        elif [[ "$existed" == 0 ]]; then
            /bin/rm -f "$target" || rollback_failed=1
        else
            rollback_failed=1
        fi
    done
    if (( loaded && !rollback_failed )); then "$launchctl" bootstrap system "$plist" || rollback_failed=1; fi
    if (( rollback_failed )); then printf 'Interrupted install recovery failed; journal retained at %s\n' "$backup" >&2; return 1; fi
    /bin/rm -rf "$backup"
    printf 'Recovered the previous MacState installation after an interrupted upgrade.\n'
}

verify_install_operator() {
    local existing="$1" prepared="$2" new_uid old_uid
    new_uid=$(/usr/bin/plutil -extract allowedUID raw "$prepared") || { printf 'Prepared operator is missing.\n' >&2; return 1; }
    [[ "$new_uid" =~ ^(0|[1-9][0-9]{0,9})$ ]] && (( new_uid <= 4294967295 )) || {
        printf 'Prepared operator UID is invalid.\n' >&2; return 1;
    }
    if [[ -e "$existing" || -L "$existing" ]]; then
        [[ -f "$existing" && ! -L "$existing" ]] || { printf 'Installed operator configuration is unsafe.\n' >&2; return 1; }
        old_uid=$(/usr/bin/plutil -extract allowedUID raw "$existing") || { printf 'Installed operator is missing.\n' >&2; return 1; }
        [[ "$old_uid" == "$new_uid" ]] || { printf 'Refusing to change the configured operator during upgrade.\n' >&2; return 1; }
    fi
}

check_install_health() {
    local cli="$1" config="$2" sudo_cmd="$3" sleep_cmd="$4" uid result attempt
    uid=$(/usr/bin/plutil -extract allowedUID raw "$config") || return 1
    [[ "$uid" =~ ^(0|[1-9][0-9]{0,9})$ ]] && (( uid <= 4294967295 )) || return 1
    for attempt in 1 2 3; do
        # Exit 2 is a valid report of drift, not an XPC failure.
        if "$sudo_cmd" -u "#$uid" "$cli" status >/dev/null 2>&1; then
            return 0
        else
            result=$?
            if (( result == 2 )); then return 0; fi
        fi
        if (( attempt < 3 )); then "$sleep_cmd" 1; fi
    done
    printf 'New service did not answer the authorized CLI; rolling back.\n' >&2
    return 1
}

install_transaction() (
    set -e
    # The EXIT trap runs after function locals have unwound. These variables
    # belong to this subshell so rollback can still read them when it executes.
    staged="$1" base="$2" daemon="$3" plist="$4" launchctl="$5" owner="$6" group="$7" health_probe="$8"
    targets=("$daemon" "$base/bin/macstate" "$base/config.json" "$plist")
    names=(macstated macstate config.json job.plist)
    modes=(755 755 644 644)
    existed=(0 0 0 0)
    was_loaded=0 changed=0 committed=0
    backup=$(/usr/bin/mktemp -d "$base/.install-rollback.XXXXXXXX")
    /bin/chmod 700 "$backup"

    publish_install_file() {
        local source="$1" target="$2" mode="$3" temp
        temp=$(/usr/bin/mktemp "${target}.macstate.XXXXXXXX") || return 1
        if ! /usr/bin/install -o "$owner" -g "$group" -m "$mode" "$source" "$temp"; then
            /bin/rm -f "$temp"; return 1
        fi
        if ! /bin/mv -f "$temp" "$target"; then /bin/rm -f "$temp"; return 1; fi
    }
    restore_install_file() {
        local source="$1" target="$2" temp
        temp=$(/usr/bin/mktemp "${target}.macstate.XXXXXXXX") || return 1
        if ! /bin/cp -p "$source" "$temp"; then /bin/rm -f "$temp"; return 1; fi
        if ! /bin/mv -f "$temp" "$target"; then /bin/rm -f "$temp"; return 1; fi
    }
    finish_install() {
        local result=$? rollback_failed=0
        trap - EXIT INT TERM
        set +e
        if (( ! committed && changed )); then
            if "$launchctl" print system/dev.macstate.agent >/dev/null 2>&1; then
                "$launchctl" bootout system/dev.macstate.agent >/dev/null 2>&1 || rollback_failed=1
            fi
            for i in 0 1 2 3; do
                if (( existed[i] )); then
                    restore_install_file "$backup/${names[i]}" "${targets[i]}" || rollback_failed=1
                else
                    /bin/rm -f "${targets[i]}" || rollback_failed=1
                fi
            done
            if (( was_loaded && ! rollback_failed )); then
                "$launchctl" bootstrap system "$plist" || rollback_failed=1
            fi
            if (( rollback_failed )); then
                printf 'Install failed and rollback was incomplete. Backup retained at %s\n' "$backup" >&2
            else
                printf 'Install failed; previous files and service state were restored.\n' >&2
            fi
        fi
        if (( ! rollback_failed )); then /bin/rm -rf "$backup"; fi
        if (( ! committed && result == 0 )); then result=1; fi
        exit "$result"
    }
    trap finish_install EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    write_install_marker "$backup" journal-version 1

    # Snapshot every existing item before stopping launchd or replacing a file.
    for i in 0 1 2 3; do
        if [[ -e "${targets[i]}" || -L "${targets[i]}" ]]; then
            [[ -f "${targets[i]}" && ! -L "${targets[i]}" ]] || { printf 'Unsafe installed file: %s\n' "${targets[i]}" >&2; exit 1; }
            [[ $(/usr/bin/stat -f %l "${targets[i]}") == 1 ]] || { printf 'Refusing hard-linked file: %s\n' "${targets[i]}" >&2; exit 1; }
            [[ $(/usr/bin/stat -f %u "${targets[i]}") == $(/usr/bin/id -u "$owner") ]] || { printf 'Wrong file owner: %s\n' "${targets[i]}" >&2; exit 1; }
            file_mode=$(/usr/bin/stat -f %Lp "${targets[i]}")
            (( (8#$file_mode & 8#022) == 0 )) || { printf 'Writable installed file: %s\n' "${targets[i]}" >&2; exit 1; }
            [[ $(/bin/ls -lde "${targets[i]}" | /usr/bin/wc -l | /usr/bin/tr -d ' ') == 1 ]] || { printf 'Installed file has an access control list: %s\n' "${targets[i]}" >&2; exit 1; }
            existed[i]=1
            /bin/cp -p "${targets[i]}" "$backup/${names[i]}"
        fi
    done
    if "$launchctl" print system/dev.macstate.agent >/dev/null 2>&1; then was_loaded=1; fi
    manifest_payload="loaded|$was_loaded|-|-\n"
    for i in 0 1 2 3; do
        new_hash=$(install_file_hash "$staged/${names[i]}") || exit 1
        if (( existed[i] )); then old_hash=$(install_file_hash "$backup/${names[i]}") || exit 1; else old_hash=-; fi
        manifest_payload+="${names[i]}|${existed[i]}|${old_hash}|${new_hash}\n"
    done
    write_install_marker "$backup" manifest "$manifest_payload"
    changed=1
    if (( was_loaded )); then "$launchctl" bootout system/dev.macstate.agent; fi
    for i in 0 1 2 3; do
        publish_install_file "$staged/${names[i]}" "${targets[i]}" "${modes[i]}"
    done
    "$launchctl" bootstrap system "$plist"
    # launchd accepting a job does not prove its executable can answer XPC.
    # Keep the rollback snapshot until the newly installed CLI has checked it.
    "$health_probe" "$base/bin/macstate" "$base/config.json"
    write_install_marker "$backup" committed 1
    committed=1
)
