#!/bin/bash
# Exercise real launchd + XPC without installing a root daemon or leaving a job loaded.
set -euo pipefail
cd "$(dirname "$0")/.."
[[ $EUID -ne 0 ]] || { echo 'Run the lab as your normal user.' >&2; exit 1; }
lab_root="$HOME/Library/Caches/MacStateLab"
mkdir -p "$lab_root"
chmod 700 "$lab_root"
MACSTATE_SCRATCH_PATH="$lab_root/build" ./scripts/build.sh
lab="$lab_root/run-$UID"
mkdir -p "$lab"
chmod 700 "$lab"
name="dev.macstate.lab.$UID.$(date +%s).$$"
cp .stage/bin/macstate "$lab/macstate"
cp .stage/bin/macstated "$lab/macstated"
python3 scripts/prepare.py --lab --lab-directory "$lab" --lab-service-name "$name"
domain="gui/$UID"
plist="$lab/$name.plist"
client="$PWD/.stage/bin/macstate"
cleanup() {
    if [[ -n ${log_pid:-} ]] && kill -0 "$log_pid" 2>/dev/null; then
        kill -INT "$log_pid" 2>/dev/null || true
        wait "$log_pid" 2>/dev/null || true
    fi
    launchctl bootout "$domain/$name" 2>/dev/null || true
    launchctl bootout "$domain/$name.denied" 2>/dev/null || true
}
trap cleanup EXIT
cleanup
# Do not let a previous run's diagnostics make this startup look different.
: > "$lab/first.json"
: > "$lab/startup-error.txt"
: > "$lab/launchd-status.txt"
launchctl bootstrap "$domain" "$plist"
# Confirm the daemon registered its Mach listener before making a bounded XPC request.
# Repeating a 10-second CLI timeout cannot make an inactive endpoint healthy.
ready=0
for attempt in {1..80}; do
    launchctl print "$domain/$name" > "$lab/launchd-status.txt" 2>&1 || break
    if awk -v service="$name" 'index($0, "\"" service "\" = {") { inside=1; next }
        inside && /active = 1/ { found=1; exit }
        inside && /}/ { exit }
        END { exit !found }' "$lab/launchd-status.txt"; then
        if "$client" --lab-config "$lab/config.json" reconcile > "$lab/first.json" 2> "$lab/startup-error.txt"; then
            ready=1
        fi
        break
    fi
    sleep 0.25
done
[[ $ready -eq 1 ]] || {
    if [[ -s "$lab/startup-error.txt" ]]; then cat "$lab/startup-error.txt" >&2; fi
    if [[ -s "$lab/launchd-status.txt" ]]; then
        echo 'Lab daemon did not register an active Mach endpoint:' >&2
        cat "$lab/launchd-status.txt" >&2
    else
        echo 'Lab daemon launchd job could not be inspected after bootstrap.' >&2
    fi
    exit 1
}
# Change only permissions: the record must show 0644 -> 0600.
chmod 644 "$lab/state/managed.json"
"$client" --lab-config "$lab/config.json" reconcile > "$lab/repaired.json"
"$client" --lab-config "$lab/config.json" reconcile > "$lab/unchanged.json"
"$client" --lab-config "$lab/config.json" --summary status > "$lab/summary.txt"
# Stream debug records live: `log show` may omit debug events after the fact.
# Keep the capture in the user-private lab directory and stop it immediately
# after the read-only burst.
log_pid=""
/usr/bin/log stream --level debug --style compact \
    --predicate 'subsystem == "dev.macstate" AND category == "reconciliation"' \
    > "$lab/xpc-load-log.txt" 2> "$lab/xpc-load-log-error.txt" &
log_pid=$!
sleep 1
if ! kill -0 "$log_pid" 2>/dev/null; then
    wait "$log_pid" 2>/dev/null || true
    log_pid=""
fi
# Run a bounded, read-only burst through the real CLI and launchd Mach service.
# Preserve logs even when a request fails so a timeout can be classified later.
if python3 scripts/xpc-load-test.py --client "$client" --config "$lab/config.json" \
    --output "$lab/xpc-load.json" > "$lab/xpc-load-summary.txt" 2> "$lab/xpc-load-error.txt"; then
    load_status=0
else
    load_status=$?
fi
if [[ -n $log_pid ]]; then
    kill -INT "$log_pid" 2>/dev/null || true
    wait "$log_pid" 2>/dev/null || true
    log_pid=""
fi
if [[ -s "$lab/xpc-load-log.txt" ]]; then
    accepted=$(grep -c 'Accepted XPC transport' "$lab/xpc-load-log.txt" || true)
    arrived=$(grep -c 'Received XPC status request' "$lab/xpc-load-log.txt" || true)
    slow=$(grep -c 'Slow status:' "$lab/xpc-load-log.txt" || true)
    printf 'Live XPC diagnostics: accepted=%s method-arrival=%s slow-queue/work=%s; %s\n' \
        "$accepted" "$arrived" "$slow" "$lab/xpc-load-log.txt"
else
    printf 'Live XPC diagnostics unavailable; see %s\n' "$lab/xpc-load-log-error.txt"
fi
if [[ $load_status -ne 0 ]]; then
    cat "$lab/xpc-load-summary.txt" >&2 || true
    cat "$lab/xpc-load-error.txt" >&2 || true
    echo "XPC load workload failed; private diagnostics are in $lab" >&2
    exit "$load_status"
fi
cat "$lab/xpc-load-summary.txt"
# No command exists to change approved policy or choose a path.
if "$client" --lab-config "$lab/config.json" set-policy > /dev/null 2> "$lab/policy-error.txt"; then
    echo 'FAIL: policy mutation command accepted' >&2; exit 1
fi
if "$client" --lab-config "$lab/config.json" reconcile --path "$lab/victim" > /dev/null 2> "$lab/path-error.txt"; then
    echo 'FAIL: caller-selected path accepted' >&2; exit 1
fi
# Changing the CLIENT's copy of configuration cannot change the daemon's target.
python3 - "$lab" "$plist" <<'CHECK'
import json, pathlib, plistlib, sys
p=pathlib.Path(sys.argv[1]); c=json.loads((p/'config.json').read_text())
decoy=p/'decoy'; decoy.mkdir(exist_ok=True)
(decoy/'managed.json').write_text('outside approved policy\n')
c['stateDirectory']=str(decoy)
(p/'forged-target.json').write_text(json.dumps(c))
# Reuse the genuine signed binaries, but configure a second listener to authorize
# another UID. Its refusal proves signature identity alone does not grant access.
c=json.loads((p/'config.json').read_text()); c['allowedUID'] += 1
c['serviceName'] += '.denied'
(p/'denied-config.json').write_text(json.dumps(c))
job=plistlib.loads(pathlib.Path(sys.argv[2]).read_bytes())
job['Label']=c['serviceName']; job['MachServices']={c['serviceName']:True}
job['ProgramArguments'][-1]=str(p/'denied-config.json')
(p/'denied.plist').write_bytes(plistlib.dumps(job))
CHECK
"$client" --lab-config "$lab/forged-target.json" reconcile > "$lab/forged-target-result.json"
launchctl bootstrap "$domain" "$lab/denied.plist"
# Give the second daemon a startup cycle; verify it is running before attributing rejection to UID.
sleep 1
launchctl print "$domain/$name.denied" > "$lab/denied-job.txt"
if "$client" --lab-config "$lab/denied-config.json" status > /dev/null 2> "$lab/uid-error.txt"; then
    echo 'FAIL: legitimate signed CLI bypassed UID authorization' >&2; exit 1
fi
launchctl bootout "$domain/$name.denied"
cp "$client" "$lab/rogue"
codesign --force --sign - --options runtime --identifier dev.macstate.rogue "$lab/rogue"
if "$lab/rogue" --lab-config "$lab/config.json" status > "$lab/rogue.json" 2> "$lab/rogue-error.txt"; then
    echo 'FAIL: wrong-signature client accepted' >&2; exit 1
fi
# Client must also reject an incorrectly pinned server.
python3 - "$lab" <<'CHECK'
import json, pathlib, sys
p=pathlib.Path(sys.argv[1]); c=json.loads((p/'config.json').read_text())
c['serverRequirement']='cdhash H"'+'0'*40+'"'
(p/'bad-server.json').write_text(json.dumps(c))
CHECK
if "$client" --lab-config "$lab/bad-server.json" status > /dev/null 2> "$lab/server-error.txt"; then
    echo 'FAIL: wrong-signature server accepted' >&2; exit 1
fi
# A symlink must cause a visible error without touching its destination.
printf 'untouched\n' > "$lab/victim"
rm "$lab/state/managed.json"
ln -s "$lab/victim" "$lab/state/managed.json"
if "$client" --lab-config "$lab/config.json" reconcile > "$lab/symlink.json"; then
    echo 'FAIL: symlink not refused' >&2; exit 1
fi
rm "$lab/state/managed.json"
"$client" --lab-config "$lab/config.json" reconcile > /dev/null
# Verify timer recovery, followed by launchd recovery after a crash.
# No CLI is running while the timer restores this permission-only drift.
chmod 644 "$lab/state/managed.json"
sleep 12
"$client" --lab-config "$lab/config.json" status > "$lab/timer.json"
launchctl kill SIGKILL "$domain/$name"
sleep 12
"$client" --lab-config "$lab/config.json" status > "$lab/restarted.json"
python3 - "$lab" <<'CHECK'
import json, pathlib, sys
p=pathlib.Path(sys.argv[1])
read=lambda name: json.loads((p/name).read_text())
assert read('repaired.json')['repaired'] is True
manual=read('repaired.json')['events'][-1]
assert manual['before']['metadata']['mode']=='0644'
assert manual['after']['metadata']['mode']=='0600'
assert manual['details']==['permissions']
no_op=read('unchanged.json')['events'][-1]
assert no_op['before']['metadata']==no_op['after']['metadata']
assert no_op['before']['metadata']==manual['after']['metadata']
assert (p/'decoy/managed.json').read_text()=='outside approved policy\n'
assert read('forged-target-result.json')['observation']['compliant']
assert (p/'policy-error.txt').read_text()
assert (p/'path-error.txt').read_text()
assert (p/'uid-error.txt').read_text()
assert 'state = running' in (p/'denied-job.txt').read_text()
assert read('unchanged.json')['repaired'] is False
summary=(p/'summary.txt').read_text()
assert 'Policy: compliant' in summary and 'Managed file: mode 0600' in summary
assert 'Recent activity:' in summary and not summary.lstrip().startswith('{')
assert read('symlink.json')['error']
unsafe=read('symlink.json')['events'][-1]['failure']
assert unsafe['stage']=='inspection'
assert unsafe['metadata']['kind']=='symlink'
assert unsafe['replacementCommitted'] is False
assert (p/'victim').read_text() == 'untouched\n'
assert read('timer.json')['observation']['compliant']
timer=next(e for e in reversed(read('timer.json')['events']) if e['trigger']=='timer' and e['outcome']=='repaired')
assert timer['before']['metadata']['mode']=='0644'
assert timer['after']['metadata']['mode']=='0600' 
assert read('restarted.json')['observation']['compliant']
assert any(e['trigger']=='startup' for e in read('restarted.json')['events'])
assert (p/'rogue-error.txt').read_text()
assert (p/'server-error.txt').read_text()
print('PASS: before/after metadata, no-op inode/mtime, CLI authority limits, UID rejection, bidirectional signature rejection, symlink failure stage, timer, crash recovery')
print('Timer repair: mode '+timer['before']['metadata']['mode']+' -> '+timer['after']['metadata']['mode'])
print('Authority: fixed-policy enforcement allowed; policy/path mutation unavailable; forged target ignored; unconfigured UID rejected.')
CHECK
