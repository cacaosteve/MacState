# Demonstrating enforcement and authority

## Run the automated user-session demo

From the MacState project directory:

```sh
./scripts/lab-test.sh
```

This runs as your current non-root account. It does not demonstrate that the account lacks administrator group membership, nor does it install the root service. The same signed CLI and daemon are used throughout. The script creates a fresh launchd service name for each run, unloads its temporary jobs on exit, and leaves evidence in `~/Library/Caches/MacStateLab/run-<uid>/`.

## Three-minute presentation

1. **Show the fixed authority.** Explain that the approved filename and contents are compiled into the daemon's policy. Its trusted configuration selects the directory and operator UID. The CLI can request `status` and `reconcile`; it cannot install a new policy or select a target.
2. **Show autonomous repair.** The script changes only mode to `0644`, leaves no CLI running, waits for the timer, and reads `timer.json`. Find the timer's `repaired` event: before mode `0644`, after mode `0600`, reason `permissions`. UID, GID, size, link count, inode, and modification time are included. No file content is logged.
3. **Show a no-op.** In `unchanged.json`, the manual event's before/after metadata are identical, including inode and nanosecond modification time. The preceding repair appears in `repaired.json`.
4. **Show the legitimate CLI's limits.** `set-policy` and a caller-supplied `--path` are rejected by argument parsing. Their diagnostics are in `policy-error.txt` and `path-error.txt`. The XPC contract independently has no policy-setting or path argument.
5. **Try a forged client configuration.** `forged-target.json` points to a decoy directory while retaining the real service name and signature pins. Reconciliation still checks the daemon's approved target. The decoy's marker stays untouched. Client configuration does not become daemon policy.
6. **Separate identity from authorization.** A second running listener uses the same authentic signed binaries but authorizes another UID. The legitimate CLI, launched under the current UID, is rejected. `uid-error.txt` records the transport failure and `denied-job.txt` confirms the listener was running. This exercises the UID gate; it does not require creating another OS account. A differently signed client and incorrectly pinned server are also rejected separately.
7. **Show a clear refusal.** `symlink.json` records `failure.stage: inspection`, `replacementCommitted: false`, and `failure.metadata.kind: symlink`. The destination stays untouched. Finally, the script kills the primary daemon and confirms launchd restarts it.

The script asserts each outcome; the PASS message is not a substitute for checks.

## How to read an error event

A failure after replacement can look like this abbreviated example (the lab does not induce this failure; a unit test injects it):

```json
{
  "outcome": "error",
  "failure": {
    "stage": "syncDirectory",
    "message": "injected failure",
    "replacementCommitted": true
  },
  "before": {"compliant": false, "reasons": ["contents"]},
  "after": {"compliant": true, "reasons": []}
}
```

The named file changed, but the operation did not complete its durability check. Do not interpret an error as proof that no mutation occurred. If the after inspection itself fails, the event carries `afterInspectionError` and omits the unavailable after observation.

## Repeat with the installed root service

After separately installing the LaunchDaemon using README instructions, run the CLI as the configured account without sudo. Use administrative access only to introduce drift:

```sh
sudo /bin/chmod 644 "/Library/Application Support/MacState/state/managed.json"
sleep 12
./scripts/macstate.sh status
./scripts/macstate.sh reconcile
```

For a real standard-user demonstration, an administrator installs artifacts prepared for that standard user's UID. Run the CLI from that standard account and show that status/reconciliation succeed, policy/path changes are unavailable, and direct writes to the root-owned policy artifacts are denied. Do not use the root CLI as a substitute: root is rejected too unless it is the configured UID. Root deployment and a real second-account session have not been exercised on this machine.
