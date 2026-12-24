# Optional system-domain fleet reporting

The installed MacState app normally starts fleet sync as a user LaunchAgent, so check-ins stop at logout. This optional development setup registers a short-lived system LaunchDaemon that runs as the **same non-root operator** configured for the local policy service. It is intended to continue checking in without a logged-in GUI session. The root policy daemon remains separate and continues enforcing its fixed file policy offline.

This is an experimental local installer. The system-domain job, reboot, and actual logout have not yet been verified on this Mac. It still uses the operator's owner-only `~/Library/Application Support/MacStateFleet` directory, not a dedicated service identity or hardware-backed credential. The device credential is stored in the user's login Keychain with `AfterFirstUnlockThisDeviceOnly` accessibility. Reporting before the account's first unlock after reboot is therefore not supported; whether the system-domain helper can read the Keychain item after logout still needs a live test. If the home directory or its network trust configuration is unavailable before login, reporting may also fail until it becomes available. A local administrator or that user can access the credential. Monitor the dashboard for missing check-ins.

## Prepare and install

First install and verify the root policy service as described in the main README. Build the current **MacState Endpoint Security** scheme and install the **current signed MacState app** in `/Applications`; older app builds do not recognize the handover. The system installer copies the sync helper directly from that signed app bundle. It does not use the separately built `.stage` helper, because the Keychain item must authorize the same signed executable identity that completed enrollment.

Review `scripts/system-sync-install.py`, then authorize the system registration:

```sh
sudo /usr/bin/python3 scripts/system-sync-install.py install
```

The installer reads the operator UID from the existing root-owned policy configuration, verifies the installed app and helper team signature and identifiers, checks that the account exists, copies the helper without changing its signature, and probes its `scheduled` command in a disposable directory as that user. It installs the helper and launchd property list in root-owned system locations. The job specifies the operator's account name and an expected UID; if the name is later reassigned to a different UID, the helper refuses to open the fleet directory.

Open MacState, select **Installed service**, and choose **Reconnect**. This removes the old login-agent registration and stops its running job before handing reporting to the system job. Until that handover, the previous login agent may hold the private-store lock and prevent the scheduled job from reporting. If a scheduled check-in is in progress, the app retries the lock for up to about a minute. If the job is missing or the root-owned marker is unsafe, the app reports the problem rather than silently switching.

Confirm a new check-in in the app and server dashboard. A registered launchd job can be between runs, so `launchctl print system/dev.macstate.fleet-sync` may legitimately show `not running` even when it is registered. A job being registered alone does not prove it can reach the server or read the user directory. Testing a real logout and reboot requires a separate maintenance window; do not assume either worked merely because the job loaded.

## Scheduling and offline behavior

launchd wakes the helper approximately every 15 seconds. Each invocation exits after at most one check-in and releases the private-store lock. The helper skips a new snapshot until the last successful server-acknowledged interval has elapsed; launchd's cadence can make the check-in later. A pending snapshot is retried after its persisted exponential backoff, using the same batch ID and bytes. Backoff survives individual job exits and clears after a successful acknowledgment. A backward clock change cannot defer a retry indefinitely. If no enrollment exists, the job exits without contacting the server.

The job leaves process type at launchd's default rather than explicitly requesting background priority. This helps avoid starving short check-ins under sustained CPU load, but launchd and system load can still delay them; the interval is not a deadline.

The system job and user-facing commands share the existing exclusive lock. Enrollment, rebind, or disconnect can briefly wait while a check-in finishes. Disconnect removes local enrollment and pending data but does not remove the administrator-installed system registration; subsequent scheduled runs do nothing until another enrollment is created. Revoke the device in the dashboard separately.

After a scheduled check-in fails, the app shows the number of consecutive failures and either the earliest retry time or that the job is eligible at its next scheduled run. This information comes from the last saved status; it is not proof that launchd will run on time. If the helper cannot write that status, it leaves existing state intact and emits a generic message without device details or credentials to the macOS unified log. Scheduled failures that occur before a status can be written also emit a generic message. To inspect recent messages:

```sh
/usr/bin/log show --last 1h --style compact --predicate 'subsystem == "dev.macstate.fleet-sync" AND category == "reporting"'
```

These log messages do not identify the underlying failure; inspect the local state and permissions and the dashboard's last contact. Logging is best effort, and the app may temporarily show an older status if the helper cannot update it.

## Upgrade, recovery, and removal

To update the system helper, build and install the new signed app, then run the install command again. The installer snapshots the previous helper, launchd plist, and marker in a private transaction journal before stopping the job. It shares the persistent root-owned `.install-lock` with the main LaunchDaemon installer, so both installers serialize changes to the common configuration. The OS releases the advisory lock after process termination or reboot. On the next install or uninstall, an interrupted journal is checked against the old backups and expected file hashes; the previous files and launchd state are restored before continuing. If a file changed outside that transaction, the journal is invalid, or rollback cannot finish, the installer stops and retains the backup for review. Legacy rollback directories and `.fleet-sync-lock` directories from before journaling still need manual review. The installer verifies that launchd accepted the registration, not that a network check-in succeeded.

To remove only system reporting while preserving enrollment and the root policy service:

```sh
sudo /usr/bin/python3 scripts/system-sync-install.py uninstall
```

Then choose **Reconnect** in the app to return to the user-session LaunchAgent. The main `sudo ./scripts/uninstall.sh` removes the system reporting registration first if present; disconnect the fleet enrollment separately as the user if its private files should also be removed. If the policy configuration has already been removed or a rollback is incomplete, the installer will refuse to guess; inspect the registered job and root-owned files before recovery.

The job's `UserName` and system-domain behavior follow [launchd.plist(5)](https://keith.github.io/xcode-man-pages/launchd.plist.5.html). Apple distinguishes [system daemons from user-session agents](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/DesigningDaemons.html); privacy protections and account availability still apply.
