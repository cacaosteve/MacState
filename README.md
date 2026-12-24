# MacState

MacState is available under the [MIT License](LICENSE). Third-party dependencies have their own licenses. Building and distributing the optional Endpoint Security extension also requires the appropriate Apple capabilities and signing.

A free and open-source macOS fleet visibility project. Its Swift agent reports device inventory and security posture to a self-hosted Vapor/PostgreSQL control plane, while a separate LaunchDaemon and authenticated XPC service demonstrate narrow, reliable local policy enforcement. The dashboard supports enrollment, check-ins, policy history, and actionable device alerts; the agent queues reporting while offline and continues local enforcement.

Requires macOS 13+, Xcode command line tools with Swift 5.9+, and Python 3 for preparing artifacts and running the lab test. Built and tested here with Swift 6.4.2 on Apple Silicon. Intel and older macOS runtime behavior have not been tested.

## Local web dashboard and enrollment

The Vapor/Postgres server is implemented and connected to the Mac demo. Open **http://127.0.0.1:8787**. Login email: `admin@macstate.local`; the generated password is `ADMIN_PASSWORD` in `.local/runtime.json` (private and ignored by Git).

Start with `python3 scripts/server-start.py`; stop with `./scripts/server-stop.sh`. Postgres runs in OrbStack's dedicated `macstate-control` Docker Compose project, with its own volume and localhost port 55432. The web service runs natively at localhost port 8787. Existing databases/services are untouched.

Rebuild the MacState Xcode scheme for the **Fleet connection** panel. Create a one-time token in the dashboard, then enter it with the server URL in the app and select **Enroll & connect**. The current demo is already enrolled as **Development Mac**. It reports the MacState agent version, fixed managed-file policy, and read-only macOS version, hardware model, FileVault and firewall facts. The server dashboard and CSV inventory show the reported agent version so mixed deployments are visible. Administrators can set FileVault, firewall, minimum macOS, and minimum stable MacState agent version requirements in the dashboard and policy groups; these requirements flag devices needing attention and do not change settings or install updates on a Mac.

See `Server/README.md` for the API, enrollment/security model, offline behavior, and verification commands. For a separate HTTPS server with persistent PostgreSQL, see the [self-hosting guide](Server/SELF_HOST.md); it is an evaluation setup, not yet a hardened public deployment. See [Releasing MacState](docs/RELEASING.md) for the notarized standard-app release steps and the separate Endpoint Security gate.

After enrollment completes, the Mac sync helper stores the device bearer credential in the user's local login Keychain. Its state file keeps only connection metadata. An interrupted enrollment keeps its retry request in the private state directory until resumed or discarded; existing enrolled credentials migrate to Keychain on first use.

## Run the SwiftUI app in Xcode

1. Open **MacState.xcodeproj** (not Package.swift).
2. Select the **MacState** scheme and **My Mac**, then press **⌘R**.
3. Leave **Local demo** selected and click **Start demo service**.

Xcode automatically builds and ad hoc signs the bundled CLI and daemon. Helper products use the separate `~/Library/Caches/MacStateXcodeHelpers` SwiftPM scratch directory, outside the source checkout; set `MACSTATE_XCODE_HELPER_SCRATCH_PATH` to another absolute path if needed. This avoids slow debug-symbol processing when the project lives under Documents. No Apple Developer account, Endpoint Security entitlement, root installation, or terminal setup is needed for the local demo. Initial helper compilation can take a little longer.

The window displays live compliance, current file metadata, and recent events. **Refresh** requests status, and **Reconcile** requests enforcement of the fixed policy. Status refreshes every three seconds; the daemon reconciles every ten seconds. Expand **Before and after** on an event to inspect modes, owner/group, size, and inode. Error events identify the failed stage and whether replacement already happened.

The demo is a user LaunchAgent. It stores its own configuration and managed file in `~/Library/Application Support/MacStateDemo`, and keeps enforcing if you close the window or quit the app. Use **Stop demo service** to unload it. **Restart demo service** refreshes the exact signature pins after an Xcode rebuild. Recent events remain in memory and reset when the daemon restarts.

An optional [system reporting job](docs/SYSTEM_REPORTING.md) is available for check-ins outside the login session; its actual logout and reboot behavior remains unverified.

Choose **Installed service** to connect to a separately installed root LaunchDaemon. The app invokes the installed CLI in that mode; the existing operator UID and signature checks still apply. The app does not install a root service, edit approved policy, or expose a path-writing API.

To repeat the app-model lifecycle checks without interacting with the window, run `./scripts/app-smoke-test.sh`. It creates an isolated test agent and unloads it before returning.

The app is an unprivileged SwiftUI front end to the signed CLI. It reads its JSON replies; that CLI establishes the authenticated XPC connection. GUI rebuilds therefore do not require broadening the daemon's client requirement. Demo helper pins are calculated with Security.framework from the bundled binaries. `App/AgentClient.swift` owns the connection/lifecycle and fleet-enrollment code; `App/MacStateApp.swift` owns the UI. The Xcode app target compiles the same `Contract.swift` definitions as the Swift package.

## See which process changed the installed file

Use the **MacState Endpoint Security** scheme for the optional signed app. Its **File activity** tab shows the process name, PID, code-signing identifier and team when macOS provides them, operation and event time for the installed `managed.json`. The **Policy** tab still shows drift, repairs and verification. The monitor keeps up to 100 operations in a root-owned, mode-0700 directory with a mode-0600 file. The app reads them through the authenticated extension XPC service. It leaves the demo file, daemon and fleet reporting alone.

See [Endpoint Security setup and live check](docs/ENDPOINT_SECURITY.md) for development provisioning, activation, Full Disk Access, and a permission-change demonstration. The [MDM deployment guide](docs/MDM_DEPLOYMENT.md) contains a constrained system-extension profile template and the separate Full Disk Access requirements; it is not yet validated with a distribution-signed app or a real MDM service. The ordinary **MacState** scheme remains the quickest way to run the local demo.

### Install or update the signed app

After configuring your Apple development team and Endpoint Security capability as described in the setup guide, build the signed scheme and install it as your normal Mac user:

```sh
xcodebuild -project MacState.xcodeproj -scheme 'MacState Endpoint Security' -configuration Debug -derivedDataPath .build/EndpointSigned build
python3 scripts/install-signed-app.py --source '.build/EndpointSigned/Build/Products/Debug/MacState Endpoint Security.app'
```

The installer verifies the host, helper and extension signatures, matching team and bundle identifiers, and the extension entitlement. For an existing installation, it atomically swaps the app and retains the previous signed bundle in a private hidden directory under `/Applications`; the command prints that location. It requests a restart only when the loaded login-session fleet job and its registration match this app. Confirm a new check-in afterward, and quit and reopen any already-running MacState window. If the job cannot be safely identified, reconnect from the app instead. The installer does not install or upgrade the root policy daemon, update the optional system reporting helper, activate an extension, or grant Full Disk Access. These remain separate steps and macOS approvals. If the Mac is offline, a successful restart request does not establish connectivity.

This is a local development installation, not a notarized distribution package. A force kill or crash can leave a private `.MacState-app-update-*` directory under `/Applications`; inspect it before deleting it. A failed ordinary update attempts to restore the previous bundle and restart the old helper; if rollback is incomplete, the command reports the retained directory. Backups are not removed automatically. A fork using a different host identifier must reconfigure the Xcode identifiers, signing group, and `MonitorIdentity.hostID` in source; it can then supply `--bundle-id` to the installer. Its extension identifier must be that host identifier followed by `.endpoint`.

The standard app and Endpoint Security extension have separate release gates. The regular **MacState** app can be signed with the Developer ID Application identity without the system-extension profiles or Developer ID Installer certificate. Once the notarytool credentials are stored, prepare a universal, notarized app ZIP with `scripts/release-standard-app.sh`; set `MACSTATE_DEVELOPER_ID_APPLICATION`, `MACSTATE_DEVELOPMENT_TEAM`, and optionally `MACSTATE_NOTARY_PROFILE` and `MACSTATE_RELEASE_OUTPUT_DIR`. The script archives the standard app, verifies the same Developer ID team on the app and all three helpers, submits the archive to Apple's notary service, staples the ticket, checks it with Gatekeeper, and only then writes a versioned ZIP and SHA-256. It refuses to publish if the notary profile is missing or any verification fails. The archive is the user-session app and helper set; it does not install the root LaunchDaemon or include File Activity.

Run `python3 scripts/release-preflight.py --product standard-app` to check the regular app's certificate and notary credential. The Endpoint Security release gate remains `python3 scripts/release-preflight.py --product endpoint-security`; it also requires the system-extension capability profiles and Developer ID Installer certificate. Profile refresh needs a working Xcode account session. On this Mac the ordinary app and helpers have been archived with Developer ID and secure timestamps, but the notary profile is missing, so no distributable ZIP has been produced or accepted by Gatekeeper. The Endpoint Security scheme still uses development signing and has no current Developer ID capability profiles.

## Start with the lab

Contributing a change? See [CONTRIBUTING.md](CONTRIBUTING.md) for local validation, integration requirements, and credential-handling guidance.

GitHub Actions is disabled for this repository and the workflow is manual-dispatch-only in source, so pushes, pull requests, and tags do not start hosted jobs. The workflow definition includes Swift, Vapor, Python, Xcode, and Linux server checks, but they must be run locally unless an administrator deliberately re-enables and dispatches GitHub Actions. It does not activate Endpoint Security or produce notarized releases.

```sh
swift test
./scripts/lab-test.sh
```

The lab builds and signs the helpers, then runs the daemon, configuration, managed file, and JSON reports from the private `~/Library/Caches/MacStateLab/` directory. It loads a temporary LaunchAgent in your GUI login session, exercises real XPC and launchd, and unloads both temporary jobs using an EXIT trap. Each run gets a fresh Mach service name so crash-restart checks cannot collide with launchd state from an earlier run. Timer and restart checks wait about 25 seconds; first-build and macOS signature initialization can take longer. The lab changes no system configuration and installs no root service. It requires an active GUI login session. Build outputs are also copied to `.stage/bin/`; `.stage/` is ignored by Git.

The LaunchAgent is a test harness. The actual installation below uses a root LaunchDaemon with the same service implementation.

## Install the LaunchDaemon

Run the single development install or upgrade command as your normal account. It builds and signs the helper binaries, prepares configuration for your UID, then requests administrator authorization for the transactional installer. Installation starts a persistent service that reconciles every ten seconds. It manages only its own `managed.json` file.

```sh
./scripts/install-dev.sh
./scripts/macstate.sh status
./scripts/macstate.sh reconcile
```

The lower-level steps remain available when you need to review or run them separately: `./scripts/build.sh`, `python3 scripts/prepare.py`, then `sudo ./scripts/install.sh`. The last command installs the existing `.stage` contents and does not build; it prints that distinction when used directly. The build scratch directory defaults to `~/Library/Caches/MacStateBuild`; set `MACSTATE_SCRATCH_PATH` to an absolute path to override it. Signed staging binaries still go to the ignored `.stage/bin/` directory.

The installed CLI runs without sudo. The daemon accepts the configured operator UID only, including for status. Running the CLI as root will be rejected unless UID 0 was explicitly configured; do not prepare as root.

Installed files:

| Path | Purpose |
| --- | --- |
| `/Library/LaunchDaemons/dev.macstate.agent.plist` | launchd job and Mach service registration |
| `/Library/PrivilegedHelperTools/dev.macstate.macstated` | root daemon |
| `/Library/Application Support/MacState/bin/macstate` | root-owned, unprivileged client executable |
| `/Library/Application Support/MacState/config.json` | UID, signature pins, timer interval, service name, state directory |
| `/Library/Application Support/MacState/state/managed.json` | the only managed file |

This is a development LaunchDaemon installer. Rebuilding changes the pinned hashes, so rerun `./scripts/install-dev.sh` for an upgrade. Before an upgrade, the installer checks the staged signatures and fixed launchd job, refuses an unexpected change of operator, and snapshots the existing installation. After launchd loads the replacement, the installer checks that the authorized operator's CLI can receive a status response; a valid report of drift counts as a response. If a normal install step, launchd bootstrap, or that health check fails, it attempts to restore the prior files and loaded state. It leaves the managed state and monitor history in place. Existing connections during an update are not preserved. The health-checked root upgrade has now completed successfully on the development Mac.

The installer holds a persistent root-owned `.install-lock` file with an advisory lock, so a force kill or reboot releases the lock without leaving a stale lock directory. It records a private transaction manifest before changing live files. On the next install, a journal without a commit marker is checked against the old backups and staged-file hashes, then the prior files and service state are restored before the new install proceeds. If a target changed to content outside that transaction, the journal is malformed, or rollback cannot complete, the installer stops and retains the backup for review. A committed journal is cleaned up on the next run. Legacy rollback directories created before journaling still require manual review. Release scripts and a distribution guide are present, but notarized distribution is not ready: the standard app needs a saved `notarytool` Keychain profile; the Endpoint Security package also needs a Developer ID Installer identity and Developer ID provisioning profiles for both bundle IDs. Run `scripts/release-preflight.py` for a fresh local check. The MDM profile template is documented in [MDM deployment](docs/MDM_DEPLOYMENT.md); live MDM deployment remains unverified.

For intermittent policy-service delays, the source daemon records operations taking at least two seconds, separating time waiting on its serial queue from time spent on inspection or reconciliation. These timing records contain operation names and durations, not file contents or caller data. Request-arrival records are debug-level; they are visible when debug logging is enabled for the subsystem. A request that never reaches the daemon will have no corresponding arrival record, and an operation that never finishes cannot yet produce a completed timing record. These diagnostics take effect only after rebuilding and installing the daemon; an already installed older build does not gain them automatically.

For a repeatable comparison with a temporary user-session service, build the signed lab binaries and run `python3 scripts/compare-xpc.py`. The script sends paired read-only status requests to the installed and temporary services, prints timings and outcomes, then unloads the temporary job. It does not identify the cause by itself: the services differ in privilege, configuration, and state-directory location.

## Watch a repair

After installation, introduce permission drift:

```sh
sudo /bin/chmod 644 "/Library/Application Support/MacState/state/managed.json"
# No CLI process is running while the daemon repairs this on its own.
sleep 12
./scripts/macstate.sh status
./scripts/macstate.sh --summary status
./scripts/macstate.sh reconcile
```

`--summary status` prints a short terminal view with compliance, file metadata, retained event counts, and the latest event. Plain `status` remains the complete JSON report for scripts and the GUI.

Find the timer event: `before.metadata.mode` should be `0644`, `after.metadata.mode` should be `0600`, and `details` should contain only `permissions`. The manual reconciliation should report `repaired: false`; its before/after inode and modification timestamps should be identical. A status report's own `repaired` flag is false because status never repairs; look at its events for the timer's work.

The lab asserts all of this automatically, then tests the CLI authority limits described in `docs/DEMO.md`. Inspect system logs with:

```sh
log show --last 5m --predicate 'subsystem == "dev.macstate"' --style compact
```

A successful policy is a regular file with exactly one link, owned by the daemon's effective UID/GID, mode `0600`, and these exact UTF-8 contents, including a trailing newline:

```json
{"managed":true,"schemaVersion":1}
```

For the root daemon this means root:wheel ownership. For the lab it means your user's effective UID/GID. Missing files and ordinary contents/metadata drift are repaired. Symlinks, hard links, and nonregular files produce an error and are left in place for investigation.

## How it works

```mermaid
flowchart LR
    CLI[Unprivileged Swift CLI] <-->|Versioned XPC; both peers check signature| D[LaunchDaemon]
    L[launchd] -->|Starts and restarts| D
    D --> Q[Serial reconciliation queue]
    T[10-second timer] --> Q
    Q --> I[Inspect fixed file]
    I --> C{Compliant?}
    C -->|Yes| N[Return status; no write]
    C -->|No| R[Write private temp file; sync; atomic rename]
    R --> V[Verify resulting state]
```

1. **launchd owns the lifecycle.** The plist registers a Mach service. RunAtLoad starts the daemon immediately; KeepAlive restarts it after exit, subject to launchd throttling. The GUI is unnecessary.
2. **The client establishes trust.** It connects with the privileged XPC option for the installed system service and requires the daemon's exact signed code hash. Lab connections use the user bootstrap namespace instead.
3. **The daemon authenticates the caller.** It checks the effective UID supplied by XPC against the configured operator and sets a code-signing requirement on the connection before resuming it. The OS validates the actual message peer. No PID lookup or client-claimed identity is used.
4. **The API limits authority.** There are only `status(version)` and `reconcile(version)` calls. Callers cannot supply shell commands, paths, UIDs, desired content, or arbitrary policy. Unknown protocol versions return an error before inspection or mutation.
5. **One queue owns reconciliation.** Startup, timer, and manual requests all use one serial queue. `status` inspects live state without changing it. Reconciliation observes, compares, repairs if needed, then verifies.
6. **File operations preserve the boundary.** Directory traversal uses `openat` with `O_NOFOLLOW`, checks trusted ownership and permissions, and keeps a directory descriptor open. Inspection rejects links and special files and reads at most 4097 bytes. Repairs create an exclusive temporary file, set metadata, write and sync it, atomically rename it, and sync the directory. Interrupted writes do not expose partial JSON. A crash before rename can leave an inert temporary file; automatic orphan cleanup is not implemented.
7. **Results explain the outcome.** JSON reports contain current compliance, repair status, errors, and up to 100 reconciliation events in memory. Each event includes before/after observations with numeric UID/GID, octal mode, size, link count, inode, and seconds/nanoseconds modification time. Errors include a named stage and whether rename already committed the replacement. After a repair error, the daemon attempts a fresh inspection and records any secondary inspection error separately. Repairs and failures also go to Unified Logging. Event history resets on restart and is not a durable audit trail.

Read the source in this order:

1. `Sources/MacStateCore/Contract.swift`: protocol, configuration, reports.
2. `Sources/MacStateCore/Reconciler.swift`: observe → compare → repair → verify.
3. `Sources/MacStateCore/FileStore.swift`: bounded, descriptor-based filesystem operations.
4. `Sources/MacStateService/Service.swift`: caller checks, XPC export, timer, serial queue.
5. `Sources/macstated/main.swift`: listener and process lifetime.
6. `Sources/macstate/main.swift`: server verification, request, timeout, exit status.

CLI exit codes: `0` compliant, `1` transport/configuration/reconciliation error, `2` observed drift. Requests time out after ten seconds. A timeout does not cancel a daemon operation that has already been accepted; retrying reconciliation is safe because it is idempotent.

## Remove the installation

```sh
sudo ./scripts/uninstall.sh
```

If the Mac is enrolled in the fleet server, first use **Disconnect** in the app as the enrolled user. That removes the user's sync login registration and local credential; revoke the device in the server dashboard separately. The root uninstall script removes system components but does not remove per-user fleet registrations.

The uninstaller shares the installer's advisory lock so an install and uninstall cannot replace each other's files. It unloads the job and removes known installed artifacts and the managed file. It preserves unexpected files by removing directories only when empty, and keeps the small root-owned install lock for future serialization. Build output and lab reports remain local to the project.

## Security and scope

See `docs/DEMO.md` for the presentation script, `docs/DESIGN.md` for the threat model, contract, and next steps, and `docs/VALIDATION.md` for observed verification. MacState includes a narrow local privilege boundary, a local enrollment/reporting control plane, and an optional Endpoint Security monitor for one installed file. It does not implement endpoint hardening against an administrator, editable remote policy, TCC/PPPC handling, or Authorization Services rights.

Apple references: [XPC peer code-signing requirements](https://developer.apple.com/documentation/foundation/nsxpcconnection/setcodesigningrequirement(_:)), [Service Management](https://developer.apple.com/documentation/ServiceManagement).
