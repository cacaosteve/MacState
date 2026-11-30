# MacState

A Swift macOS endpoint agent that maintains one small, fixed policy through a LaunchDaemon and authenticated XPC. This is a portfolio starter, with a working reconciliation loop and deliberately narrow privileged operations.

Requires macOS 13+, Xcode command line tools with Swift 5.9+, and Python 3 for preparing artifacts and running the lab test. Built and tested here with Swift 6.4.2 on Apple Silicon. Intel and older macOS runtime behavior have not been tested.

## Local web dashboard and enrollment

The Vapor/Postgres server is implemented and connected to the Mac demo. Open **http://127.0.0.1:8787**. Login email: `admin@macstate.local`; the generated password is `ADMIN_PASSWORD` in `.local/runtime.json` (private and ignored by Git).

Start with `python3 scripts/server-start.py`; stop with `./scripts/server-stop.sh`. Postgres runs in OrbStack's dedicated `macstate-control` Docker Compose project, with its own volume and localhost port 55432. The web service runs natively at localhost port 8787. Existing databases/services are untouched.

Rebuild the MacState Xcode scheme for the **Fleet connection** panel. Create a one-time token in the dashboard, then enter it with the server URL in the app and select **Enroll & connect**. The current demo is already enrolled as **Development Mac**. It reports the existing fixed managed-file policy; remote policy editing is a later milestone.

See `Server/README.md` for the API, enrollment/security model, offline behavior, and verification commands.

## Run the SwiftUI app in Xcode

1. Open **MacState.xcodeproj** (not Package.swift).
2. Select the **MacState** scheme and **My Mac**, then press **⌘R**.
3. Leave **Local demo** selected and click **Start demo service**.

Xcode automatically builds and ad hoc signs the bundled CLI and daemon. No Apple Developer account, Endpoint Security entitlement, root installation, or terminal setup is needed for the local demo. Initial helper compilation can take a little longer.

The window displays live compliance, current file metadata, and recent events. **Refresh** requests status, and **Reconcile** requests enforcement of the fixed policy. Status refreshes every three seconds; the daemon reconciles every ten seconds. Expand **Before and after** on an event to inspect modes, owner/group, size, and inode. Error events identify the failed stage and whether replacement already happened.

The demo is a user LaunchAgent. It stores its own configuration and managed file in `~/Library/Application Support/MacStateDemo`, and keeps enforcing if you close the window or quit the app. Use **Stop demo service** to unload it. **Restart demo service** refreshes the exact signature pins after an Xcode rebuild. Recent events remain in memory and reset when the daemon restarts.

Choose **Installed service** to connect to a separately installed root LaunchDaemon. The app invokes the installed CLI in that mode; the existing operator UID and signature checks still apply. The app does not install a root service, edit approved policy, or expose a path-writing API.

To repeat the app-model lifecycle checks without interacting with the window, run `./scripts/app-smoke-test.sh`. It creates an isolated test agent and unloads it before returning.

The app is an unprivileged SwiftUI front end to the signed CLI. It reads its JSON replies; that CLI establishes the authenticated XPC connection. GUI rebuilds therefore do not require broadening the daemon's client requirement. Demo helper pins are calculated with Security.framework from the bundled binaries. `App/AgentClient.swift` owns the connection/lifecycle and fleet-enrollment code; `App/MacStateApp.swift` owns the UI. The Xcode app target compiles the same `Contract.swift` definitions as the Swift package.

## Start with the lab

```sh
swift test
./scripts/lab-test.sh
```

The lab builds and signs both binaries, prepares configuration, and loads a temporary LaunchAgent in your GUI login session. It exercises real XPC and launchd, then unloads the job using an EXIT trap. The timer/restart waits total about 25 seconds; first-build and macOS signature initialization can take longer. The lab also loads a second temporary listener to test UID rejection; both jobs are unloaded on exit. Generated binaries and JSON reports remain in `.stage/`; this directory is ignored by Git. The lab changes no system configuration and installs no root service. It requires an active GUI login session and a project path without symlink or group/world-writable ancestors. macOS privacy restrictions may prevent launchd from reading some project locations.

The LaunchAgent is a test harness. The actual installation below uses a root LaunchDaemon with the same service implementation.

## Install the LaunchDaemon

Run preparation as your normal account, so it records your UID as the authorized operator. Review the installer before running it. Installation starts a persistent service that reconciles every ten seconds. It manages only its own `managed.json` file.

```sh
./scripts/build.sh
python3 scripts/prepare.py
sudo ./scripts/install.sh
./scripts/macstate.sh status
./scripts/macstate.sh reconcile
```

The installed CLI runs without sudo. The daemon accepts the configured operator UID only, including for status. Running the CLI as root will be rejected unless UID 0 was explicitly configured; do not prepare as root.

Installed files:

| Path | Purpose |
| --- | --- |
| `/Library/LaunchDaemons/dev.macstate.agent.plist` | launchd job and Mach service registration |
| `/Library/PrivilegedHelperTools/dev.macstate.macstated` | root daemon |
| `/Library/Application Support/MacState/bin/macstate` | root-owned, unprivileged client executable |
| `/Library/Application Support/MacState/config.json` | UID, signature pins, timer interval, service name, state directory |
| `/Library/Application Support/MacState/state/managed.json` | the only managed file |

This is a conventional development LaunchDaemon installer. SMAppService packaging, Developer ID signing, notarization, MDM deployment, and transactional upgrades remain future work. Rebuilding changes the pinned hashes: rerun preparation and installation together. The installer validates that staged binaries match the prepared pins before replacing the installed pair. Existing connections during an update are not preserved.

## Watch a repair

After installation, introduce permission drift:

```sh
sudo /bin/chmod 644 "/Library/Application Support/MacState/state/managed.json"
# No CLI process is running while the daemon repairs this on its own.
sleep 12
./scripts/macstate.sh status
./scripts/macstate.sh reconcile
```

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

The uninstaller unloads the job and removes known installed artifacts and the managed file. It preserves unexpected files by removing directories only when empty. Build output and lab reports remain local to the project.

## Security and scope

See `docs/DEMO.md` for the presentation script, `docs/DESIGN.md` for the threat model, contract, and next steps, and `docs/VALIDATION.md` for observed verification. This version includes a narrow local privilege boundary and a local enrollment/reporting control plane. It does not implement endpoint hardening against an administrator, editable remote policy, TCC/PPPC handling, Authorization Services rights, or system extensions.

Apple references: [XPC peer code-signing requirements](https://developer.apple.com/documentation/foundation/nsxpcconnection/setcodesigningrequirement(_:)), [Service Management](https://developer.apple.com/documentation/ServiceManagement).
