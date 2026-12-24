# Design and interview walkthrough

## Problem and invariants

Maintain one project-owned configuration file even when the client is closed, and give an authorized operator an explicit way to inspect or trigger reconciliation. The root daemon exposes a fixed capability rather than general-purpose privileged execution.

Invariants:

- Only the daemon selects the managed filename and desired bytes.
- Installed configuration and executables are administrator controlled.
- Both XPC peers must satisfy the configured exact code-directory-hash requirement.
- Only the configured effective UID may connect to the daemon.
- All observations, repairs, and event mutations run on one serial queue.
- A compliant state is a no-op; a repair is checked afterward.
- Unsupported API versions cannot mutate state.
- Filesystem ambiguity returns an error rather than a guessed success.

## Trust model

The production-shaped deployment assumes trusted root-owned ancestors and a root-owned state directory. An ordinary local user may attempt to connect, send requests, impersonate a client identifier, or place hostile objects wherever their permissions allow. The OS-derived connection UID and XPC message-peer signature checks establish caller identity. Knowledge of the service name is not authorization.

The authorized operator can invoke only the two narrow operations. There is no admin-right elevation prompt: installation authorizes a specific account to invoke this fixed policy capability. A future policy-editing API will need a separate authorization decision, schema limits, persistence semantics, and rollback rules.

An attacker who controls root, the installer, the prepared artifacts before administrative installation, or the authorized user's process is outside this boundary. The user-session lab also trusts that user's ownership of its state directory and binaries; it demonstrates protocol behavior but does not provide root-level filesystem isolation.

Ad hoc signing with exact cdhash requirements avoids needing an Apple certificate for this lab. A caller cannot gain access just by using the same bundle identifier or by re-signing changed bytes. Exact copies of the authorized executable are accepted intentionally. Rebuilds and re-signing require coordinated pin updates. This is not a distribution or certificate-revocation scheme. Deployment should move to Developer ID signing with carefully scoped requirements for both signing identity and executable identifier, plus hardened runtime, notarization, and update validation.

`NSXPCConnection.setCodeSigningRequirement` lets the OS check the actual peer at the message boundary. This avoids a PID-to-executable lookup with process-ID reuse races. The listener sets the client requirement before resuming each accepted connection; the client sets the server requirement before sending anything. The UID gate is a separate restriction.

## XPC v1

| Operation | Input | Output | Side effects |
| --- | --- | --- | --- |
| `status(_:withReply:)` | integer version, must equal 1 | JSON `Data` report | none |
| `reconcile(_:withReply:)` | integer version, must equal 1 | JSON `Data` report | repair the fixed file if safe and needed |

Replies carry `protocolVersion`, optional `observation`, `repaired`, optional `error`, and bounded `events`. Observation metadata and event diagnostics were added as optional fields without changing the two XPC methods or v1 request semantics; existing decoders may ignore the additions. Codable omits nil optional fields. Foundation handles only integer and Data values across the wire; custom unarchived object graphs are not accepted. API errors are distinct from noncompliance. The CLI prints reports and uses documented exit codes. NSXPC transport errors and signature failures terminate with an error on stderr.

The serialized service avoids shared-state races. There are no long-running commands or unbounded file reads. The listener admits at most 128 authorized-UID XPC connections, and the policy queue admits at most 64 outstanding requests, including work in progress. Additional connections are rejected; excess calls on an accepted connection receive a bounded "service is busy" report and can retry. This bounds retained transports and queued service work, but does not prevent the authorized user from consuming CPU with repeated calls.

## Filesystem decisions

The store opens every directory component with `O_DIRECTORY | O_NOFOLLOW`, rejects `.` and `..`, and validates ownership and write permissions. Ancestors must be owned by root or the expected owner and cannot be group/world writable. The final directory must belong to the expected owner. Directory descriptors anchor subsequent operations even if a path is renamed.

The target is opened with `O_NOFOLLOW | O_NONBLOCK`, then verified to be a regular file with link count one. Nonblocking open prevents FIFO inspection from hanging. Reads are bounded independently of the reported file size. Metadata is inspected on the opened descriptor.

Repair creates a uniquely named file exclusively in the trusted directory and writes complete desired content with EINTR/short-write handling. Metadata is set before rename. `fsync` precedes replacement and follows directory mutation. A crash can leave the old complete file or the new complete file; it may also leave a harmless temporary artifact. This does not claim stronger guarantees than the filesystem's sync semantics. Power-loss recovery and disk-full scenarios have not been fault-injected.

Because root controls the installed directory, unprivileged callers cannot swap the target between inspection and replacement. A malicious root actor could do so and is outside scope. An already open descriptor to the old inode will continue to reference that inode after replacement; reconciliation maintains the current named file.

## Why this implementation

- **Polling first:** bounded complexity and a reliable repair path. Filesystem notifications can later trigger this same loop; periodic scans should remain as a fallback.
- **Fixed policy first:** makes the privileged API reviewable. A generic path-and-bytes writer would expand authority significantly.
- **LaunchDaemon first:** directly exercises lifetime, root ownership, Mach services, IPC trust, and recovery. A SwiftUI app now provides local status, activity, fleet enrollment and File Activity views; it does not register or manage the root daemon.
- **Bounded history:** local daemon events remain an in-memory recent window. The Endpoint Security monitor persists its own bounded activity history, and the server retains bounded posture and repair histories. Longer-term audit retention still needs explicit privacy, failure, and tamper decisions.
- **One language first:** Swift keeps the boundary visible. A small C ABI adapter for a future C++ policy evaluator can be added once the lifecycle is stable.

## Remaining increments

The installed root policy service was upgraded through the transactional installer and passed its operator CLI health check. The installed plist now leaves launchd process type at its default. The live macOS lab has exercised the user-session XPC service under normal load. A bounded 48-request, six-worker burst also passed against the installed root LaunchDaemon. The server's indexed, keyset-based dashboard, alert, and inventory traversals passed a local 10,000-device disposable-Postgres exercise; this is a single-request sample, not a concurrency or sustained-load benchmark. See [validation](VALIDATION.md#10-000-device-server-traversal-december-24-2026).

1. Verify system-domain fleet reporting across a real logout and reboot on a test Mac. The optional helper runs as the configured non-root operator and stores its credential in that user's login Keychain with `AfterFirstUnlockThisDeviceOnly`; reporting before the first unlock after reboot is not supported, and post-logout Keychain access remains unverified.
2. Produce a distributable Endpoint Security release. A notarized package still needs current Developer ID distribution profiles for the host and extension, a Developer ID Installer certificate, notarization credentials, and a live install/upgrade/rollback check. The standard app has a separate, simpler notarization path. Neither downloadable notarized release has been produced yet.
3. Continue self-host production validation: exercise public Caddy ACME issuance and renewal, configure a production off-site repository, measure concurrent query throughput on representative server hardware, and rehearse a full host recovery. Administrator-controlled MFA enforcement, per-account TOTP and recovery codes, shared PostgreSQL rate limits, restore-verified local backups, and encrypted off-site backup code are implemented. The restore rehearsal validates an archive in an isolated database; it does not switch a live server or roll back a failed schema migration.
4. Test MDM deployment and TCC/PPPC configuration for the optional Endpoint Security monitor, including administrator approval, Full Disk Access, service-disabled recovery, and a supported uninstall path.
5. Evaluate additional read-only inventory only after defining collection, retention, and access limits for each new field. Current reporting intentionally covers macOS version, hardware model, FileVault state, and global firewall state; FileVault recovery-key escrow and per-application firewall rules are not inspected.
6. Keep the root daemon's managed-file policy fixed unless a concrete requirement justifies remote policy changes. Current server policy groups evaluate reported FileVault, firewall, macOS version, agent version, and report freshness. Adding remotely changeable local enforcement would require a versioned policy format, separate administrator authorization, and a safe offline update and rollback path.

Interview demonstration: explain why an unknown client cannot call the daemon, show a repair and a no-op, show symlink refusal and wrong-signature rejection in the lab reports, then explain restart behavior and the gaps listed above.

Reference: [Apple's XPC peer code-signing requirement API](https://developer.apple.com/documentation/foundation/nsxpcconnection/setcodesigningrequirement(_:)).

## Event and failure semantics

Events preserve `before` and `after` observations. Each available observation contains compliance, reasons, and optional metadata: object kind, UID, GID, octal mode, byte size, link count, inode, and mtime seconds/nanoseconds. Missing files have a noncompliant observation with reason `missing` and no metadata. No file contents or symlink destinations are recorded. Metadata is a point-in-time observation, not an immutable filesystem transaction snapshot.

An initial inspection error has no successful before/after observation. Unsafe-object refusals include no-follow metadata on `failure.metadata`, identifying the symlink or multiply linked inode itself. Other inspection errors may have no metadata. Nonexistent optional JSON fields mean unavailable, never unchanged or zero.

Stages are `inspection`, `preflight`, `createTemporary`, `setOwnership`, `setPermissions`, `write`, `syncFile`, `replace`, `syncDirectory`, and `verification`. Failure records include `stage`, `message`, and `replacementCommitted`. The latter means this cycle's rename succeeded, not that durability or policy verification succeeded.

If repair fails, a best-effort after inspection records the actual named file. If that inspection also fails, `afterInspectionError` preserves the second error separately from the original failure. A directory-sync error may therefore have a compliant after observation and `replacementCommitted: true`, while the overall report remains an error with `repaired: false`. `repaired: true` is reserved for a repair that completed and verified successfully.

The tests use an internal FileStore stage hook to inject failures before individual operations. No configuration field, command, or XPC method can enable it. All pre-rename failures must preserve the old file and clean up the temporary file. A simulated directory-sync failure must leave the complete replacement visible. A separate StateStore test double exercises verification failures and secondary inspection errors. These tests validate control flow; they do not emulate actual power loss or device-level sync failures.

## SwiftUI front end

`MacState.xcodeproj` adds a MacState application target and shared Run scheme. Its build phase compiles the existing helpers into `~/Library/Caches/MacStateXcodeHelpers` by default (overridable with `MACSTATE_XCODE_HELPER_SCRATCH_PATH`), copies them into `Contents/Helpers`, and signs them ad hoc. Keeping SwiftPM and `dsymutil` output outside the source checkout avoids stalls when Xcode builds from a Documents path. The daemon's exported XPC protocol is unchanged.

The app starts an explicit user-session demo job on request and offers stop/restart. It derives the CLI/server cdhash requirements with Security.framework and writes a user-owned configuration for the demo daemon. This configuration is never used by the installed root service. Closing the app leaves the demo agent running. Stop unloads the job and removes its configuration, preventing automatic polling from trying a stopped service.

Requests run through the appropriate CLI executable off the main thread. Both stdout and stderr are drained; subprocesses have a 20-second termination watchdog in addition to the CLI's existing XPC timeout. A failed refresh clears stale status so a previously compliant state cannot be mistaken for a successful fresh observation. The UI exposes status and reconcile only, displays the bounded event history, and labels the demo as running under the current account. Installed mode uses the root-owned installed CLI and existing root-service configuration.

## Self-host backup scheduling

The optional self-host backup uses a per-user LaunchAgent on macOS and a per-user systemd oneshot service plus persistent timer on Linux. The systemd installer requires lingering so the user manager remains available after logout; it checks this before writing or enabling units. Both schedulers invoke the same backup helper, which serializes runs with a private lock, creates and restore-verifies a PostgreSQL archive, retains the newest 14 local archives, and records success or failure in a bounded private log. Optional encrypted restic upload verifies the exact snapshot by reading the archive back before pruning. The schedule and server status command report timer/load state separately from core service readiness.
