# MacState control plane

A local Vapor + PostgreSQL control plane with administrator login, one-time enrollment, per-device credentials, a fleet dashboard, and authenticated agent snapshots. PostgreSQL runs in a dedicated Docker Compose project through OrbStack; Vapor runs natively on the Mac.

## Start and sign in

From the MacState project root:

```sh
python3 scripts/server-start.py
```

OrbStack must be running. The script starts the `macstate-control` Compose project, builds Vapor, applies migrations, and registers a user-session server job. The first Vapor build downloads and compiles dependencies and can take several minutes. It does not modify Homebrew's Postgres services or existing databases.

Open **http://127.0.0.1:8787**. The administrator email is `admin@macstate.local`. Read `ADMIN_PASSWORD` from **`.local/runtime.json`** for the generated initial password. This file and the Postgres environment file are mode `0600` inside a mode `0700` directory, excluded from Git. Passwords are hashed with bcrypt in Postgres. Editing the bootstrap password file does not reset an existing administrator password.

The database is exposed only at `127.0.0.1:55432`. Server and database ports were selected to avoid an existing service on 8080. Use the exact configured origin when signing in: CSRF origin validation intentionally distinguishes `localhost` from `127.0.0.1`.

```sh
./scripts/server-stop.sh
```

This stops this server job and its dedicated database container, preserving the Docker volume. Restarting reconnects to the same users/devices. A Mac already enrolled continues local enforcement while the server is stopped, queues one snapshot, and retries with bounded backoff.

## Enroll from the Mac app

1. Open `MacState.xcodeproj`, select **MacState → My Mac**, and run with **⌘R**.
2. Start or restart the **Local demo** service.
3. On the web dashboard, create an enrollment token with a recognizable label.
4. In the app's **Fleet connection** panel, enter the server URL, device name, and token, then choose **Enroll & connect**.
5. Refresh the web dashboard. The device should have a recent contact time and an uploaded policy snapshot within about 30 seconds.

The token is shown once, expires after 30 minutes, and can be consumed once. Concurrent enrollment attempts are serialized with a Postgres row lock. The resulting device credential is separate from the administrator session and cannot access dashboard/admin routes. The device credential is revocable from the device detail page; revocation does not stop local policy enforcement.

The app starts an unprivileged sync LaunchAgent. It invokes the existing signed CLI for status; the CLI authenticates over XPC to the local policy service. Network credentials never enter the privileged XPC protocol. Closing the app leaves both demo jobs running. **Stop demo service** pauses sync; restarting the demo resumes it and refreshes local helper bindings. **Disconnect** removes local credentials and pending/status files; revoke the old device credential in the dashboard if access must be invalidated server-side too.

The first implementation keeps the credential in a private, owner-only file, not Keychain or hardware-backed storage. Anyone controlling the enrolled user's account can read it. The user-session sync agent stops at logout; a system deployment with a dedicated service identity is future work. The separate root policy LaunchDaemon was installed and initial startup/XPC checks verified November 29, 2026; remaining privileged lifecycle checks are tracked in `docs/VALIDATION.md`.

For this workspace, `Development Mac` has already been enrolled against the running demo. A developer helper, `python3 scripts/connect-local-demo.py`, can perform the same setup using the local bootstrap administrator when no enrollment exists. Normal use should go through the dashboard/app flow.

## What policy is delivered

The approved policy descriptor is currently fixed to **`managed-file-v1`, revision 1**, matching the existing daemon's compiled baseline. Enrollment and check-in responses carry it, and the agent rejects unsupported descriptors. The dashboard reports this policy and its observations. Editable assignments, policy signing/rotation, OS-security policies, and arbitrary remote execution are not implemented. The server cannot supply shell commands, filesystem paths, ownership, or replacement bytes to the privileged daemon.

## Reporting behavior

- Normally checks in about every 30 seconds, with small jitter.
- Keeps one pending snapshot on disk until acknowledged. Retries reuse its UUID; the server deduplicates `(device_id, batch_id)` for seven days.
- Acknowledgments must echo the batch ID and a supported policy. Redirects are rejected; remote servers require HTTPS. Plain HTTP is accepted only for explicit loopback development origins.
- Credential, pending, and status files are owner-only. Store operations refuse links and special files, use a process lock, and publish complete files with atomic replacement.
- A failed local CLI observation is reported as an inspection error rather than compliance.
- Server receipt time drives last contact. Observation time is kept separately, and old retries cannot replace newer observations. Contact older than 90 seconds is offline; an old observation is labeled stale even if contact is recent.
- Uploaded events are the local service's latest bounded history, not a durable every-event audit stream. Long offline intervals can lose events that age out of the daemon's 100-event memory buffer.

## API

| Route | Authentication | Purpose |
| --- | --- | --- |
| `POST /login`, `POST /logout` | Login form / admin session + CSRF | Browser access |
| `GET /`, `GET /devices/:id` | Admin session | Fleet and device activity |
| `POST /enrollments` | Admin session + CSRF + origin | Create one-time token |
| `POST /enrollments/:id/revoke` | Admin session + CSRF + origin | Revoke unconsumed token |
| `POST /devices/:id/revoke` | Admin session + CSRF + origin | Revoke device credential |
| `POST /api/v1/enroll` | One-time enrollment token in JSON | Obtain per-device credential |
| `GET /api/v1/policy` | Device bearer credential | Read supported baseline descriptor |
| `POST /api/v1/check-ins` | Device bearer credential | Upload idempotent snapshot |

Wire models live in the portable `MacStateProtocol` target. Vapor is a separate package, so it does not become a dependency of the Mac app, daemon, or XPC contract.

## Verify

```sh
swift test
swift test --package-path Server
python3 scripts/server-integration.py
python3 scripts/app-fleet-smoke.py
```

The integration checks use the real Postgres container and HTTP server, create isolated tokens/devices and a temporary policy agent, and remove their database fixtures/unload their jobs afterward. The existing GUI demo and its enrolled identity remain running. The app fleet smoke test compiles the actual AgentModel and tests enrollment, check-in, reconnect, pause, and disconnect using a separate identity.

The check-in integration also tests acknowledgment loss using a test-only loopback proxy. It forwards the actual agent request to Vapor, reads the successful acknowledgment after the database transaction, then closes the agent connection without returning any HTTP response. It drops all responses during that attempt, including transparent transport retries. The test confirms a committed Postgres receipt and an unchanged durable pending batch, then allows the next acknowledgment through. That retry must send byte-identical JSON with the same batch UUID, leave exactly one receipt and unchanged report/contact fields, clear the pending file, and report Connected. No fault-injection option is added to the production agent or server.

A second acknowledgment test returns HTTP 200 with only the batch UUID changed to a different valid UUID. It verifies that the policy, interval, and all other fields are untouched; the agent must fail acknowledgment validation, retain the pending bytes, and preserve its previous successful-contact timestamp. A second incorrect acknowledgment still cannot clear the batch. Returning the genuine batch ID through the same endpoint then clears the pending file and restores Connected, while Postgres retains one receipt and unchanged report/contact fields.

An unsupported-policy acknowledgment test keeps the correct batch ID and valid interval, changing only the response policy from `managed-file-v1` revision 1 to revision 2. The agent must retain the pending bytes and previous successful-check-in timestamp across two invalid responses. Correcting only the response policy then clears the same batch and restores Connected. All attempts leave exactly one receipt and unchanged device report/contact fields.

An invalid-interval acknowledgment test keeps the batch ID and supported policy correct, substituting intervals `4` and `301`, just outside the allowed `5...300` seconds. Both responses must fail acknowledgment validation without changing pending bytes or the previous successful-check-in timestamp. Restoring only the genuine valid interval clears that same batch and restores Connected; Postgres still has one receipt and unchanged report/contact fields.

The inclusive-boundary test covers `5` and `300` separately. For each value it creates a real pending batch by dropping the initial successful acknowledgment, then retries the identical bytes with only the response interval set to that boundary. The agent must succeed, remove its pending file, and report Connected. Each distinct batch must have one receipt and no repeated report/contact updates. These use the `once` command to test acknowledgment acceptance/clearing, not wall-clock scheduling delays.

This is a single-administrator development service. Browser sessions last 12 hours, use hashed random tokens and HttpOnly/SameSite cookies, and are server-revocable via logout. State-changing forms require session CSRF and the configured Origin; login uses a separate double-submit token. Enrollment/device/session raw tokens are not stored in Postgres. Login/enrollment requests have an in-process rate limit. Output is HTML-escaped, payloads are bounded, and pages send no-store/CSP headers. MFA, administrator roles, password recovery, distributed rate limiting, full audit retention, fleet-scale pagination, and production deployment/backup operations remain future work.

## Run-loop scheduling tests without wall-clock waits

`Sources/macstatesync/SyncLoop.swift` is the production loop used by `macstatesync run` and `once`. Its defaults call the real check-in, draw the existing ±10% jitter, and await `Task.sleep`. Check-in failure recording is supplied by the executable so it still updates the same durable status file. Only in-process Swift dependencies are injectable; there are no runtime fault-control flags.

`swift test --filter SyncLoopTests` uses a recording sleeper and deterministic check-in results. Acknowledged intervals 5, 30, and 300 must request exactly 5, 30, and 300 billion nanoseconds when the injected jitter multiplier is 1.0. An ordered trace checks that each sleep occurs before the next check-in. Separate tests cover jitter at 0.9/1.1, failure-backoff reset after success, and success/failure in `once` mode without drawing jitter or sleeping. The recording sleeper throws a sentinel to terminate the loop; its error must propagate rather than become a network failure. These tests verify requested scheduling delays, not operating-system wake-up precision.

A gated-sleeper test also suspends the real loop on a checked continuation. After the gate is installed, it verifies that only the first check-in has started. The test releases the gate explicitly, then checks that sleeper completion precedes the second check-in. An actor records the order and remembers any premature check-in. No timed delay or polling is used; XCTest timeouts serve only as deadlock guards.

A cancellation test waits for a cancellation-aware sleeper to install its throwing continuation, then cancels the loop task. The cancellation handler resumes that continuation with `CancellationError`. The test requires that error to escape the loop, with exactly one check-in, one sleep, and zero check-in failure callbacks. Actor isolation serializes continuation registration and cancellation; remembered cancellation also covers cancellation arriving before registration. No real timer or polling advances this test.

The early-cancellation test holds a separate gate before throwing-continuation registration, with the cancellation handler already active. It cancels the task and waits for the actor to confirm cancellation was remembered while registration is still blocked. Only then does it release the gate. Registration immediately resumes the new continuation with `CancellationError`; the loop exits without another check-in or a failure callback. Ordered event barriers and a recorded trace exercise this race deterministically, without timers or polling.

The repeated-cancellation test issues three real `task.cancel()` calls in one non-suspending actor method after the sleeper signals registration. The handler's actor hop cannot run until all three requests have been made, keeping the continuation installed throughout those requests. Counters at the continuation resume sites must report exactly one resumption, and the loop must exit with `CancellationError`, one check-in, one sleep, and zero failure callbacks. Swift coalesces repeated cancellation requests; this test exercises that end-to-end behavior rather than simulating multiple handler deliveries. No timers or polling are used.

A separate direct-delivery test calls the exact actor method used by the cancellation handler three times without cancelling the task. Counters before the guard and inside its early-return branch require three deliveries and two ignored duplicates; the continuation must resume exactly once. The task remains uncancelled and the real-cancellation-request counter remains zero, excluding Swift cancellation coalescing as an explanation. The loop must still exit with `CancellationError`, one check-in, and zero failure callbacks. This tests the sleeper fixture's guard directly using event barriers, without timers or polling.

Another direct-delivery test holds registration at the gate while making all three deliveries. Before release it requires three handler entries, two guarded returns, remembered cancellation, and zero continuation resumptions. Releasing registration must change only the resumption count to one, leaving delivery counts at three/two. The loop exits with `CancellationError`, one check-in, one sleep, and no failure callback; no continuations remain stored. The task stays uncancelled throughout the assertions. Event barriers establish the sequence without delays or polling.

The post-resumption test follows that gated sequence, waits for the late continuation to resume and the loop to exit, then directly delivers cancellation once more. Handler entries increase from three to four and guarded returns from two to three. Resumptions remain one, check-in and sleep counts remain one each, the trace stays unchanged, and failure callbacks remain zero. This verifies the guard still rejects duplicates after late registration and completion, without task cancellation, timers, or polling.

A companion test delivers three more cancellations after late resumption and loop exit, inspecting each delivery separately. Entries/guarded returns must advance through four/three, five/four, and six/five. After every delivery, resumptions stay at one, check-ins and sleeps stay at one each, the trace is unchanged, no continuations are stored, and no failure callback has run. These are three explicit test actions, with no polling or timed delay.

The concurrent variant launches three task-group children after late resumption and loop exit. Each child calls an actor method that delivers cancellation and captures its counter receipt without suspension. Sorting receipts by delivery count must yield entries four/five/six, guarded returns three/four/five, and one resumption in every receipt. This checks each serialized actor turn without assuming which child arrives first. Final check-in/sleep counts remain one, the trace remains unchanged, and failure callbacks remain zero. No task cancellation, timed delay, or polling drives these deliveries.

The concurrent-before-registration variant holds the gate until all three children have returned their receipts. Sorted receipts require deliveries one/two/three, guarded returns zero/one/two, and zero resumptions for every delivery. A snapshot confirms registration is still blocked and cancellation is remembered before the test releases the gate. The late continuation must then resume exactly once, with no new check-in or failure callback and no retained continuations. Task cancellation, timers, and polling do not drive this test.

The two-phase concurrent test runs both batches against the same sleeper: three deliveries before registration and three after late resumption and loop exit. Early receipts require entries one/two/three, guarded returns zero/one/two, and zero resumptions; late receipts require entries four/five/six, guarded returns three/four/five, and one resumption each. This checks the cancellation state survives registration and completion. The final totals are six deliveries, five guarded duplicates, one resumption, one check-in, one sleep, and zero failure callbacks. Event barriers separate the phases without timers, polling, or task cancellation.

The registration-race test launches gate release alongside three cancellation-delivery children. Registration and cancellation can reach the actor in either order. Receipts require three entries and two guarded duplicates, allowing nondecreasing resumption counts of zero or one during the race. Once registration and loop exit complete, exactly one resumption, one check-in, one sleep, no stored continuations, and zero failure callbacks are required. It does not require a particular winner or claim both orderings occurred in one run; the controlled gated tests cover those orderings separately. No timed delay, polling, or task cancellation drives this race.
