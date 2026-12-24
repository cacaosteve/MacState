# Self-hosting the MacState control plane

This is a single-host deployment for evaluation by a small team. It runs the Vapor server, PostgreSQL, and an HTTPS proxy in separate Compose containers. The database has a persistent volume; only the proxy publishes ports. Manual TLS uses Nginx and administrator-supplied certificate files. Automatic TLS uses Caddy, obtains and renews a public certificate, and persists its certificate data in the private deployment directory. The initial manual configuration binds to `127.0.0.1`; automatic TLS requires a non-loopback bind and public access to ports 80 and 443. The Vapor process accepts plain HTTP only when both its configured public origin and bind address are loopback; the container backend can bind within its private Docker network because its configured public origin is HTTPS and only the proxy publishes the service.

This setup has been exercised with OrbStack on Apple Silicon. It is not yet a hardened public service: it supports multiple full-access administrators through manually shared, one-time invites, authenticator-app MFA with one-use recovery codes, and shared PostgreSQL request limits. Each administrator can enroll in MFA; administrators can also require it for every active administrator after all active administrators enroll and pending administrator invites are cleared. Viewers are exempt. It has no default scheduled backups. Login challenges expire after five minutes and allow five factor attempts; TOTP counters cannot be replayed. MFA and account-access changes are recorded in administrator history without storing factor values. Only administrators can read that history; the page shows the latest 100, while the server prunes records older than 365 days and caps the table at 10,000 records. Retention is currently fixed in the server and has no legal-hold or export controls. Before exposing it, plan network access, monitoring, off-host backups, and account recovery. The host and anyone with Docker daemon access can read or alter the data and secrets. Container-to-container PostgreSQL traffic uses the private Docker network without TLS. Share invite tokens only through a private channel; each token expires after 24 hours and can be revoked from the Administrators page.

## Prerequisites

- Docker with Compose, Python 3, OpenSSL, enough disk space for PostgreSQL, and a non-root account that can use Docker. The same account must own the configuration files and run Compose; the server and proxy run using that account's numeric UID and GID.
- For manual TLS: a PEM certificate chain and **unencrypted** private key matching the HTTPS origin. Remote Macs require a certificate they already trust. The initializer checks the key, expiration, and certificate subject alternative name. It does **not** establish chain trust, certificate purpose, revocation status, or reachability; verify these from a separate Mac before exposing the service.
- For automatic TLS: a public DNS hostname, an IPv4 bind address reachable from the internet, host ports 80 and 443 available to MacState, and DNS records pointing to this server. Automatic TLS does not support IP addresses, local-only hostnames, nonstandard HTTPS ports, or DNS-provider challenge plugins. Caddy stores ACME account state, certificates, and private keys under the owner-only `caddy-data` directory. Keep this directory persistent and include it in protected host backups. The certificate authority still decides whether DNS and challenge reachability are valid.
- A host name and externally reachable port for the HTTPS origin, and a network/firewall plan. This procedure does not create DNS records, certificates, firewall rules, or a public endpoint.

## Prepare and start

From the repository root, build the image and create a new private configuration directory. Replace every example value:

```sh
docker build -f Server/Dockerfile -t macstate-server:selfhost .
python3 scripts/selfhost-init.py \
  --directory "$HOME/MacStateServer" \
  --origin https://macstate.example.com \
  --email admin@example.com \
  --certificate /path/to/fullchain.pem \
  --private-key /path/to/privkey.pem

python3 scripts/selfhost-compose.py --config "$HOME/MacStateServer/config.env" -- up -d
```

The source build is the development path. This repository's GitHub Actions workflow is disabled and manual-dispatch-only in source, so creating a `vX.Y.Z` tag does not publish a multi-architecture image. The workflow definition can publish `ghcr.io/cacaosteve/macstate-server` when an administrator re-enables it and manually dispatches a run against a version tag; that deliberately consumes hosted-runner minutes. No new tag is required to use the local source build. Personal-account container packages start private. To allow anonymous pulls, open the GitHub profile's **Packages** tab, select **macstate-server**, choose **Package settings**, then change visibility to **Public**. GitHub does not let a public package become private again, so verify the package name and contents before confirming the change. Once public, verify from a machine without registry credentials with `docker manifest inspect ghcr.io/cacaosteve/macstate-server:0.1.0-alpha.4`. For a released version, skip the local Swift/Docker image build by passing its exact version tag to initialization:

```sh
python3 scripts/selfhost-init.py \
  --directory "$HOME/MacStateServer" \
  --origin https://macstate.example.com \
  --email admin@example.com \
  --certificate /path/to/fullchain.pem \
  --private-key /path/to/privkey.pem \
  --image ghcr.io/cacaosteve/macstate-server:0.1.0
```

For automatic TLS, use the same `--image` option with `--automatic-tls`. When deliberately re-enabled and dispatched against a version tag, the release workflow builds `linux/amd64` and `linux/arm64`, then assembles and checks the version and stable tags. PostgreSQL and the TLS proxy remain separate Compose services.

For a public DNS deployment where ports 80 and 443 reach this host, use Caddy-managed certificates instead of supplying PEM files:

```sh
python3 scripts/selfhost-init.py \
  --directory "$HOME/MacStateServer" \
  --origin https://fleet.example.com \
  --email admin@example.com \
  --bind-address 0.0.0.0 \
  --automatic-tls

python3 scripts/selfhost-compose.py --config "$HOME/MacStateServer/config.env" -- up -d
```

This mode requires external access to both TCP port 80 (ACME HTTP challenge and redirect) and TCP port 443 (HTTPS and TLS-ALPN challenge). It will not obtain a publicly trusted certificate for an IP address, reserved/local hostname, loopback bind, or nonstandard HTTPS port. If another service already owns either port, keep manual TLS or place a separately configured reverse proxy in front; this built-in mode does not use DNS-provider plugins.

An existing manual deployment can switch after it already has a public DNS origin on port 443 and a non-loopback IPv4 bind address. Keep its current trusted manual certificate in place while switching:

```sh
python3 scripts/selfhost-enable-automatic-tls.py \
  --config "$HOME/MacStateServer/config.env"
```

The command validates the current deployment, creates private Caddy state, switches the proxy, and waits for trusted HTTPS readiness. If Caddy does not become ready, it restores the original config and manual proxy. The generated Caddy state is kept for diagnosis and a later retry.

For a nonstandard manual-TLS port, supply both `--port 8443` and an origin such as `https://macstate.example.com:8443`. The initializer creates a unique Compose project name, a mode-0700 directory, owner-only database and administrator files, and a random 32-byte MFA encryption key. Manual mode also stores the TLS certificate and key. Automatic mode instead creates a mode-0700 `caddy-data` directory and owner-only Caddyfile; Caddy stores its ACME account and private certificate keys there. The initializer refuses to overwrite a destination and rejects inherited access-control lists on created files and directories. It prints the password **file path**, not the password. Store a protected copy of the configuration directory separately from the server. Protect the host, Docker socket, backups, and filesystem accordingly. The initial password file remains on disk after you change the dashboard password and is not updated by that change. Protect `mfa-encryption-key`; losing or replacing it would make enrolled authenticator secrets unreadable and prevent server startup until the matching key is restored.

Check the local endpoint using the actual certificate name. This example connects to loopback while still verifying the name and system trust:

```sh
curl --fail --resolve macstate.example.com:443:127.0.0.1 \
  https://macstate.example.com/health
```

Read the bootstrap administrator password from `admin-password` in the private configuration directory and sign in using the email supplied above. Change the password in the dashboard. To add teammates, open **Administrators**, create an administrator or read-only viewer invite, then share the displayed token and server address through a private channel. The token appears once, expires after 24 hours, and can be revoked; the recipient sets their own password at `/invite`. An administrator can later change another account’s role from the same page. Role changes are audited and invalidate all sessions and in-progress login challenges for the target account. Viewers can inspect fleet, policy, and history pages but cannot change policy, enrollments, devices, or administrator accounts; the server checks the role on each write route. An administrator can also disable or re-enable another account; disabling immediately invalidates its sessions and pending challenges and blocks login. Self changes are blocked, and at least one active administrator is preserved. MFA is optional per account by default: open **Account**, use **Set up authenticator**, confirm a six-digit code, and store the ten displayed recovery codes. Setup requires the current password. To require MFA for every active administrator, first enable MFA for all current administrators and revoke or wait for all active administrator invites to expire, then use **Require MFA** on the **Administrators** page. Enabling the policy signs out existing administrator sessions. While the policy is enabled, admins cannot disable MFA or create/promote an administrator without MFA; invite a teammate as a viewer, have them enable MFA, then promote them. Viewers remain read-only and may sign in without MFA. Turning the policy off is audited. There is no email delivery. If the certificate is self-signed or untrusted, the browser and Mac agent will reject it; the test below trusts its temporary certificate only inside the test process and does not install system trust.

## Connect a Mac

The self-hosted server accepts Macs running the standard **MacState** app. On the Mac you want to enroll, open this source project in Xcode, choose the **MacState** scheme and **My Mac**, then run it with **⌘R**. This development build does not need the Endpoint Security extension or a paid Apple developer account. Keep **Local demo** selected and choose **Start demo service**. That starts the local policy demo and enables the app's fleet connection controls; this step does not install the root LaunchDaemon. When a notarized standard-app ZIP is available, a Mac can use that app directly; the ZIP does not install the root service or include File Activity.

In the server dashboard, create an enrollment token for the Mac and copy the token while it is displayed. In the app's **Fleet connection** section, enter the full server origin (for example `https://macstate.example.com`), a recognizable device name, and the one-time token, then choose **Enroll & connect**. Tokens expire after 30 minutes and are consumed once. Share them privately and create a replacement if one expires or is lost. The server prunes expired unused token rows when it starts or creates a new token, and deletes an unused token immediately when you revoke it. It keeps consumed records so an enrollment retry after a lost response can return the same device credentials. For a remote Mac, its normal system trust store must accept the server's TLS certificate and hostname; the agent intentionally rejects an untrusted or mismatched certificate. Do not work around that check by installing a test certificate on managed Macs.

After enrollment, the app displays the device ID and last contact. Confirm that the matching device appears in the dashboard and that its macOS version, hardware model, FileVault, and firewall facts arrive in a recent check-in. A successful enrollment response alone does not prove reporting is healthy. If it says **Enrollment needs to be resumed**, use **Resume enrollment**; an interrupted request may already have created a server device. **Disconnect** removes that Mac's local credentials and queued report, while an administrator must separately revoke the device in the dashboard.

This standard app's fleet reporter runs as a per-user LaunchAgent and checks in only while that user session is available. The local demo policy service continues independently of the window but is also user-scoped. The Mac continues local behavior while the server is offline and queues/retries its report; dashboard freshness and alerting resume after connectivity returns. The optional installed LaunchDaemon gives the managed-file policy root privilege, but it is a separate installation and does not make fleet reporting system-wide. The experimental system-domain reporting job is documented in [SYSTEM_REPORTING.md](../docs/SYSTEM_REPORTING.md); its logout and reboot behavior is not verified. This source-run workflow is for evaluation, not an end-user installer or managed fleet rollout.

Optional server-side alert delivery uses a signed HTTPS webhook. Configure it with `python3 scripts/selfhost-webhook.py --config "$HOME/MacStateServer/config.env" configure`. Enter the receiver URL when prompted, then enter a secret of at least 32 bytes twice; the secret is not echoed or placed in the command line. MacState stores the URL in the owner-only `config.env` and the secret in the separate owner-only `alert-webhook-secret` file. Compose mounts the latter as a secret file inside the control container; it is not placed in the container environment. The command validates both values, atomically replaces their private files, and restarts only the control service. To remove delivery, run the same command with `disable`. The control container needs outbound HTTPS access; the Postgres container remains on its private network. The first scan is a silent baseline, then alert changes are queued and retried. Administrators can use **Send test event** on Fleet alerts to verify delivery without changing device state; the signed payload is marked `fleet.alerts.test` and `test: true`, and the delivery appears in history. The Fleet alerts page shows pending deliveries, last delivery status and safe error category (HTTP status or connection/TLS failure), plus the latest 100 event records, including resolved and test events. Server logs include a fixed worker stage when policy loading, alert evaluation, queue capture/claim, or result persistence fails; webhook delivery failures include only a safe category such as HTTP status or connection/TLS failure. Raw HTTP client errors and destination URLs are not stored in the event history or logged. Receivers must deduplicate `Idempotency-Key` / `X-MacState-Event-ID` because a retry can follow an accepted request whose response was lost. The payload deliberately omits device names and credentials.

To listen beyond the host, explicitly change `MACSTATE_BIND_ADDRESS` in `config.env` from `127.0.0.1` to the intended IPv4 interface, then rerun the same `selfhost-compose.py ... -- up -d` command. Limit inbound access using your firewall or private network. Verify HTTPS from a separate Mac using the public origin and its normal trust store before enrolling devices. Publishing on `0.0.0.0` may expose the service on every interface.

## Operate and upgrade

Run a combined deployment check with `python3 scripts/selfhost-status.py --config "$HOME/MacStateServer/config.env"`. It reports the database, control, and proxy container states, whether HTTPS `/health` succeeds with the host's normal trust store, the live certificate expiry, whether an enabled webhook's private secret is valid, and the optional daily backup schedule and latest verified-archive status. It does not print the webhook destination or secret. Backup state is reported separately from core service readiness because local scheduling is optional. macOS hosts use a per-user LaunchAgent; Linux hosts use a persistent systemd user timer. Manual certificates with 30 or fewer days remaining are marked for renewal. Automatic mode inspects the certificate served by Caddy and flags it if expired or within seven days of expiry, which indicates renewal needs attention. The server's `/health` readiness route checks that its database connection can read the current policy row and returns 503 on failure; `/live` only reports that the process is responding. The status command exits nonzero when a service is missing or stopped, PostgreSQL is not healthy, HTTPS readiness fails, a certificate is expired or inside its warning window, or an enabled webhook secret is invalid. For a deliberate self-signed local test only, add `--ca-file "$HOME/MacStateServer/tls.crt"`; production checks should use the normal system trust store. Add `--json` for machine-readable output.

Enable a daily restore-verified backup by running `python3 scripts/selfhost-backup-schedule.py --config "$HOME/MacStateServer/config.env" install` as the account that owns the deployment and can run Docker. On macOS, the per-user LaunchAgent runs at 03:15 local time and launchd runs a missed job after wake. On Linux, the scheduler installs a per-user systemd service and persistent timer. Enable systemd lingering first so the user manager continues after logout: `sudo loginctl enable-linger "$(id -u)"`. The timer runs around 03:15 local time, including a randomized delay of up to five minutes, keeps the newest 14 verified archives, and records successes or failures in the private `backups/scheduled.log`. `status` reports whether the scheduler is enabled and active, the latest recorded result, and whether a verified archive is recent; it exits nonzero if scheduling is unavailable, the job is not ready, it has failed, or it has no archive from the last 36 hours. `remove` unloads and removes the schedule. A powered-off host cannot back itself up.

For an encrypted off-host copy, install restic (`brew install restic` on macOS, or use your Linux distribution's package manager), prepare a trusted SSH host entry and key for a backup account, and verify the server host key out of band. Restic's [SFTP repository guide](https://restic.readthedocs.io/en/stable/030_preparing_a_new_repo.html) describes the SSH setup. Create a random repository password in an owner-only file outside `MacStateServer` (mode `0600`), then initialize a dedicated SFTP repository:

```sh
RESTIC_REPOSITORY='sftp:backup-user@backup.example.net:/srv/macstate/repository' \
RESTIC_PASSWORD_FILE="$HOME/.config/macstate-restic-password" \
restic init
```

Install or replace the scheduled job with the same repository and password-file path:

```sh
python3 scripts/selfhost-backup-schedule.py --config "$HOME/MacStateServer/config.env" \
  --offsite-repository 'sftp:backup-user@backup.example.net:/srv/macstate/repository' \
  --restic-password-file "$HOME/.config/macstate-restic-password" install
```

Each scheduled run first creates and restore-verifies the local PostgreSQL archive, then asks restic to encrypt and upload the dedicated deployment directory. That includes the database archive and the configuration, TLS key, database credentials, and webhook/MFA secrets needed for host recovery. Keep the directory dedicated to MacState and private; anything placed there is included in the encrypted snapshot. After upload, the scheduler reads the database archive back from that exact restic snapshot into a private temporary directory and compares its SHA-256 with the local verified archive. If the snapshot ID is missing, the read-back fails, or the bytes differ, the run is reported as failed and remote pruning is skipped. After successful read-back it prunes snapshots carrying the `macstate-control-plane` tag using 14 daily, 8 weekly, and 12 monthly retention tiers by default. This is a time-tiered policy rather than a strict total snapshot cap; restic can keep overlapping selections or an additional oldest snapshot when a tier has too few candidates. You can change those tiers when installing the job with `--offsite-keep-daily N`, `--offsite-keep-weekly N`, and `--offsite-keep-monthly N`. Pruning is scoped to this tag, but a repository already containing MacState snapshots with the same tag is subject to these limits too; use a dedicated repository. A failed upload, read-back, or retention pass makes the scheduled run fail visibly in `status` and `backups/scheduled.log`; a verified local archive remains available, and an uploaded snapshot can remain even if read-back or pruning failed. The password value is never a command-line argument; the macOS LaunchAgent or Linux systemd unit stores only its file path. The password file must be a private, single-link regular file outside the deployment directory. To rehearse a remote restore, inspect a snapshot with `restic ls latest`, then restore it to a new private directory; never target the live deployment directory:

```sh
mkdir -m 700 "$HOME/MacStateServer-restore-rehearsal"
RESTIC_REPOSITORY='sftp:backup-user@backup.example.net:/srv/macstate/repository' \
RESTIC_PASSWORD_FILE="$HOME/.config/macstate-restic-password" \
restic restore latest --target "$HOME/MacStateServer-restore-rehearsal"
```

Inspect the restored tree and run the database restore rehearsal against the recovered archive before planning a cutover. The restic [restore guide](https://restic.readthedocs.io/en/stable/050_restore.html) covers snapshot selection. The SFTP account and repository host are part of the trusted backup boundary. Losing the repository password makes the encrypted snapshots unrecoverable. The manual backup command also accepts `--retention-count N` (1–366).

Use `python3 scripts/selfhost-compose.py --config "$HOME/MacStateServer/config.env" --` followed by `ps`, `logs`, `stop`, or `up -d`. The machine-generated configuration uses single-quoted settings; edit values in place and do not add comments or blank lines. The launcher checks private file permissions and uses the project and bind address from that configuration, ignoring conflicting `MACSTATE_` and `COMPOSE_` shell variables. It validates the TLS files, database secrets, and configured webhook secret before starting or restarting services. Run it as the same account that created the configuration. `stop` and ordinary `down` preserve the database volume. **Do not use `down -v` for a real deployment:** it deletes the database volume. The isolated test uses `down -v` only for its own uniquely named disposable project.

Upgrade a source checkout with `python3 scripts/selfhost-upgrade.py --config "$HOME/MacStateServer/config.env"`. It builds the configured server image locally. For a published image, first change `MACSTATE_SERVER_IMAGE` in the private `config.env` to the exact released tag, then add `--pull-image` to the upgrade command; it pulls that configured image instead of compiling the server on the host. For a private or test certificate, add `--ca-file "$HOME/MacStateServer/tls.crt"`. Both paths first check HTTPS readiness, create and restore-verify a database backup (retaining the newest 14 archives), recreate the Compose services, and wait for HTTPS readiness. The deployment is not changed if the current service is unhealthy or the backup fails. If building or pulling the image fails, the running deployment is left alone. If startup or readiness fails after recreation, the verified backup path is reported and retained for an administrator-led recovery; the command does not attempt a database rollback because migrations may make the old binary incompatible with the new schema. Keep a separate protected copy of the private configuration directory as part of a host recovery plan. Changing the database-password file alone does not rotate the password in an existing PostgreSQL volume; a coordinated database password rotation is required. The proxy restarts when Compose explicitly recreates its server dependency. If you recreate the server by another method or encounter an upstream resolution error, recreate the proxy using `python3 scripts/selfhost-compose.py --config "$HOME/MacStateServer/config.env" -- up -d --force-recreate proxy`.

For manual certificate renewal, securely replace `tls.crt` and `tls.key` in the private configuration directory with a matching chain and unencrypted key, retaining mode 0600 and the same owner. The launcher checks that the new certificate matches the configured HTTPS origin before recreating the proxy. Verify name, trust, and expiration from another machine. For automatic mode, Caddy obtains and renews certificates while its data directory remains persistent and writable; check the status command and Caddy logs. Renewal depends on the domain continuing to resolve to the host and the ACME challenge ports remaining reachable. This automatic path has been config-validated locally; public CA issuance and renewal have not been verified from this environment.

## Database backup and recovery rehearsal

Create an owner-only PostgreSQL custom-format archive and verify it by restoring into a temporary database in the same Compose PostgreSQL instance:

```sh
python3 scripts/selfhost-backup.py --config "$HOME/MacStateServer/config.env"
```

The command prints the archive path after the restore and temporary-database cleanup succeed. It defaults to a private `backups` directory inside the configuration directory; `--directory` selects another private, owner-only directory. It refuses existing filenames, symlinks, unsafe permissions, and ACLs. Optional `--retention-count N` prunes only MacState-managed archives after the new archive has passed restore verification; the default manual command does not prune. It backs up the `macstate` database in the Compose project named by the supplied configuration; it does not prove that a separately configured or already-running control-plane process uses that database. Do not change deployment configuration without recreating the relevant services and confirming the target. The temporary restore requires database space and can add load. The command revokes PUBLIC access to the temporary database before restoring data; PostgreSQL superusers still have access. An interrupted or failed command can leave a private `.partial` file or a `macstate_verify_…` database containing copied data; inspect those before removing them.

A backup contains device reports, repair and policy history, device-name history, administrator emails and password hashes, hashed invite tokens, and sessions. Encrypt and protect copies, keep an off-host copy, and define retention. The optional daily schedule applies local count-based retention; encrypted off-host copies are configured separately. The PostgreSQL archive does not include TLS keys, `config.env`, or `alert-webhook-secret`; protect and back up the private deployment directory separately. In automatic TLS mode, that directory includes `caddy-data`, which contains ACME and certificate private keys. A restore into the same PostgreSQL instance is a format and execution check, not proof that the archive will survive loss of that host. Restoring an older archive can restore previously revoked device credentials and administrator sessions.

To rehearse recovery without touching the active database, use the restore command with a private backup archive:

```sh
python3 scripts/selfhost-restore-rehearsal.py \
  --config "$HOME/MacStateServer/config.env" \
  --archive "$HOME/MacStateServer/backups/REPLACE-WITH-ACTUAL.dump"
```

The command refuses an existing database name, restricts ordinary database-role access, restores the archive, and checks the expected MacState administrator, policy, device, receipt, repair, policy-history, device-name-history, administrator-invite, and administrator-access-history tables. It also verifies the administrator disabled-state columns and paired-value constraint, plus the role-change audit columns and constraints. It prints the generated recovery database name and a `dropdb` command. Inspect the recovered records, then remove that database when finished. The command does not switch the running server or modify `config.env`; a planned cutover still requires a maintenance window and a separately managed database URL change. The disposable self-host integration exercises this command and verifies that the active database is left in place. A full automatic upgrade rollback and disaster-recovery cutover procedure is not implemented.

## Verification

`python3 scripts/selfhost-test.py /absolute/path/to/signed/macstatesync --image macstate-server:selfhost` creates a uniquely named disposable Compose project, temporary self-signed certificate, and temporary database volume. It publishes only a loopback test port and removes its own project, extra test server, and volume afterward. It checks rejection of a mismatched hostname before containers start and of a mismatched renewal without restarting the proxy, HTTPS login, retryable enrollment and check-in, pruning of expired unused tokens, deletion of manually revoked unused tokens, preservation of consumed retry state, secret-file configuration, the operator status command, isolation from conflicting shell variables, shared login limits across two separate server processes, the shared enrollment rate limit, database persistence across container recreation, the verified backup command and an independent restore, and certificate renewal by recreating the proxy. It inserts synthetic devices to exercise the indexed dashboard, alert, and CSV traversals at the 10,000-device export limit, including duplicate enrollment timestamps. It verifies that the real Mac agent rejects the untrusted test certificate without consuming its enrollment token. It does not test a publicly trusted certificate or an externally reachable deployment.

Exercise the encrypted SFTP path independently with `python3 scripts/selfhost-offsite-test.py`. It requires Docker or OrbStack, restic, and OpenSSH client tools. It creates a disposable local SSH/SFTP container, uses generated test keys and a repository password, invokes the scheduled backup and retention paths, verifies that an unrelated tagged snapshot survives, restores both the MacState database archive and Caddy ACME state byte-for-byte with private permissions, and removes the container and temporary files. It does not contact or modify a configured production repository.

Docker's documentation explains [Compose file-backed secrets](https://docs.docker.com/compose/how-tos/use-secrets/) and [service readiness dependencies](https://docs.docker.com/compose/how-tos/startup-order/).
