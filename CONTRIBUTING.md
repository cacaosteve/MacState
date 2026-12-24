# Contributing to MacState

MacState is a macOS fleet visibility project with a Swift agent, a Vapor/PostgreSQL control plane, and optional local policy and Endpoint Security services. The routine test suite does not install a root service, activate an extension, or require Apple signing credentials.

## Before opening a change

Use a current macOS and Xcode installation for the Swift packages, app builds, and launchd integration checks. GitHub Actions is disabled for this repository and the workflow is manual-dispatch-only in source; run these checks locally.

Run the core checks from the repository root:

```sh
swift test
swift test --package-path Server
python3 -m unittest discover -s Tests -p '*_test.py'
./scripts/lab-test.sh
./scripts/app-smoke-test.sh
```

The launchd lab requires a logged-in GUI session. It creates temporary jobs and removes them when the run finishes. The app smoke test exercises the app model and helper lifecycle without requiring you to operate the window. On Linux, the self-host deployment check builds and exercises a disposable HTTPS/PostgreSQL stack:

```sh
docker build -f Server/Dockerfile -t macstate-server:local .
python3 scripts/selfhost-test.py --image macstate-server:local --skip-agent-tls-check
```

The skipped check is only the final real-Mac helper certificate-trust probe; the server, HTTPS, database, enrollment, check-in, backup, restore, and upgrade checks still run.

## Change guidelines

- Keep enrollment credentials and server secrets out of source, fixtures, command output, and issue reports. Redact device tokens, passwords, private keys, and database contents before sharing logs.
- Preserve the distinction between reported posture and settings MacState can change. The fleet server evaluates posture; it does not turn FileVault or the firewall on.
- Keep system-level installers and Endpoint Security activation separate from routine tests. They can change the Mac or prompt for administrator or Apple approval.
- Add or update tests for behavioral changes, and update the relevant guide when an install step, security boundary, or supported behavior changes.
- Include the macOS version, MacState component/version, reproduction steps, and relevant redacted logs in bug reports.

## Apple signing and distribution

Routine pull requests must not need Developer ID identities, provisioning profiles, notarization credentials, MDM access, or a live Endpoint Security approval. Those are separate release and deployment checks documented in [`docs/RELEASING.md`](docs/RELEASING.md), [`docs/ENDPOINT_SECURITY.md`](docs/ENDPOINT_SECURITY.md), and [`docs/MDM_DEPLOYMENT.md`](docs/MDM_DEPLOYMENT.md).
