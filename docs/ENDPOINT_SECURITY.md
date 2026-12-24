# See which process changed managed.json

Open `MacState.xcodeproj` and choose **MacState Endpoint Security → My Mac**. This scheme builds a SwiftUI host and embeds the **MacState File Monitor** system extension. The **MacState** scheme remains the local demo. Leave the extension target itself to Xcode as a build dependency.

The only monitored file is `/Library/Application Support/MacState/state/managed.json`. The monitor works independently of the server, fleet enrollment and policy checks. Changing the Policy tab to Local demo leaves this target unchanged.

For a future managed rollout, see the [MDM deployment guide](MDM_DEPLOYMENT.md). It covers a narrow system-extension allowlist and the separate Full Disk Access payload; neither has been validated with a distribution release and live MDM service.

## Sign and activate

1. Confirm the installed LaunchDaemon is available with `./scripts/macstate.sh status` as the operator who prepared the install. For a new machine follow [Install the LaunchDaemon](../README.md#install-the-launchdaemon). Its root-owned configuration identifies the operator allowed to view activity.
2. In Xcode, check **Signing & Capabilities** for both targets below. They use automatic signing and the same Apple Developer team from `Endpoint/Signing.xcconfig`. The team needs Endpoint Security capability access for the extension App ID. Check the actual development profiles even if Apple has approved the team. Signing can register these identifiers in the developer account.
3. Build with **⌘B**. In Products, reveal **MacState Endpoint Security.app** in Finder. Copy that signed app to **/Applications**. Open the copy in Applications. A build launched from DerivedData can’t normally activate a system extension.
4. In **File activity**, click **Enable extension**. Follow the macOS approval prompts and keep the app open. If macOS requests a restart, restart before testing. Use **Refresh** after returning to the app.
5. When prompted, enable **MacState File Monitor** under **System Settings → Privacy & Security → Full Disk Access**. It may appear under its extension identifier. Return to the app and choose **Retry monitoring**. Wait for **Monitoring**. Only that state confirms an active subscription.

After replacing an existing app with a newer build, use **Update extension** in File activity. macOS may request approval or a restart. The app only accepts a replacement with a higher extension build number; an enabled older extension does not update just because the host app was copied.

| Xcode target | Bundle ID | Required capability |
| --- | --- | --- |
| MacState Endpoint Security | `com.nexatrode.macstate` | System Extension installation |
| MacStateMonitor | `com.nexatrode.macstate.endpoint` | Endpoint Security client |

Both use the macOS app group `$(DEVELOPMENT_TEAM).com.nexatrode.macstate` and its `.events` Mach service. The host checks the extension's signing identifier and team. The extension checks the host's signing identifier, team and effective UID. The authenticated request only reads a snapshot or retries a failed subscription. It carries no path or policy.

If Xcode reports a missing profile, select the authorized team, confirm the capability for the extension App ID and refresh the profiles. A profile for the ordinary app cannot sign the extension. These instructions cover development on a Mac. Public Developer ID distribution and notarization require separate validation.

## Live check

Start with **Monitoring** in File activity and **Compliant** for the installed service in Policy. This optional test changes only the project-owned file. It removes the owner's write bit temporarily. The installed agent should restore the approved mode on its next reconciliation.

```sh
sudo chmod 0400 "/Library/Application Support/MacState/state/managed.json"
```

Look for these two operations, newest first in the app. The PID and time come from macOS.

| Process | Operation | Meaning |
| --- | --- | --- |
| `dev.macstate.macstated` | Replaced file | The agent renamed a prepared file over the old one. |
| `chmod` | Set permissions to 0400 | The process changed the original file's mode. |

Under **Policy → Installed service**, inspect the repair event for the observed mode, restored `0600` and new inode. Use **Reconcile** to request an immediate check if needed. A subsequent compliant check should leave the file untouched. If the daemon was stopped during the test, restore the approved mode with `sudo chmod 0600 "/Library/Application Support/MacState/state/managed.json"`.

**Disable extension** requests deactivation through macOS. Follow any prompts and wait for completion before removing the host app. The LaunchDaemon remains independent. Disable the monitor before uninstalling the daemon so the operator configuration is still available.

## How attribution works

- `Sources/MacStateMonitor/EndpointMonitor.swift` prepares literal target filters for the installed path and its Data volume spelling, inverts only target path muting, then subscribes to seven NOTIFY event types. Any setup failure closes the client. The monitor makes no authorization decisions.
- `EndpointEvents.swift` checks every target again, including both rename destinations and the source. It decodes the event timestamp, the acting process's executable basename, PID, code-signing identifier and team identifier before the ES callback returns. The signing fields come from `es_process_t`; missing or malformed values remain absent. It keeps no ES pointers, file contents, command lines or executable paths in the activity records. Unsigned processes may have no signing identifier or team, and a signing identifier names the signed code rather than proving that it is trustworthy.
- `EndpointEvents.swift` persists the latest 100 records to `/Library/Application Support/MacState/monitor/activity.json`, so history survives extension and MacState app restarts. The directory is root-owned mode `0700`; the JSON file is root-owned mode `0600`, checked as a regular single-link file and replaced atomically. Unsafe paths disable persistence while monitoring continues in memory and the UI reports that state. The app receives records only through the authenticated extension XPC service. The app polls every two seconds while the tab is open. No activity goes to the web dashboard. Uninstall removes this known history file.
- The row identifies the immediate process. A script may appear as its helper or interpreter. An executable name can be ambiguous, and PIDs can be reused; signing identifiers and team identifiers add context but are not a policy verdict. A single save can generate several events. ES can drop events, and the selected operations do not cover every filesystem mechanism or alternate hard-link path. Use the daemon's verified before/after record for the final state.

## Verify a build

```sh
swift test --filter MacStateMonitorTests
xcodebuild -project MacState.xcodeproj -scheme 'MacState Endpoint Security' \
  -configuration Debug -derivedDataPath .build/EndpointSigned build
./scripts/verify-endpoint.sh ".build/EndpointSigned/Build/Products/Debug/MacState Endpoint Security.app"
```

For a compile and packaging check without provisioning, use a separate build directory.

```sh
xcodebuild -project MacState.xcodeproj -scheme 'MacState Endpoint Security' \
  -configuration Debug -derivedDataPath .build/Endpoint CODE_SIGNING_ALLOWED=NO build
./scripts/verify-endpoint.sh ".build/Endpoint/Build/Products/Debug/MacState Endpoint Security.app" --unsigned
```

The unsigned bundle is only for build verification. The tests construct ES messages and check subscription failures and local XPC without activating the extension. The live check requires macOS approval and Full Disk Access.

Apple references include [Monitoring system events with Endpoint Security](https://developer.apple.com/documentation/endpointsecurity/monitoring-system-events-with-endpoint-security), [Installing system extensions](https://developer.apple.com/documentation/systemextensions/installing-system-extensions-and-drivers) and [Provisioning with managed capabilities](https://developer.apple.com/help/account/reference/provisioning-with-managed-capabilities).
