# MacState Endpoint Security through MDM

This guide describes the MDM controls needed by the optional File Activity monitor. It is a deployment template, not a ready-to-install profile or a verified MDM package. MacState does not enroll or manage devices through Apple's MDM protocol.

## Release prerequisites

Use a signed distribution build of **MacState Endpoint Security.app** installed at `/Applications/MacState Endpoint Security.app`. A development build from Xcode is for local testing and is not an MDM release. The app must contain the signed system extension `com.nexatrode.macstate.endpoint`, and the host app must be able to activate it.

The current repository does not have the Developer ID provisioning profiles, Developer ID Installer identity, or notarization credentials needed for that package. See [Releasing MacState](RELEASING.md). Do not distribute the unsigned CI build or an ad-hoc-signed development build to managed Macs.

## Approve the one system extension

Deliver a device-channel **System Extensions** payload before installing or launching the app. Apple's payload type is `com.apple.system-extension-policy`. The example explicitly allowlists the MacState Endpoint Security extension and permits only Endpoint Security extensions for the Nexatrode team. It leaves user overrides available for other extension approvals:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>PayloadContent</key>
    <array>
        <dict>
            <key>AllowedSystemExtensions</key>
            <dict>
                <key>AD7493G5S3</key>
                <array>
                    <string>com.nexatrode.macstate.endpoint</string>
                </array>
            </dict>
            <key>AllowedSystemExtensionTypes</key>
            <dict>
                <key>AD7493G5S3</key>
                <array>
                    <string>EndpointSecurityExtension</string>
                </array>
            </dict>
            <key>AllowUserOverrides</key>
            <true/>
            <key>PayloadDisplayName</key>
            <string>MacState Endpoint Security approval</string>
            <key>PayloadIdentifier</key>
            <string>dev.macstate.mdm.system-extension</string>
            <key>PayloadType</key>
            <string>com.apple.system-extension-policy</string>
            <key>PayloadUUID</key>
            <string>REPLACE-WITH-A-NEW-UUID</string>
            <key>PayloadVersion</key>
            <integer>1</integer>
        </dict>
    </array>
    <key>PayloadDisplayName</key>
    <string>MacState Endpoint Security</string>
    <key>PayloadIdentifier</key>
    <string>dev.macstate.mdm</string>
    <key>PayloadOrganization</key>
    <string>Replace with your organization</string>
    <key>PayloadType</key>
    <string>Configuration</string>
    <key>PayloadUUID</key>
    <string>REPLACE-WITH-A-DIFFERENT-NEW-UUID</string>
    <key>PayloadVersion</key>
    <integer>1</integer>
</dict>
</plist>
```

Replace both UUID markers with distinct UUIDs and change the organization and payload identifiers before importing the profile. For a fork, replace the team identifier and extension bundle identifier with the values from the signed release. Keep `AllowUserOverrides` enabled unless the organization deliberately intends to block user approval of every unlisted system extension.

Apple requires user-approved MDM for this device-channel payload. The allowlist entry can let macOS activate this exact extension without asking a local administrator to approve it. It does not install the app, grant Full Disk Access, or enroll the Mac in MacState's fleet server. Apple documents the keys and their interaction in [SystemExtensions](https://developer.apple.com/documentation/devicemanagement/systemextensions) and [Installing System Extensions and Drivers](https://developer.apple.com/documentation/systemextensions/installing-system-extensions-and-drivers).

## Grant Full Disk Access separately

File Activity also needs Full Disk Access for the Endpoint Security system extension. In MDM, this is a separate Privacy Preferences Policy Control payload (`com.apple.TCC.configuration-profile-policy`) with a `SystemPolicyAllFiles` service entry. Scope it to the exact extension bundle identifier and the designated code requirement from the signed release. Do not copy a code requirement from a development or ad-hoc build into a distribution profile. Have the MDM profile editor derive the requirement from the final signed extension, then inspect the exported profile before deployment.

Full Disk Access is broad access to protected files. MacState's monitor uses it to observe file activity for the one fixed managed file; the profile grant itself does not restrict access to that path. Deploy it only to devices and users covered by the organization's endpoint-monitoring policy. Apple's payload schema is documented in [PrivacyPreferencesPolicyControl](https://developer.apple.com/documentation/devicemanagement/privacypreferencespolicycontrol). Test the user-facing privacy behavior on each supported macOS major version before rollout.

## Install, activate, and verify

1. Deploy the System Extensions allowlist and the separately reviewed Full Disk Access payload.
2. Install the signed app at `/Applications/MacState Endpoint Security.app` using the MDM vendor's supported app-install mechanism.
3. Launch the host app so it submits the system-extension activation request. The extension is embedded in the app; copying its `.systemextension` directory by itself is not an installation method.
4. Confirm `systemextensionsctl list` reports `com.nexatrode.macstate.endpoint` as activated. In MacState, wait for **Monitoring**; an allowed profile alone does not prove that Endpoint Security accepted the subscription.
5. Change only the test managed file's permissions on a designated test Mac and confirm File Activity shows the responsible process. Restore the expected mode and confirm the monitor and policy service report the repair.
6. Remove the app and deactivate the extension using the supported app workflow before removing the MDM allowlist. Test this on a disposable Mac before fleet deployment.

This workflow has not been exercised with a real MDM service, a distribution-signed release, or a managed test Mac. Until those checks pass, use the interactive development setup in [Endpoint Security setup and live check](ENDPOINT_SECURITY.md) only on a test Mac.
