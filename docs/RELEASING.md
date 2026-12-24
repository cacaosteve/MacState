# Releasing MacState

## Standard app

The standard **MacState** app can be notarized with the Developer ID Application identity. It does not require the Endpoint Security extension's distribution profiles or a Developer ID Installer certificate.

1. Create an app-specific password for the Apple ID that belongs to the `AD7493G5S3` team. Keep the password private; do not pass it as a command-line argument.
2. Store a notarization profile in the macOS Keychain. `notarytool` prompts for the app-specific password:

   ```sh
   xcrun notarytool store-credentials macstate-notary \
     --apple-id YOUR_APPLE_ID \
     --team-id AD7493G5S3
   ```

3. Check the local prerequisites:

   ```sh
   python3 scripts/release-preflight.py --product standard-app
   ```

4. Build, notarize, staple, assess with Gatekeeper, and create the versioned ZIP and SHA-256 file:

   ```sh
   MACSTATE_DEVELOPER_ID_APPLICATION='Developer ID Application: Nexatrode LLC (AD7493G5S3)' \
   MACSTATE_DEVELOPMENT_TEAM=AD7493G5S3 \
   MACSTATE_RELEASE_VERSION=0.1.0 \
   ./scripts/release-standard-app.sh
   ```

The output defaults to `dist/MacState-0.1.0.zip`. The script fails before publishing if preflight, signing, notarization, stapling, or Gatekeeper assessment fails. Override the output directory with `MACSTATE_RELEASE_OUTPUT_DIR` and the profile name with `MACSTATE_NOTARY_PROFILE` when needed.

Apple documents saving `notarytool` credentials to Keychain in [TN3147](https://developer.apple.com/documentation/technotes/tn3147-migrating-to-the-latest-notarization-tool). The standard release ZIP contains the app and its three helpers. It does not install the root LaunchDaemon or include File Activity.

## Endpoint Security app

Run the separate gate:

```sh
python3 scripts/release-preflight.py --product endpoint-security
```

In addition to the Developer ID Application identity and notarization profile, this product needs a Developer ID Installer certificate and current Developer ID provisioning profiles that authorize both `com.nexatrode.macstate` with `com.apple.developer.system-extension.install` and `com.nexatrode.macstate.endpoint` with `com.apple.developer.endpoint-security.client`. Apple Development profiles do not satisfy this gate. The Endpoint Security scheme still needs a reviewed distribution archive and live install/upgrade verification before it can be described as a distributable product.

The Endpoint Security scheme has separate Release signing configurations for the host app and system extension. Each setting accepts its own Developer ID provisioning profile UUID; both profiles must authorize the current Developer ID Application certificate and required capability for their bundle ID. Debug remains on Xcode automatic signing for local development.

After the Apple account has issued the two Developer ID profiles and a Developer ID Installer certificate is available in the keychain, build a signed, notarized installer package:

```sh
export MACSTATE_DEVELOPER_ID_APPLICATION='Developer ID Application: Nexatrode LLC (AD7493G5S3)'
export MACSTATE_DEVELOPER_ID_INSTALLER='Developer ID Installer: Nexatrode LLC (AD7493G5S3)'
export MACSTATE_DEVELOPMENT_TEAM='AD7493G5S3'
export MACSTATE_HOST_PROFILE_UUID='HOST-PROFILE-UUID'
export MACSTATE_EXTENSION_PROFILE_UUID='EXTENSION-PROFILE-UUID'
export MACSTATE_NOTARY_PROFILE='macstate-notary'
./scripts/release-endpoint-security.sh
```

The script checks the exact requested signing identities, profile UUIDs, profile capabilities, and that both profiles include the requested Developer ID Application certificate. It archives with manual Release signing, exports with Xcode's `developer-id` method, verifies the host and extension signatures and entitlements, notarizes and staples the app, then builds, notarizes, staples, and Gatekeeper-assesses a signed installer package. It refuses to overwrite a versioned package already in `dist/`.

This package installs the Endpoint Security app under `/Applications`. It does not configure a management server or replace the separate root policy LaunchDaemon installer. A live install, extension activation, upgrade, rollback, and notarization run still require the Apple credentials and macOS approvals described in [ENDPOINT_SECURITY.md](ENDPOINT_SECURITY.md).
