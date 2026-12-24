#!/usr/bin/env python3
"""Report local signing prerequisites for a notarized MacState release."""

from __future__ import annotations

import argparse
import datetime as dt
import glob
import hashlib
import plistlib
import re
import subprocess
import sys
from pathlib import Path

TEAM = "AD7493G5S3"
HOST_ID = "com.nexatrode.macstate"
EXTENSION_ID = f"{HOST_ID}.endpoint"
PROFILE_DIR = Path.home() / "Library/Developer/Xcode/UserData/Provisioning Profiles"


def parse_identities(output: str) -> list[tuple[str, str]]:
    return re.findall(r"\b([0-9A-Fa-f]{40})\s+\"([^\"]+)\"", output)


def current_distribution_profiles(profiles: list[dict], now: dt.datetime,
                                  developer_id_fingerprints: set[str]) -> dict[str, dict]:
    required = {
        HOST_ID: "com.apple.developer.system-extension.install",
        EXTENSION_ID: "com.apple.developer.endpoint-security.client",
    }
    found: dict[str, str] = {}
    for profile in profiles:
        entitlements = profile.get("Entitlements", {})
        app_id = entitlements.get("com.apple.application-identifier", "")
        if not app_id.startswith(TEAM + "."):
            continue
        bundle_id = app_id[len(TEAM) + 1 :]
        capability = required.get(bundle_id)
        if capability is None or entitlements.get(capability) is not True:
            continue
        expiration = profile.get("ExpirationDate")
        if not isinstance(expiration, dt.datetime):
            continue
        if expiration.tzinfo is None:
            expiration = expiration.replace(tzinfo=dt.timezone.utc)
        if expiration <= now:
            continue
        certificates = profile.get("DeveloperCertificates", [])
        certificate_fingerprints = {
            hashlib.sha1(certificate).hexdigest().upper()
            for certificate in certificates if isinstance(certificate, bytes)
        }
        if certificate_fingerprints.isdisjoint(developer_id_fingerprints):
            continue
        found[bundle_id] = profile
    return found


def release_checks(product: str, identity_names: set[str], profile_map: dict[str, dict],
                   notary_available: bool) -> dict[str, bool]:
    application = any("Developer ID Application:" in name for name in identity_names)
    if product == "standard-app":
        # The regular app has no system-extension entitlement and is distributed
        # as a notarized app archive, so it needs no Installer certificate/profile.
        return {
            "Developer ID Application certificate": application,
            "notarytool Keychain profile": notary_available,
        }
    if product != "endpoint-security":
        raise ValueError("Unsupported release product")
    return {
        "Developer ID Application certificate": application,
        "Developer ID Installer certificate": any("Developer ID Installer:" in name for name in identity_names),
        f"Developer ID profile for {HOST_ID}": HOST_ID in profile_map,
        f"Developer ID profile for {EXTENSION_ID}": EXTENSION_ID in profile_map,
        "notarytool Keychain profile": notary_available,
    }


def profile_includes_identity(profile: dict | None, fingerprint: str | None) -> bool:
    if profile is None or fingerprint is None:
        return False
    return any(isinstance(certificate, bytes) and
               hashlib.sha1(certificate).hexdigest().upper() == fingerprint.upper()
               for certificate in profile.get("DeveloperCertificates", []))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--product", choices=("standard-app", "endpoint-security"), default="endpoint-security",
                        help="standard MacState app or the app with the Endpoint Security system extension")
    parser.add_argument("--notary-profile", default="macstate-notary", help="notarytool Keychain profile name")
    parser.add_argument("--host-profile-uuid", help="Require this exact host profile UUID")
    parser.add_argument("--extension-profile-uuid", help="Require this exact extension profile UUID")
    parser.add_argument("--application-identity", help="Require this exact Developer ID Application identity")
    parser.add_argument("--installer-identity", help="Require this exact Developer ID Installer identity")
    args = parser.parse_args()

    product_name = "standard MacState app" if args.product == "standard-app" else "Endpoint Security app"
    print(f"MacState notarized-release preflight ({product_name})")
    try:
        identity_output = subprocess.run(
            ["/usr/bin/security", "find-identity", "-v", "-p", "codesigning"],
            check=True, capture_output=True, text=True,
        ).stdout
        records = parse_identities(identity_output)
    except (OSError, subprocess.CalledProcessError) as error:
        print(f"FAIL: cannot inspect code-signing identities ({error})")
        return 1

    names = {name for _, name in records}
    record_fingerprints = {name: fingerprint.upper() for fingerprint, name in records}
    developer_id_fingerprints = {
        fingerprint.upper() for fingerprint, name in records if "Developer ID Application:" in name
    }
    decoded: list[dict] = []
    profile_map: dict[str, dict] = {}
    if args.product == "endpoint-security":
        for filename in glob.glob(str(PROFILE_DIR / "*.provisionprofile")):
            try:
                raw = subprocess.run(
                    ["/usr/bin/security", "cms", "-D", "-i", filename],
                    check=True, capture_output=True,
                ).stdout
                decoded.append(plistlib.loads(raw))
            except (OSError, subprocess.CalledProcessError, plistlib.InvalidFileException):
                continue
        profile_map = current_distribution_profiles(decoded, dt.datetime.now(dt.timezone.utc),
                                                    developer_id_fingerprints)

    try:
        subprocess.run(
            ["/usr/bin/xcrun", "notarytool", "history", "--keychain-profile", args.notary_profile],
            check=True, capture_output=True, text=True, timeout=20,
        )
        notary_ok = True
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
        notary_ok = False
    checks = release_checks(args.product, names, profile_map, notary_ok)
    if args.product == "endpoint-security":
        if args.application_identity:
            app_fingerprint = record_fingerprints.get(args.application_identity)
            checks["Requested Developer ID Application identity"] = (
                app_fingerprint is not None and "Developer ID Application:" in args.application_identity
            )
            checks["Host profile includes requested signing identity"] = profile_includes_identity(
                profile_map.get(HOST_ID), app_fingerprint)
            checks["Extension profile includes requested signing identity"] = profile_includes_identity(
                profile_map.get(EXTENSION_ID), app_fingerprint)
        if args.installer_identity:
            checks["Requested Developer ID Installer identity"] = (
                args.installer_identity in names and "Developer ID Installer:" in args.installer_identity
            )
        if args.host_profile_uuid:
            checks["Requested host profile UUID"] = profile_map.get(HOST_ID, {}).get("UUID") == args.host_profile_uuid
        if args.extension_profile_uuid:
            checks["Requested extension profile UUID"] = profile_map.get(EXTENSION_ID, {}).get("UUID") == args.extension_profile_uuid
    for check, available in checks.items():
        detail = f"notarytool Keychain profile {args.notary_profile}" if check == "notarytool Keychain profile" else check
        print(f"{'OK' if available else 'MISSING'}: {detail}")

    ready = all(checks.values())
    print("READY: release prerequisites are present" if ready else "NOT READY: resolve the missing items above before release")
    return 0 if ready else 1


if __name__ == "__main__":
    sys.exit(main())
