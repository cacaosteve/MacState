#!/usr/bin/env python3
"""Write the explicit Xcode Developer ID export settings for MacState."""

import argparse
import plistlib
import re
from pathlib import Path

HOST_ID = "com.nexatrode.macstate"
EXTENSION_ID = HOST_ID + ".endpoint"
UUID_PATTERN = re.compile(r"^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$")


def options(team: str, certificate: str, host_profile: str, extension_profile: str) -> dict:
    if not re.fullmatch(r"[A-Z0-9]{10}", team):
        raise ValueError("Invalid Apple team ID")
    if not certificate.startswith("Developer ID Application:"):
        raise ValueError("Expected a Developer ID Application certificate")
    if not UUID_PATTERN.fullmatch(host_profile) or not UUID_PATTERN.fullmatch(extension_profile):
        raise ValueError("Provisioning profiles must be UUIDs")
    if host_profile.lower() == extension_profile.lower():
        raise ValueError("Host and extension need different profiles")
    return {
        "method": "developer-id",
        "destination": "export",
        "signingStyle": "manual",
        "teamID": team,
        "signingCertificate": certificate,
        "provisioningProfiles": {HOST_ID: host_profile, EXTENSION_ID: extension_profile},
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--team", required=True)
    parser.add_argument("--certificate", required=True)
    parser.add_argument("--host-profile", required=True)
    parser.add_argument("--extension-profile", required=True)
    args = parser.parse_args()
    value = options(args.team, args.certificate, args.host_profile, args.extension_profile)
    with args.output.open("xb") as output:
        plistlib.dump(value, output, fmt=plistlib.FMT_XML, sort_keys=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
