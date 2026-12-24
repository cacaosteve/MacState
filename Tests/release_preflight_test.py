import datetime as dt
import hashlib
import importlib.util
import pathlib
import unittest


SCRIPT = pathlib.Path(__file__).resolve().parents[1] / "scripts/release-preflight.py"
SPEC = importlib.util.spec_from_file_location("release_preflight", SCRIPT)
release_preflight = importlib.util.module_from_spec(SPEC)
assert SPEC.loader
SPEC.loader.exec_module(release_preflight)


class ReleasePreflightTests(unittest.TestCase):
    def setUp(self):
        self.now = dt.datetime(2026, 12, 24, tzinfo=dt.timezone.utc)

    @staticmethod
    def profile(bundle_id, capability, expires, name="fixture", certificate=b"developer-id"):
        return {
            "Name": name,
            "UUID": "11111111-1111-1111-1111-111111111111" if bundle_id == release_preflight.HOST_ID else "22222222-2222-2222-2222-222222222222",
            "ExpirationDate": expires,
            "DeveloperCertificates": [certificate],
            "Entitlements": {
                "com.apple.application-identifier": f"{release_preflight.TEAM}.{bundle_id}",
                capability: True,
            },
        }

    def test_requires_matching_host_and_endpoint_capabilities(self):
        certificate = b"developer-id-application-certificate"
        fingerprint = hashlib.sha1(certificate).hexdigest().upper()
        profiles = [
            self.profile(release_preflight.HOST_ID, "com.apple.developer.system-extension.install", self.now + dt.timedelta(days=1), certificate=certificate),
            self.profile(release_preflight.EXTENSION_ID, "com.apple.developer.endpoint-security.client", self.now + dt.timedelta(days=1), certificate=certificate),
        ]
        self.assertEqual(
            set(release_preflight.current_distribution_profiles(profiles, self.now, {fingerprint})),
            {release_preflight.HOST_ID, release_preflight.EXTENSION_ID},
        )
        matched = release_preflight.current_distribution_profiles(profiles, self.now, {fingerprint})
        self.assertEqual(matched[release_preflight.HOST_ID]["UUID"], "11111111-1111-1111-1111-111111111111")
        self.assertEqual(matched[release_preflight.EXTENSION_ID]["UUID"], "22222222-2222-2222-2222-222222222222")

    def test_requested_profile_and_signing_identity_must_match_exactly(self):
        certificate = b"developer-id-application-certificate"
        fingerprint = hashlib.sha1(certificate).hexdigest().upper()
        profiles = [
            self.profile(release_preflight.HOST_ID, "com.apple.developer.system-extension.install", self.now + dt.timedelta(days=1), certificate=certificate),
            self.profile(release_preflight.EXTENSION_ID, "com.apple.developer.endpoint-security.client", self.now + dt.timedelta(days=1), certificate=certificate),
        ]
        matched = release_preflight.current_distribution_profiles(profiles, self.now, {fingerprint})
        self.assertEqual(matched[release_preflight.HOST_ID]["UUID"], "11111111-1111-1111-1111-111111111111")
        self.assertTrue(release_preflight.profile_includes_identity(matched[release_preflight.HOST_ID], fingerprint))
        self.assertFalse(release_preflight.profile_includes_identity(matched[release_preflight.EXTENSION_ID], "0" * 40))
        self.assertFalse(release_preflight.profile_includes_identity(None, fingerprint))

    def test_rejects_expired_wrong_capability_and_wrong_app_id(self):
        certificate = b"developer-id-application-certificate"
        fingerprint = hashlib.sha1(certificate).hexdigest().upper()
        profiles = [
            self.profile(release_preflight.HOST_ID, "com.apple.developer.system-extension.install", self.now, certificate=certificate),
            self.profile(release_preflight.EXTENSION_ID, "com.apple.developer.system-extension.install", self.now + dt.timedelta(days=1), certificate=certificate),
            self.profile("com.other.app", "com.apple.developer.endpoint-security.client", self.now + dt.timedelta(days=1), certificate=certificate),
        ]
        self.assertEqual(release_preflight.current_distribution_profiles(profiles, self.now, {fingerprint}), {})

    def test_rejects_development_profile_for_distribution_certificate(self):
        profiles = [self.profile(release_preflight.HOST_ID,
                                 "com.apple.developer.system-extension.install",
                                 self.now + dt.timedelta(days=1), certificate=b"apple-development")]
        distribution_fingerprint = hashlib.sha1(b"developer-id").hexdigest().upper()
        self.assertEqual(release_preflight.current_distribution_profiles(
            profiles, self.now, {distribution_fingerprint}), {})

    def test_identity_names_only_extract_quoted_certificate_names(self):
        output = '  1) 0123456789ABCDEF0123456789ABCDEF01234567 "Developer ID Application: Example LLC (TEAM)"\n  2) 1234567890ABCDEF1234567890ABCDEF12345678 "Apple Development: Example (TEAM)"\n'
        self.assertEqual(
            release_preflight.parse_identities(output),
            [("0123456789ABCDEF0123456789ABCDEF01234567", "Developer ID Application: Example LLC (TEAM)"),
             ("1234567890ABCDEF1234567890ABCDEF12345678", "Apple Development: Example (TEAM)")],
        )

    def test_standard_app_needs_application_identity_and_notary_but_no_extension_or_installer_assets(self):
        names = {"Developer ID Application: Example LLC (TEAM)"}
        checks = release_preflight.release_checks("standard-app", names, {}, True)
        self.assertEqual(checks, {
            "Developer ID Application certificate": True,
            "notarytool Keychain profile": True,
        })
        self.assertFalse(all(release_preflight.release_checks("standard-app", names, {}, False).values()))

    def test_endpoint_security_app_keeps_its_additional_distribution_requirements(self):
        checks = release_preflight.release_checks("endpoint-security", {
            "Developer ID Application: Example LLC (TEAM)",
        }, {}, True)
        self.assertEqual(len(checks), 5)
        self.assertTrue(checks["Developer ID Application certificate"])
        self.assertTrue(checks["notarytool Keychain profile"])
        self.assertFalse(checks["Developer ID Installer certificate"])
        self.assertFalse(checks[f"Developer ID profile for {release_preflight.HOST_ID}"])
        self.assertFalse(checks[f"Developer ID profile for {release_preflight.EXTENSION_ID}"])


if __name__ == "__main__":
    unittest.main()
