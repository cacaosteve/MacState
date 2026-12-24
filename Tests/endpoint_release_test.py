import importlib.util
from pathlib import Path
import plistlib
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/endpoint-export-options.py"
SPEC = importlib.util.spec_from_file_location("endpoint_export_options", SCRIPT)
module = importlib.util.module_from_spec(SPEC)
assert SPEC.loader
SPEC.loader.exec_module(module)


class EndpointReleaseTests(unittest.TestCase):
    @staticmethod
    def build_settings(target, configuration, host_profile, extension_profile):
        result = subprocess.run([
            "xcodebuild", "-project", str(ROOT / "MacState.xcodeproj"), "-target", target,
            "-configuration", configuration, "-destination", "generic/platform=macOS",
            "-showBuildSettings", f"MACSTATE_HOST_PROFILE_UUID={host_profile}",
            f"MACSTATE_EXTENSION_PROFILE_UUID={extension_profile}",
        ], capture_output=True, text=True, check=True)
        settings = {}
        for line in result.stdout.splitlines():
            if " = " in line:
                parts = line.strip().split(" = ", 1)
                if len(parts) == 2:
                    settings[parts[0]] = parts[1]
        return settings

    def test_export_options_map_distinct_profiles_to_exact_bundle_ids(self):
        result = module.options("AD7493G5S3", "Developer ID Application: Nexatrode LLC (AD7493G5S3)",
                                "11111111-1111-1111-1111-111111111111",
                                "22222222-2222-2222-2222-222222222222")
        self.assertEqual(result["method"], "developer-id")
        self.assertEqual(result["signingStyle"], "manual")
        self.assertEqual(result["teamID"], "AD7493G5S3")
        self.assertEqual(result["provisioningProfiles"], {
            "com.nexatrode.macstate": "11111111-1111-1111-1111-111111111111",
            "com.nexatrode.macstate.endpoint": "22222222-2222-2222-2222-222222222222",
        })

    def test_export_options_refuse_reused_or_invalid_profiles_and_identity(self):
        base = ["AD7493G5S3", "Developer ID Application: Nexatrode LLC (AD7493G5S3)",
                "11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222"]
        for index, replacement in [(0, "bad-team"), (1, "Apple Development: Someone"),
                                   (2, "invalid"), (3, base[2])]:
            values = list(base); values[index] = replacement
            with self.subTest(index=index), self.assertRaises(ValueError): module.options(*values)

    def test_export_file_is_exclusive(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "ExportOptions.plist"
            command = [sys.executable, str(SCRIPT), "--output", str(path), "--team", "AD7493G5S3",
                       "--certificate", "Developer ID Application: Nexatrode LLC (AD7493G5S3)",
                       "--host-profile", "11111111-1111-1111-1111-111111111111",
                       "--extension-profile", "22222222-2222-2222-2222-222222222222"]
            self.assertEqual(subprocess.run(command, capture_output=True).returncode, 0)
            before = path.read_bytes()
            self.assertEqual(plistlib.loads(before)["method"], "developer-id")
            self.assertNotEqual(subprocess.run(command, capture_output=True).returncode, 0)
            self.assertEqual(path.read_bytes(), before)

    def test_xcode_release_profiles_are_separate_and_debug_stays_automatic(self):
        host_profile = "11111111-1111-1111-1111-111111111111"
        extension_profile = "22222222-2222-2222-2222-222222222222"
        host = self.build_settings("MacState Endpoint Security", "Release", host_profile, extension_profile)
        extension = self.build_settings("MacStateMonitor", "Release", host_profile, extension_profile)
        self.assertEqual(host["CODE_SIGN_STYLE"], "Manual")
        self.assertEqual(extension["CODE_SIGN_STYLE"], "Manual")
        self.assertEqual(host["CODE_SIGN_IDENTITY"], "Developer ID Application")
        self.assertEqual(extension["CODE_SIGN_IDENTITY"], "Developer ID Application")
        self.assertEqual(host["PROVISIONING_PROFILE_SPECIFIER"], host_profile)
        self.assertEqual(extension["PROVISIONING_PROFILE_SPECIFIER"], extension_profile)
        debug = self.build_settings("MacState Endpoint Security", "Debug", host_profile, extension_profile)
        self.assertEqual(debug["CODE_SIGN_STYLE"], "Automatic")
        self.assertEqual(debug["CODE_SIGN_IDENTITY"], "Apple Development")


if __name__ == "__main__":
    unittest.main()
