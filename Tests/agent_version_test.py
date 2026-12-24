import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class AgentVersionTests(unittest.TestCase):
    def test_reported_version_matches_every_xcode_marketing_version(self):
        protocol = (ROOT / "Sources/MacStateProtocol/FleetProtocol.swift").read_text()
        project = (ROOT / "MacState.xcodeproj/project.pbxproj").read_text()
        reported = re.search(r'public static let current = "([^"]+)"', protocol)
        marketing_versions = re.findall(r"MARKETING_VERSION = ([^;]+);", project)
        self.assertIsNotNone(reported, "AgentVersion.current is missing")
        self.assertTrue(marketing_versions, "Xcode project has no MARKETING_VERSION settings")
        self.assertEqual(set(marketing_versions), {reported.group(1)})


if __name__ == "__main__":
    unittest.main()
