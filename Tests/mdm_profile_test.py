import pathlib
import plistlib
import re
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[1]
DOC = ROOT / 'docs' / 'MDM_DEPLOYMENT.md'


class MDMProfileTemplateTests(unittest.TestCase):
    def test_system_extension_example_is_narrow_and_valid_plist(self):
        text = DOC.read_text()
        match = re.search(r'```xml\n(.*?)\n```', text, re.S)
        self.assertIsNotNone(match)
        xml = match.group(1)
        xml = xml.replace('REPLACE-WITH-A-NEW-UUID', 'B399B4D9-DA81-4CD0-9D95-EE5C6B41FA21')
        xml = xml.replace('REPLACE-WITH-A-DIFFERENT-NEW-UUID', 'B911CF07-D52D-498B-90CB-97E54F36D386')
        profile = plistlib.loads(xml.encode())

        self.assertEqual(profile['PayloadType'], 'Configuration')
        self.assertNotEqual(profile['PayloadUUID'], profile['PayloadContent'][0]['PayloadUUID'])
        payload, = profile['PayloadContent']
        self.assertEqual(payload['PayloadType'], 'com.apple.system-extension-policy')
        self.assertEqual(payload['AllowedSystemExtensions'], {
            'AD7493G5S3': ['com.nexatrode.macstate.endpoint']
        })
        self.assertEqual(payload['AllowedSystemExtensionTypes'], {
            'AD7493G5S3': ['EndpointSecurityExtension']
        })
        self.assertTrue(payload['AllowUserOverrides'])

    def test_guide_discloses_full_disk_access_scope_and_unverified_rollout(self):
        text = DOC.read_text()
        self.assertIn('Full Disk Access is broad access to protected files.', text)
        self.assertIn('has not been exercised with a real MDM service', text)
        self.assertIn('device-channel', text)


if __name__ == '__main__':
    unittest.main()
