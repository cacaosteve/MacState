import importlib.util
import json
from pathlib import Path
import plistlib
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts' / 'verify-staged-install.py'


class StagedInstallTests(unittest.TestCase):
    def setUp(self):
        self.assertTrue(SCRIPT.exists(), 'Prepared install artifacts need strict validation')
        spec = importlib.util.spec_from_file_location('verify_staged_install', SCRIPT)
        self.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.module)
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.stage = Path(self.temp.name)
        self.config = dict(serviceName='dev.macstate.agent', stateDirectory='/Library/Application Support/MacState/state',
                           allowedUID=501, intervalSeconds=10, clientRequirement='cdhash H"'+'a'*40+'"',
                           serverRequirement='cdhash H"'+'b'*40+'"')
        self.job = dict(Label='dev.macstate.agent',
                        ProgramArguments=['/Library/PrivilegedHelperTools/dev.macstate.macstated', '--config',
                                          '/Library/Application Support/MacState/config.json'],
                        MachServices={'dev.macstate.agent': True}, RunAtLoad=True, KeepAlive=True,
                        ThrottleInterval=10, UserName='root', GroupName='wheel')

    def write_artifacts(self):
        (self.stage/'config.json').write_text(json.dumps(self.config))
        (self.stage/'job.plist').write_bytes(plistlib.dumps(self.job))

    def test_accepts_prepared_fixed_policy(self):
        self.write_artifacts()
        self.module.verify(self.stage)

    def test_rejects_unexpected_launchd_environment(self):
        self.job['EnvironmentVariables'] = {'SOME_SETTING': 'unexpected'}
        self.write_artifacts()
        with self.assertRaises(ValueError): self.module.verify(self.stage)

    def test_rejects_background_process_type(self):
        self.job['ProcessType'] = 'Background'
        self.write_artifacts()
        with self.assertRaises(ValueError): self.module.verify(self.stage)

    def test_rejects_unexpected_program_argument(self):
        self.job['ProgramArguments'].append('--unexpected')
        self.write_artifacts()
        with self.assertRaises(ValueError): self.module.verify(self.stage)

    def test_rejects_disabled_launch_and_additional_service(self):
        for key, value in [('RunAtLoad', False), ('MachServices', {'dev.macstate.agent': True, 'other': True})]:
            original = self.job[key]
            self.job[key] = value
            self.write_artifacts()
            with self.subTest(key=key), self.assertRaises(ValueError): self.module.verify(self.stage)
            self.job[key] = original

    def test_rejects_duplicate_configuration_keys(self):
        self.write_artifacts()
        (self.stage/'config.json').write_text('{"allowedUID":501,"allowedUID":502}')
        with self.assertRaises(ValueError): self.module.verify(self.stage)

    def test_rejects_oversized_prepared_artifacts(self):
        self.write_artifacts()
        (self.stage/'job.plist').write_bytes(b'x' * 16385)
        with self.assertRaises(ValueError): self.module.verify(self.stage)

    def test_rejects_altered_target_uid_or_signature_pin(self):
        for key, value in [('stateDirectory', '/tmp/other'), ('allowedUID', True),
                           ('intervalSeconds', 0), ('clientRequirement', 'anchor apple')]:
            original = self.config[key]
            self.config[key] = value
            self.write_artifacts()
            with self.subTest(key=key), self.assertRaises(ValueError): self.module.verify(self.stage)
            self.config[key] = original


if __name__ == '__main__':
    unittest.main()
