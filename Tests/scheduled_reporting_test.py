"""Exercise the built scheduled helper with isolated, deliberately failing state."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
import uuid

HELPER = Path(__file__).resolve().parents[1] / '.build/debug/macstatesync'

@unittest.skipUnless(HELPER.is_file(), 'build the debug macstatesync helper first')
class ScheduledReportingTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='macstate-scheduled-test-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        device_id = str(uuid.uuid4()); origin = 'http://invalid.example'
        self.write('credential.json', {'serverURL': origin, 'deviceID': device_id,
                                       'deviceToken': 'a' * 64, 'cliPath': '/usr/bin/false'})
        self.write('status.json', {'serverURL': origin, 'deviceID': device_id, 'message': 'Connected',
                                   'lastCheckIn': '2000-01-01T00:00:00Z', 'pending': True, 'checkInSeconds': 30})
        self.write('pending.json', {'batchID': str(uuid.uuid4()), 'observedAt': '2000-01-01T00:00:00Z',
                                    'policy': {'identifier': 'managed-file-v1', 'revision': 1},
                                    'report': {'protocolVersion': 1, 'repaired': False, 'events': []}})
        (self.root / '.lock').touch(mode=0o600)

    def write(self, name, value):
        path = self.root / name
        path.write_text(json.dumps(value)); path.chmod(0o600)

    def scheduled(self):
        return subprocess.run([str(HELPER), 'scheduled', '--directory', str(self.root),
                               '--expected-uid', str(os.getuid())], capture_output=True, text=True, timeout=20)

    def test_failure_persists_retry_and_keeps_pending_batch(self):
        pending = (self.root / 'pending.json').read_bytes()
        self.assertNotEqual(self.scheduled().returncode, 0)
        status = json.loads((self.root / 'status.json').read_text())
        self.assertEqual(status['consecutiveFailures'], 1)
        self.assertIn('retryAfter', status)
        self.assertTrue(status['pending'])
        self.assertEqual((self.root / 'pending.json').read_bytes(), pending)

    def test_unwritable_state_preserves_pending_batch_and_previous_status(self):
        before = {name: (self.root / name).read_bytes() for name in ('pending.json', 'status.json')}
        self.root.chmod(0o500)
        try:
            self.assertNotEqual(self.scheduled().returncode, 0)
            for name, data in before.items(): self.assertEqual((self.root / name).read_bytes(), data)
        finally:
            self.root.chmod(0o700)

    def test_corrupt_status_is_not_overwritten(self):
        (self.root / 'status.json').write_text('{')
        self.assertNotEqual(self.scheduled().returncode, 0)
        self.assertEqual((self.root / 'status.json').read_text(), '{')

if __name__ == '__main__': unittest.main()
