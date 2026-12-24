import sys
import plistlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from server_deploy import deploy, LocalLaunchdJob


class ServerDeploymentTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.binary, self.job = root / 'server', root / 'job'
        self.new_binary, self.new_job = root / 'new-server', root / 'new-job'
        for path, data in [(self.binary, b'old server'), (self.job, b'old job'),
                           (self.new_binary, b'new server'), (self.new_job, b'new job')]:
            path.write_bytes(data)
        self.running = True
        self.starts = []
        self.fail_new_start = False
        self.fail_old_start = False
        self.new_healthy = True

    def stop(self): self.running = False
    def start(self, path):
        data = path.read_bytes()
        self.starts.append(data)
        if (data == b'new job' and self.fail_new_start) or (data == b'old job' and self.fail_old_start):
            raise RuntimeError('bootstrap failed')
        self.running = True
    def healthy(self, path): return path.read_bytes() != b'new job' or self.new_healthy
    def run_deploy(self):
        deploy(self.binary, self.job, self.new_binary, self.new_job, True,
               self.stop, self.start, self.healthy)

    def test_success_publishes_new_artifacts(self):
        self.run_deploy()
        self.assertEqual(self.binary.read_bytes(), b'new server')
        self.assertEqual(self.job.read_bytes(), b'new job')
        self.assertTrue(self.running)
        self.assertEqual(self.binary.stat().st_mode & 0o777, 0o700)
        self.assertEqual(self.job.stat().st_mode & 0o777, 0o600)
        self.assertEqual(list(self.binary.parent.glob('.server-rollback-*')), [])

    def test_failed_bootstrap_restores_and_restarts_old_job(self):
        self.fail_new_start = True
        with self.assertRaisesRegex(RuntimeError, 'prior server artifacts were restored'):
            self.run_deploy()
        self.assertEqual(self.binary.read_bytes(), b'old server')
        self.assertEqual(self.job.read_bytes(), b'old job')
        self.assertEqual(self.starts, [b'new job', b'old job'])
        self.assertTrue(self.running)

    def test_unhealthy_replacement_is_stopped_before_old_job_restarts(self):
        self.new_healthy = False
        with self.assertRaisesRegex(RuntimeError, 'prior server artifacts were restored'):
            self.run_deploy()
        self.assertEqual(self.binary.read_bytes(), b'old server')
        self.assertEqual(self.job.read_bytes(), b'old job')
        self.assertTrue(self.running)
        self.assertEqual(self.starts, [b'new job', b'old job'])

    def test_failed_rollback_retains_private_backups(self):
        self.fail_new_start = self.fail_old_start = True
        with self.assertRaisesRegex(RuntimeError, 'rollback was incomplete'):
            self.run_deploy()
        backup, = self.binary.parent.glob('.server-rollback-*')
        self.assertEqual(backup.stat().st_mode & 0o777, 0o700)
        self.assertEqual((backup / 'server').read_bytes(), b'old server')
        self.assertEqual((backup / 'job.plist').read_bytes(), b'old job')
        self.assertEqual((backup / 'job.plist').stat().st_mode & 0o777, 0o600)

    def test_stop_failure_does_not_replace_artifacts(self):
        def fail_stop(): raise RuntimeError('could not stop')
        with self.assertRaisesRegex(RuntimeError, 'Could not confirm'):
            deploy(self.binary, self.job, self.new_binary, self.new_job, True,
                   fail_stop, self.start, self.healthy)
        self.assertEqual(self.binary.read_bytes(), b'old server')
        self.assertEqual(self.job.read_bytes(), b'old job')
        self.assertEqual(self.starts, [])

    def test_interrupted_backup_blocks_a_new_deployment(self):
        backup = self.binary.parent / '.server-rollback-interrupted'
        backup.mkdir()
        (backup / 'job.plist').write_bytes(b'preserve')
        with self.assertRaisesRegex(RuntimeError, 'needs review'):
            self.run_deploy()
        self.assertEqual(self.binary.read_bytes(), b'old server')
        self.assertEqual((backup / 'job.plist').read_bytes(), b'preserve')
        self.assertTrue(self.running)
        self.assertEqual(self.starts, [])

    def test_failed_first_install_removes_only_new_artifacts(self):
        self.binary.unlink()
        self.job.unlink()
        self.running = False
        self.fail_new_start = True
        with self.assertRaisesRegex(RuntimeError, 'prior server artifacts were restored'):
            deploy(self.binary, self.job, self.new_binary, self.new_job, False,
                   self.stop, self.start, self.healthy)
        self.assertFalse(self.binary.exists())
        self.assertFalse(self.job.exists())
        self.assertFalse(self.running)

    def test_health_rejects_a_different_process_listening_on_the_port(self):
        self.job.write_bytes(plistlib.dumps({'EnvironmentVariables': {'PUBLIC_ORIGIN': 'http://127.0.0.1:8787'}}))
        controller = LocalLaunchdJob('gui/1', 'test', self.job, attempts=1, delay=0)
        with patch.object(controller, 'state', return_value={'state = running', 'pid = 123'}), \
             patch('server_deploy.subprocess.run') as lsof, \
             patch('server_deploy.urllib.request.urlopen') as request:
            lsof.return_value.returncode = 1
            lsof.return_value.stdout = ''
            self.assertFalse(controller.healthy(self.job))
            request.assert_not_called()


if __name__ == '__main__': unittest.main()
