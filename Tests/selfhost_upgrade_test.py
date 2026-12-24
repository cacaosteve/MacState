import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts/selfhost-upgrade.py'
spec = importlib.util.spec_from_file_location('macstate_selfhost_upgrade', SCRIPT)
upgrade_module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(upgrade_module)


class SelfHostUpgradeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name) / 'deployment'
        self.directory.mkdir(mode=0o700)
        self.config = self.directory / 'config.env'
        self.values = {
            'MACSTATE_PROJECT_NAME': 'macstate-upgrade-test',
            'MACSTATE_DEPLOY_DIR': str(self.directory),
            'MACSTATE_UID': str(os.getuid()),
            'MACSTATE_GID': str(os.getgid()),
            'MACSTATE_SERVER_IMAGE': 'macstate-server:upgrade-test',
            'MACSTATE_ADMIN_EMAIL': 'a@example.test',
            'MACSTATE_PUBLIC_ORIGIN': 'https://fleet.example.test',
            'MACSTATE_BIND_ADDRESS': '127.0.0.1',
            'MACSTATE_PORT': '443',
        }
        self.config.write_text(''.join(f"{key}='{value}'\n" for key, value in self.values.items()))
        self.config.chmod(0o600)
        (self.directory / 'alert-webhook-secret').write_bytes(b'')
        (self.directory / 'alert-webhook-secret').chmod(0o600)
        self.archive = self.directory / 'backups' / 'macstate-verified.dump'
        self.archive.parent.mkdir(mode=0o700)
        self.archive.write_bytes(b'verified archive fixture')
        self.archive.chmod(0o600)

    def runner(self, calls, *, fail=None):
        def run(command, **kwargs):
            calls.append((command, kwargs))
            if fail == len(calls):
                raise subprocess.CalledProcessError(1, command)
            if 'selfhost-backup.py' in command[1]:
                return subprocess.CompletedProcess(command, 0,
                    f'Restore-verified database backup: {self.archive}\n', '')
            return subprocess.CompletedProcess(command, 0, '', '')
        return run

    def test_upgrade_backs_up_builds_restarts_and_waits_for_readiness(self):
        calls = []
        health_results = iter([(True, 'healthy'), (False, 'starting'), (True, 'healthy')])
        archive = upgrade_module.upgrade(self.config, runner=self.runner(calls),
            health=lambda origin, ca_file=None: next(health_results), sleep=lambda _: None)
        self.assertEqual(archive, self.archive)
        self.assertEqual(len(calls), 3)
        self.assertIn('selfhost-backup.py', calls[0][0][1])
        self.assertEqual(calls[0][0][-2:], ['--retention-count', '14'])
        self.assertEqual(calls[1][0][0:2], ['docker', 'build'])
        self.assertIn('macstate-server:upgrade-test', calls[1][0])
        self.assertEqual(calls[2][0][-3:], ['--', 'up', '-d'])

    def test_unready_current_server_stops_before_backup(self):
        calls = []
        with self.assertRaisesRegex(upgrade_module.UpgradeFailure, 'Current deployment is not ready'):
            upgrade_module.upgrade(self.config, runner=self.runner(calls),
                                   health=lambda origin, ca_file=None: (False, 'database unavailable'))
        self.assertEqual(calls, [])

    def test_backup_failure_does_not_build_or_restart(self):
        calls = []
        with self.assertRaisesRegex(upgrade_module.UpgradeFailure, 'backup failed'):
            upgrade_module.upgrade(self.config, runner=self.runner(calls, fail=1),
                                   health=lambda origin, ca_file=None: (True, 'healthy'))
        self.assertEqual(len(calls), 1)

    def test_build_failure_keeps_verified_backup_and_does_not_restart(self):
        calls = []
        with self.assertRaises(upgrade_module.UpgradeFailure) as raised:
            upgrade_module.upgrade(self.config, runner=self.runner(calls, fail=2),
                                   health=lambda origin, ca_file=None: (True, 'healthy'))
        self.assertEqual(raised.exception.backup, self.archive)
        self.assertEqual(len(calls), 2)
        self.assertTrue(self.archive.exists())

    def test_pull_upgrade_uses_the_configured_release_image_after_backup(self):
        self.values['MACSTATE_SERVER_IMAGE'] = 'ghcr.io/cacaosteve/macstate-server:0.2.0'
        self.config.write_text(''.join(f"{key}='{value}'\n" for key, value in self.values.items()))
        calls = []
        archive = upgrade_module.upgrade(self.config, pull_image=True, runner=self.runner(calls),
            health=lambda origin, ca_file=None: (True, 'healthy'))
        self.assertEqual(archive, self.archive)
        self.assertEqual(len(calls), 3)
        self.assertIn('selfhost-backup.py', calls[0][0][1])
        self.assertEqual(calls[1][0], ['docker', 'pull', 'ghcr.io/cacaosteve/macstate-server:0.2.0'])
        self.assertEqual(calls[2][0][-3:], ['--', 'up', '-d'])

    def test_pull_failure_keeps_verified_backup_and_does_not_restart(self):
        calls = []
        with self.assertRaisesRegex(upgrade_module.UpgradeFailure, 'Image pull failed') as raised:
            upgrade_module.upgrade(self.config, pull_image=True, runner=self.runner(calls, fail=2),
                                   health=lambda origin, ca_file=None: (True, 'healthy'))
        self.assertEqual(raised.exception.backup, self.archive)
        self.assertEqual(len(calls), 2)
        self.assertTrue(self.archive.exists())

    def test_readiness_failure_keeps_backup_and_does_not_claim_rollback(self):
        calls = []
        health_results = iter([(True, 'healthy'), (False, 'migration failed'), (False, 'still unavailable')])
        with self.assertRaises(upgrade_module.UpgradeFailure) as raised:
            upgrade_module.upgrade(self.config, runner=self.runner(calls),
                health=lambda origin, ca_file=None: next(health_results), sleep=lambda _: None,
                attempts=2, interval=0)
        self.assertIn('no automatic database rollback was attempted', str(raised.exception))
        self.assertEqual(raised.exception.backup, self.archive)
        self.assertEqual(len(calls), 3)
        self.assertTrue(self.archive.exists())

    def test_backup_path_must_be_a_private_regular_single_link_file(self):
        link = self.archive.with_name('linked.dump')
        link.symlink_to(self.archive)
        with self.assertRaisesRegex(upgrade_module.UpgradeFailure, 'private regular file'):
            upgrade_module.verified_archive_path(f'Restore-verified database backup: {link}\n')
        os.chmod(self.archive, 0o644)
        with self.assertRaisesRegex(upgrade_module.UpgradeFailure, 'private regular file'):
            upgrade_module.verified_archive_path(f'Restore-verified database backup: {self.archive}\n')


if __name__ == '__main__':
    unittest.main()
