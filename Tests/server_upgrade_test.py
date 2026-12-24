import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import server_upgrade


class ServerUpgradeTests(unittest.TestCase):
    def test_first_install_does_not_back_up(self):
        calls = []
        archive = server_upgrade.deploy_with_backup('root', 'stage', {}, False, False,
            lambda: calls.append('deploy'), lambda *args, **kwargs: self.fail('unexpected backup'))
        self.assertIsNone(archive)
        self.assertEqual(calls, ['deploy'])

    def test_loaded_upgrade_verifies_backup_before_deploy(self):
        calls = []
        def backup(root, stage, server_url_reader):
            self.assertEqual((root, stage), ('root', 'stage'))
            self.assertEqual(server_url_reader(), 'running')
            calls.append('backup')
            return 'verified.dump'
        with patch.object(server_upgrade, 'current_server_url', return_value='running'):
            archive = server_upgrade.deploy_with_backup('root', 'stage', {'DATABASE_URL': 'running'}, True, True,
                lambda: calls.append('deploy'), backup)
        self.assertEqual(archive, 'verified.dump')
        self.assertEqual(calls, ['backup', 'deploy'])

    def test_offline_upgrade_uses_configured_target(self):
        calls = []
        def backup(root, stage, server_url_reader):
            self.assertEqual(server_url_reader(), 'target')
            calls.append('backup')
            return 'verified.dump'
        server_upgrade.deploy_with_backup('root', 'stage', {'DATABASE_URL': 'target'}, True, False,
            lambda: calls.append('deploy'), backup)
        self.assertEqual(calls, ['backup', 'deploy'])

    def test_backup_failure_prevents_deployment(self):
        calls = []
        def fail(*args, **kwargs): raise RuntimeError('verification failed')
        with self.assertRaisesRegex(RuntimeError, 'verification failed'):
            server_upgrade.deploy_with_backup('root', 'stage', {}, True, True,
                lambda: calls.append('deploy'), fail)
        self.assertEqual(calls, [])

    def test_loaded_upgrade_rejects_target_mismatching_running_server(self):
        calls = []
        def backup(root, stage, server_url_reader):
            server_url_reader()
            self.fail('mismatched target was accepted')
        with patch.object(server_upgrade, 'current_server_url', return_value='running'):
            with self.assertRaises(RuntimeError):
                server_upgrade.deploy_with_backup('root', 'stage', {'DATABASE_URL': 'other'}, True, True,
                    lambda: calls.append('deploy'), backup)
        self.assertEqual(calls, [])

    def test_backup_is_reported_before_deployment_failure(self):
        calls = []
        def fail():
            calls.append('deploy')
            raise RuntimeError('deployment failed')
        with self.assertRaisesRegex(RuntimeError, 'deployment failed'):
            server_upgrade.deploy_with_backup('root', 'stage', {}, True, True, fail,
                lambda *args, **kwargs: 'verified.dump', lambda path: calls.append(path))
        self.assertEqual(calls, ['verified.dump', 'deploy'])


if __name__ == '__main__': unittest.main()
