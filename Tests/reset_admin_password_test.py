import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
spec = importlib.util.spec_from_file_location('reset_admin_password', ROOT / 'scripts/reset-admin-password.py')
reset = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reset)


class PasswordRecoveryTests(unittest.TestCase):
    def setUp(self):
        old_port = os.environ.pop('MACSTATE_DB_PORT', None)
        if old_port is not None: self.addCleanup(os.environ.__setitem__, 'MACSTATE_DB_PORT', old_port)
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.local = self.root / '.local'; self.local.mkdir(mode=0o700)
        self.runtime = self.local / 'runtime.json'
        self.url = 'postgres://macstate:db-secret@127.0.0.1:55432/macstate?sslmode=disable'
        self.runtime.write_text(json.dumps({'DATABASE_URL': self.url, 'ADMIN_EMAIL': 'admin@example.test'}))
        os.chmod(self.runtime, 0o600)
        self.compose = self.local / 'postgres.env'
        self.compose.write_text('MACSTATE_DB_PORT=55432\n'); os.chmod(self.compose, 0o600)
        self.executable = self.root / 'MacStateServer'
        self.executable.write_text('fixture'); os.chmod(self.executable, 0o700)

    def test_preflight_requires_matching_local_database_and_private_files(self):
        prepared = reset.prepare(self.root, self.root, lambda: self.url)
        self.assertEqual(prepared, (self.executable, self.url, 'admin@example.test'))
        with self.assertRaises(RuntimeError): reset.prepare(self.root, self.root, lambda: self.url + 'x')
        self.compose.write_text('MACSTATE_DB_PORT=9999\n')
        with self.assertRaises(RuntimeError): reset.prepare(self.root, self.root, lambda: self.url)
        self.compose.write_text('MACSTATE_DB_PORT=55432\n')
        remote = self.url.replace('127.0.0.1', 'example.test')
        self.runtime.write_text(json.dumps({'DATABASE_URL': remote, 'ADMIN_EMAIL': 'admin@example.test'}))
        with self.assertRaises(RuntimeError): reset.prepare(self.root, self.root, lambda: remote)
        os.chmod(self.runtime, 0o644)
        with self.assertRaises(RuntimeError): reset.prepare(self.root, self.root, lambda: remote)

    def test_rejects_symlinks_and_access_control_lists(self):
        self.runtime.unlink(); self.runtime.symlink_to(self.executable)
        with self.assertRaises(OSError): reset.prepare(self.root, self.root, lambda: self.url)
        self.runtime.unlink(); self.runtime.write_text('{}'); os.chmod(self.runtime, 0o600)
        subprocess.run(['/bin/chmod', '+a', 'everyone allow read', str(self.runtime)], check=True)
        with self.assertRaises(RuntimeError): reset.safe_regular(self.runtime, max_size=16_384)
        subprocess.run(['/bin/chmod', '-N', str(self.runtime)], check=True)

    def test_new_password_goes_only_to_stdin_and_is_not_echoed(self):
        password = 'correct horse battery 123!'
        run = Mock(return_value=subprocess.CompletedProcess([], 0, stdout='', stderr=''))
        reset.recover((self.executable, self.url, 'admin@example.test'), password, password, runner=run)
        args, kwargs = run.call_args
        self.assertNotIn(password, repr(args))
        self.assertNotIn(password, repr(kwargs['env']))
        self.assertEqual(json.loads(kwargs['input'])['newPassword'], password)
        self.assertEqual(args[0][1], 'reset-admin-password')

    def test_invalid_confirmation_and_failed_child_do_not_expose_secrets(self):
        run = Mock()
        with self.assertRaises(ValueError): reset.recover((self.executable, self.url, 'admin'), 'short', 'short', runner=run)
        with self.assertRaises(ValueError): reset.recover((self.executable, self.url, 'admin'), 'a' * 16, 'b' * 16, runner=run)
        with self.assertRaises(ValueError): reset.recover((self.executable, self.url, 'admin'), 'é' * 37, 'é' * 37, runner=run)
        run.assert_not_called()
        run.return_value = subprocess.CompletedProcess([], 1, stdout='secret-child-output', stderr='secret-child-error')
        with self.assertRaises(RuntimeError) as error:
            reset.recover((self.executable, self.url, 'admin'), 'a' * 16, 'a' * 16, runner=run)
        self.assertNotIn('secret-child', str(error.exception))
        self.assertNotIn('a' * 16, str(error.exception))


if __name__ == '__main__': unittest.main()
