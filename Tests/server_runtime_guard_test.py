import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from types import SimpleNamespace

from scripts.server_runtime_guard import require_safe_runtime_initialization


class ServerRuntimeGuardTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.runtime = Path(self.temp.name) / 'runtime.json'

    def tearDown(self):
        self.temp.cleanup()

    def test_missing_runtime_refuses_existing_compose_project(self):
        calls = []

        def runner(command, **kwargs):
            calls.append((command, kwargs))
            if command[1] == 'volume':
                return SimpleNamespace(stdout='')
            return SimpleNamespace(stdout=json.dumps([
                {'Name': 'other-project', 'Status': 'exited(0)'},
                {'Name': 'macstate-control', 'Status': 'running(1)'},
            ]))

        with self.assertRaisesRegex(RuntimeError, 'Refusing to generate replacement database or administrator credentials'):
            require_safe_runtime_initialization(self.runtime, 'macstate-control', runner)
        self.assertFalse(self.runtime.exists())
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][0], ['docker', 'compose', 'ls', '--all', '--format', 'json'])
        self.assertTrue(calls[0][1]['check'])

    def test_missing_runtime_allows_bootstrap_when_project_is_absent(self):
        calls = []

        def runner(command, **kwargs):
            calls.append(command)
            return SimpleNamespace(stdout='[]' if command[1] == 'compose' else '')

        require_safe_runtime_initialization(self.runtime, 'macstate-control', runner)
        self.assertEqual(calls, [
            ['docker', 'compose', 'ls', '--all', '--format', 'json'],
            ['docker', 'volume', 'ls', '--filter', 'label=com.docker.compose.project=macstate-control',
             '--format', '{{.Name}}'],
        ])
        self.assertFalse(self.runtime.exists())

    def test_existing_runtime_skips_compose_probe(self):
        self.runtime.write_text('{}')

        def runner(*args, **kwargs):
            self.fail('An existing runtime must not inspect Docker projects')

        require_safe_runtime_initialization(self.runtime, 'macstate-control', runner)

    def test_cannot_confirm_project_absence_fails_closed(self):
        def runner(*args, **kwargs):
            raise subprocess.CalledProcessError(1, args[0], stderr='Docker unavailable')

        with self.assertRaisesRegex(RuntimeError, 'could not be inspected'):
            require_safe_runtime_initialization(self.runtime, 'macstate-control', runner)
        self.assertFalse(self.runtime.exists())

    def test_malformed_project_list_fails_closed(self):
        def runner(*args, **kwargs):
            return SimpleNamespace(stdout='{}')

        with self.assertRaisesRegex(RuntimeError, 'invalid project list'):
            require_safe_runtime_initialization(self.runtime, 'macstate-control', runner)
        self.assertFalse(self.runtime.exists())

    def test_orphaned_compose_volume_prevents_credential_regeneration(self):
        def runner(command, **kwargs):
            if command[1] == 'compose':
                return SimpleNamespace(stdout='[]')
            return SimpleNamespace(stdout='macstate-control_postgres-data\n')

        with self.assertRaisesRegex(RuntimeError, 'persistent Compose volume'):
            require_safe_runtime_initialization(self.runtime, 'macstate-control', runner)
        self.assertFalse(self.runtime.exists())

    def test_cannot_confirm_volume_absence_fails_closed(self):
        def runner(command, **kwargs):
            if command[1] == 'compose':
                return SimpleNamespace(stdout='[]')
            raise subprocess.CalledProcessError(1, command, stderr='Docker unavailable')

        with self.assertRaisesRegex(RuntimeError, 'could not be inspected'):
            require_safe_runtime_initialization(self.runtime, 'macstate-control', runner)
        self.assertFalse(self.runtime.exists())


if __name__ == '__main__':
    unittest.main()
