import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts' / 'server_backup.py'


class ServerBackupTests(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location('server_backup', SCRIPT)
        self.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.module)
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        os.chmod(self.directory, 0o700)

    def test_publishes_only_after_verification_with_private_mode(self):
        def produce(fd): os.write(fd, b'archive')
        def verify(fd):
            self.assertFalse((self.directory / 'backup.dump').exists())
            self.assertEqual(os.read(fd, 100), b'archive')
        result = self.module.create_archive(self.directory, 'backup.dump', produce, verify)
        self.assertEqual(result.read_bytes(), b'archive')
        self.assertEqual(result.stat().st_mode & 0o777, 0o600)
        self.assertEqual([p.name for p in self.directory.iterdir()], ['backup.dump'])

    def test_failed_verification_removes_partial_and_preserves_existing(self):
        existing = self.directory / 'existing.dump'
        existing.write_bytes(b'keep')
        def fail(_): raise RuntimeError('verification failed')
        with self.assertRaises(RuntimeError):
            self.module.create_archive(self.directory, 'backup.dump', lambda fd: os.write(fd, b'partial'), fail)
        self.assertEqual(existing.read_bytes(), b'keep')
        self.assertEqual([p.name for p in self.directory.iterdir()], ['existing.dump'])

    def test_refuses_existing_destination_or_unsafe_directory(self):
        existing = self.directory / 'backup.dump'
        existing.write_bytes(b'keep')
        with self.assertRaises(FileExistsError):
            self.module.create_archive(self.directory, 'backup.dump', lambda fd: os.write(fd, b'new'), lambda fd: None)
        self.assertEqual(existing.read_bytes(), b'keep')
        os.chmod(self.directory, 0o755)
        with self.assertRaises(RuntimeError):
            self.module.create_archive(self.directory, 'other.dump', lambda fd: None, lambda fd: None)

    def test_refuses_symlink_directory_and_path_names(self):
        link = self.directory / 'link'
        link.symlink_to(self.directory, target_is_directory=True)
        with self.assertRaises((OSError, RuntimeError)):
            self.module.create_archive(link, 'backup.dump', lambda fd: None, lambda fd: None)
        with self.assertRaises(ValueError):
            self.module.create_archive(self.directory, '../escape.dump', lambda fd: None, lambda fd: None)

    def test_refuses_access_control_list_and_symlink_destination(self):
        subprocess.run(['/bin/chmod', '+a', 'everyone allow list', str(self.directory)], check=True)
        with self.assertRaises(RuntimeError):
            self.module.create_archive(self.directory, 'backup.dump', lambda fd: None, lambda fd: None)
        subprocess.run(['/bin/chmod', '-N', str(self.directory)], check=True)
        victim = self.directory / 'victim'
        victim.write_bytes(b'keep')
        (self.directory / 'backup.dump').symlink_to(victim)
        with self.assertRaises(FileExistsError):
            self.module.create_archive(self.directory, 'backup.dump', lambda fd: os.write(fd, b'new'), lambda fd: None)
        self.assertEqual(victim.read_bytes(), b'keep')

    def test_source_database_follows_the_configured_recovery_database(self):
        self.assertEqual(self.module.source_database('postgres://macstate:secret@127.0.0.1:55432/macstate?sslmode=disable', 55432), 'macstate')
        self.assertEqual(self.module.source_database('postgres://macstate:secret@localhost:55432/macstate_recovery?sslmode=disable', 55432), 'macstate_recovery')

    def test_source_database_rejects_other_servers_and_connection_overrides(self):
        urls = [
            'postgres://macstate:secret@example.com:55432/macstate',
            'postgres://macstate:secret@127.0.0.1:9999/macstate',
            'postgres://other:secret@127.0.0.1:55432/macstate',
            'postgres://macstate:secret@127.0.0.1:55432/macstate?host=remote',
            'postgres://macstate:secret@127.0.0.1:55432/macstate?dbname=other',
            'postgres://macstate:secret@127.0.0.1:55432/macstate/other',
            'postgres://macstate:secret@127.0.0.1:55432/-bad',
            'postgres://macstate:secret@127.0.0.1:55432/macstate#fragment',
        ]
        for url in urls:
            with self.subTest(url=url), self.assertRaises(ValueError):
                self.module.source_database(url, 55432)

    def test_running_server_url_must_match_runtime_without_exposing_secrets(self):
        configured = 'postgres://macstate:secret@127.0.0.1:55432/macstate?sslmode=disable'
        output = 'environment = {\n  DATABASE_URL => ' + configured + '\n}\n'
        self.assertEqual(self.module.running_server_url(output), configured)
        for invalid in ['', 'DATABASE_URL => first\nDATABASE_URL => second\n']:
            with self.assertRaises(RuntimeError): self.module.running_server_url(invalid)
        with self.assertRaises(RuntimeError) as error:
            self.module.require_matching_server(configured, configured.replace('macstate?', 'recovery?'))
        self.assertNotIn('secret', str(error.exception))
        self.module.require_matching_server(configured, configured)

    def test_backup_refuses_mismatched_running_server_before_creating_archive(self):
        root = self.directory / 'root'
        (root / '.local').mkdir(parents=True)
        configured = 'postgres://macstate:secret@127.0.0.1:55432/recovery?sslmode=disable'
        (root / '.local/runtime.json').write_text(json.dumps({'DATABASE_URL': configured}))
        running = configured.replace('/recovery?', '/macstate?')
        with patch.object(self.module.subprocess, 'run') as run, self.assertRaises(RuntimeError):
            self.module.backup(root, self.directory, server_url_reader=lambda: running)
        run.assert_not_called()
        self.assertFalse((self.directory / 'backups').exists())


if __name__ == '__main__': unittest.main()
