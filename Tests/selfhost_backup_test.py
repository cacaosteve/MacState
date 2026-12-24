import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts/selfhost-backup.py'
spec = importlib.util.spec_from_file_location('selfhost_backup', SCRIPT)
module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)


class SelfHostBackupTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name); os.chmod(self.root, 0o700)

    def test_archive_is_private_and_published_only_after_verification(self):
        def verify(fd):
            self.assertFalse((self.root/'backup.dump').exists())
            self.assertEqual(os.read(fd, 100), b'archive')
        result = module.create_archive(self.root, 'backup.dump', lambda fd: os.write(fd, b'archive'), verify)
        self.assertEqual(result.read_bytes(), b'archive')
        self.assertEqual(result.stat().st_mode & 0o777, 0o600)
        self.assertEqual(sorted(p.name for p in self.root.iterdir()), ['backup.dump'])

    def test_retention_keeps_newest_managed_archives_and_preserves_other_files(self):
        names=['macstate-20260101T000000Z-00000001.dump',
               'macstate-20260102T000000Z-00000002.dump',
               'macstate-20260103T000000Z-00000003.dump',
               'macstate-20260104T000000Z-00000004.dump']
        for name in names: (self.root/name).write_text(name); (self.root/name).chmod(0o600)
        unrelated=self.root/'operator-notes.txt'; unrelated.write_text('retain'); unrelated.chmod(0o600)
        removed=module.prune_backups(self.root,2)
        self.assertEqual(set(removed),set(names[:2]))
        self.assertEqual({path.name for path in self.root.iterdir()},set(names[2:]+['operator-notes.txt']))

    def test_retention_rejects_linked_managed_backup_before_deleting_anything(self):
        newest=self.root/'macstate-20260102T000000Z-00000002.dump'
        oldest=self.root/'macstate-20260101T000000Z-00000001.dump'
        victim=self.root/'victim'; newest.write_text('new'); victim.write_text('keep')
        for path in (newest,victim): path.chmod(0o600)
        os.link(victim,oldest)
        with self.assertRaisesRegex(ValueError,'unsafe type'):
            module.prune_backups(self.root,1)
        self.assertTrue(newest.exists()); self.assertTrue(oldest.exists()); self.assertEqual(victim.read_text(),'keep')

    def test_retention_count_is_bounded(self):
        for count in (0,367):
            with self.subTest(count=count), self.assertRaisesRegex(ValueError,'between 1 and 366'):
                module.prune_backups(self.root,count)

    def test_failed_verification_and_existing_destination_do_not_replace_data(self):
        existing = self.root/'backup.dump'; existing.write_bytes(b'keep')
        with self.assertRaises(FileExistsError):
            module.create_archive(self.root, 'backup.dump', lambda fd: os.write(fd, b'new'), lambda _: None)
        self.assertEqual(existing.read_bytes(), b'keep')
        def fail(_): raise RuntimeError('invalid archive')
        with self.assertRaisesRegex(RuntimeError, 'invalid archive'):
            module.create_archive(self.root, 'other.dump', lambda fd: os.write(fd, b'partial'), fail)
        self.assertEqual(sorted(p.name for p in self.root.iterdir()), ['backup.dump'])
        victim = self.root/'victim'; victim.write_bytes(b'untouched')
        (self.root/'link.dump').symlink_to(victim)
        with self.assertRaises(FileExistsError):
            module.create_archive(self.root, 'link.dump', lambda fd: os.write(fd, b'new'), lambda _: None)
        self.assertEqual(victim.read_bytes(), b'untouched')

    def test_refuses_unsafe_directory_symlink_and_filename(self):
        link = self.root/'link'; link.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises((OSError, ValueError)): module.create_archive(link, 'x', lambda _: None, lambda _: None)
        with self.assertRaises(ValueError): module.create_archive(self.root, '../escape', lambda _: None, lambda _: None)
        os.chmod(self.root, 0o755)
        with self.assertRaises(ValueError): module.create_archive(self.root, 'x', lambda _: None, lambda _: None)

    def test_replaced_temporary_file_is_not_published_or_deleted(self):
        victim = self.root/'victim'; victim.write_text('untouched')
        def replace(_):
            temporary = next(self.root.glob('.backup-*.partial'))
            temporary.rename(self.root/'displaced')
            temporary.symlink_to(victim)
        with self.assertRaisesRegex(ValueError, 'changed'):
            module.create_archive(self.root, 'backup.dump', lambda fd: os.write(fd, b'archive'), replace)
        self.assertFalse((self.root/'backup.dump').exists())
        self.assertEqual(victim.read_text(), 'untouched')
        self.assertTrue(next(self.root.glob('.backup-*.partial')).is_symlink())

    def test_uses_frozen_project_configuration_and_restore_before_publish(self):
        config = self.root/'config.env'; config.write_text('original'); config.chmod(0o600)
        values = {'MACSTATE_PROJECT_NAME':'macstate-test', 'MACSTATE_DEPLOY_DIR':str(self.root),
                  'MACSTATE_UID':str(os.getuid()), 'MACSTATE_GID':str(os.getgid()),
                  'MACSTATE_SERVER_IMAGE':'example:test', 'MACSTATE_ADMIN_EMAIL':'a@example.test',
                  'MACSTATE_PUBLIC_ORIGIN':'https://example.test', 'MACSTATE_BIND_ADDRESS':'127.0.0.1', 'MACSTATE_PORT':'443'}
        calls = []; scratch = []
        def run(args, **kwargs):
            action = args[args.index('database')+1]; calls.append(action)
            frozen = Path(args[args.index('--env-file')+1]).read_text()
            self.assertIn("MACSTATE_PROJECT_NAME='macstate-test'", frozen)
            self.assertNotIn('MACSTATE_PROJECT_NAME', kwargs['env'])
            if action == 'pg_dump': os.write(kwargs['stdout'], b'archive'); config.write_text('changed')
            if action == 'createdb': scratch.append(args[-1])
            if action == 'psql': self.assertEqual(args[-1], 'REVOKE ALL ON DATABASE "' + scratch[0] + '" FROM PUBLIC')
            if action == 'pg_restore': self.assertEqual(os.read(kwargs['stdin'], 100), b'archive')
            return subprocess.CompletedProcess(args, 0)
        with mock.patch.object(module.compose, 'load_config', return_value=(config, values)), \
             mock.patch.object(module.compose, 'validate_database_secrets') as validate, \
             mock.patch.dict(os.environ, {'MACSTATE_PROJECT_NAME':'wrong', 'COMPOSE_PROJECT_NAME':'wrong'}):
            archive = module.backup(config, run=run)
        validate.assert_called_once_with(self.root)
        self.assertEqual(calls, ['pg_dump', 'createdb', 'psql', 'pg_restore', 'dropdb'])
        self.assertEqual(archive.read_bytes(), b'archive')
        self.assertEqual(archive.stat().st_mode & 0o777, 0o600)
        self.assertEqual(list(self.root.glob('.backup-config-*')), [])

    def test_restore_failure_cleans_scratch_database_and_never_publishes(self):
        config = self.root/'config.env'; config.write_text('original'); config.chmod(0o600)
        values = {'MACSTATE_PROJECT_NAME':'macstate-test', 'MACSTATE_DEPLOY_DIR':str(self.root),
                  'MACSTATE_UID':str(os.getuid()), 'MACSTATE_GID':str(os.getgid()),
                  'MACSTATE_SERVER_IMAGE':'example:test', 'MACSTATE_ADMIN_EMAIL':'a@example.test',
                  'MACSTATE_PUBLIC_ORIGIN':'https://example.test', 'MACSTATE_BIND_ADDRESS':'127.0.0.1', 'MACSTATE_PORT':'443'}
        calls = []
        def run(args, **kwargs):
            action = args[args.index('database')+1]; calls.append(action)
            if action == 'pg_dump': os.write(kwargs['stdout'], b'broken')
            if action == 'pg_restore': raise subprocess.CalledProcessError(1, args)
            return subprocess.CompletedProcess(args, 0)
        with mock.patch.object(module.compose, 'load_config', return_value=(config, values)), \
             mock.patch.object(module.compose, 'validate_database_secrets'):
            with self.assertRaises(subprocess.CalledProcessError): module.backup(config, run=run)
        self.assertEqual(calls, ['pg_dump', 'createdb', 'psql', 'pg_restore', 'dropdb'])
        self.assertEqual(list((self.root/'backups').iterdir()), [])

    def test_failed_scratch_cleanup_does_not_publish_and_names_database(self):
        config = self.root/'config.env'; config.write_text('original'); config.chmod(0o600)
        values = {'MACSTATE_PROJECT_NAME':'macstate-test', 'MACSTATE_DEPLOY_DIR':str(self.root),
                  'MACSTATE_UID':str(os.getuid()), 'MACSTATE_GID':str(os.getgid()),
                  'MACSTATE_SERVER_IMAGE':'example:test', 'MACSTATE_ADMIN_EMAIL':'a@example.test',
                  'MACSTATE_PUBLIC_ORIGIN':'https://example.test', 'MACSTATE_BIND_ADDRESS':'127.0.0.1', 'MACSTATE_PORT':'443'}
        def run(args, **kwargs):
            action = args[args.index('database')+1]
            if action == 'pg_dump': os.write(kwargs['stdout'], b'archive')
            if action == 'dropdb': raise subprocess.CalledProcessError(1, args)
            return subprocess.CompletedProcess(args, 0)
        with mock.patch.object(module.compose, 'load_config', return_value=(config, values)), \
             mock.patch.object(module.compose, 'validate_database_secrets'):
            with self.assertRaisesRegex(RuntimeError, 'macstate_verify_.*backup was not published'):
                module.backup(config, run=run)
        self.assertEqual(list((self.root/'backups').iterdir()), [])

    def test_failed_scratch_access_restriction_cleans_up_without_restoring(self):
        config = self.root/'config.env'; config.write_text('original'); config.chmod(0o600)
        values = {'MACSTATE_PROJECT_NAME':'macstate-test', 'MACSTATE_DEPLOY_DIR':str(self.root),
                  'MACSTATE_UID':str(os.getuid()), 'MACSTATE_GID':str(os.getgid()),
                  'MACSTATE_SERVER_IMAGE':'example:test', 'MACSTATE_ADMIN_EMAIL':'a@example.test',
                  'MACSTATE_PUBLIC_ORIGIN':'https://example.test', 'MACSTATE_BIND_ADDRESS':'127.0.0.1', 'MACSTATE_PORT':'443'}
        calls = []
        def run(args, **kwargs):
            action = args[args.index('database')+1]; calls.append(action)
            if action == 'pg_dump': os.write(kwargs['stdout'], b'archive')
            if action == 'psql': raise subprocess.CalledProcessError(1, args)
            return subprocess.CompletedProcess(args, 0)
        with mock.patch.object(module.compose, 'load_config', return_value=(config, values)), \
             mock.patch.object(module.compose, 'validate_database_secrets'):
            with self.assertRaises(subprocess.CalledProcessError): module.backup(config, run=run)
        self.assertEqual(calls, ['pg_dump', 'createdb', 'psql', 'dropdb'])
        self.assertEqual(list((self.root/'backups').iterdir()), [])

    @unittest.skipUnless(os.uname().sysname == 'Darwin', 'macOS ACL syntax')
    def test_rejects_directory_with_acl(self):
        subprocess.run(['/bin/chmod', '+a', 'everyone allow list', str(self.root)], check=True)
        with self.assertRaises(ValueError):
            module.create_archive(self.root, 'backup.dump', lambda _: None, lambda _: None)


if __name__ == '__main__': unittest.main()
