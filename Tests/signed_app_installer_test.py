import importlib.util
import os
from pathlib import Path
import plistlib
import tempfile
import types
import unittest
from unittest import mock

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts/install-signed-app.py'
spec = importlib.util.spec_from_file_location('signed_app_installer', SCRIPT)
module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)


class SignedAppInstallerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / 'source.app'; self.source.mkdir()
        (self.source / 'identity').write_text('com.test.macstate TEAM123456')
        (self.source / 'payload').write_text('new')
        self.dest = self.root / 'installed.app'

    def old_app(self):
        self.dest.mkdir(); (self.dest / 'identity').write_text('com.test.macstate TEAM123456')
        (self.dest / 'payload').write_text('old')

    def verify(self, path, expected):
        identifier, team = (path / 'identity').read_text().split()
        if identifier != expected: raise ValueError('wrong bundle')
        return identifier, team

    def install(self, **kwargs):
        return module.install(self.source, self.dest, 'com.test.macstate', verify=self.verify, **kwargs)

    def test_first_install_is_exclusive_and_leaves_no_backup(self):
        self.assertIsNone(self.install())
        self.assertEqual((self.dest / 'payload').read_text(), 'new')
        self.assertEqual((self.source / 'payload').read_text(), 'new')
        self.assertEqual(list(self.root.glob('.MacState-app-update-*')), [])

    def test_first_install_never_overwrites_a_concurrent_target(self):
        def concurrent_rename(source, destination, flags):
            destination.mkdir(); (destination / 'payload').write_text('other app')
            module.rename(source, destination, flags)
        with self.assertRaises(OSError): self.install(rename_file=concurrent_rename)
        self.assertEqual((self.dest / 'payload').read_text(), 'other app')
        self.assertEqual(list(self.root.glob('.MacState-app-update-*')), [])

    def test_upgrade_preserves_old_bundle_and_restarts_verified_job(self):
        self.old_app(); inode = self.dest.stat().st_ino; restarted = []
        backup = self.install(restart_target='gui/test', restart=restarted.append)
        self.assertEqual((self.dest / 'payload').read_text(), 'new')
        self.assertEqual((backup / 'payload').read_text(), 'old')
        self.assertEqual(backup.stat().st_ino, inode)
        self.assertEqual(backup.parent.stat().st_mode & 0o777, 0o700)
        self.assertEqual(restarted, ['gui/test'])

    def test_failed_restart_restores_old_bundle_and_restarts_it(self):
        self.old_app(); calls = []
        def restart(target):
            calls.append(target)
            if len(calls) == 1: raise RuntimeError('injected restart failure')
        with self.assertRaisesRegex(RuntimeError, 'injected restart failure'):
            self.install(restart_target='gui/test', restart=restart)
        self.assertEqual((self.dest / 'payload').read_text(), 'old')
        self.assertEqual(calls, ['gui/test', 'gui/test'])
        self.assertEqual(list(self.root.glob('.MacState-app-update-*')), [])

    def test_incomplete_rollback_retains_previous_bundle(self):
        self.old_app(); calls = []
        def failing_rename(source, destination, flags):
            calls.append(flags)
            if len(calls) == 2: raise OSError('injected rollback failure')
            module.rename(source, destination, flags)
        def restart(_): raise RuntimeError('injected restart failure')
        with self.assertRaisesRegex(RuntimeError, 'rollback was incomplete'):
            self.install(rename_file=failing_rename, restart_target='gui/test', restart=restart)
        stages = list(self.root.glob('.MacState-app-update-*'))
        self.assertEqual(len(stages), 1)
        self.assertEqual((stages[0] / 'MacState.app/payload').read_text(), 'old')
        self.assertEqual((self.dest / 'payload').read_text(), 'new')

    def test_refuses_different_team_and_symlink_without_modification(self):
        self.old_app(); (self.dest / 'identity').write_text('com.test.macstate OTHER12345')
        with self.assertRaisesRegex(ValueError, 'different signing team'):
            self.install()
        self.assertEqual((self.dest / 'payload').read_text(), 'old')
        other = self.root / 'victim'; other.mkdir(); (other / 'payload').write_text('untouched')
        import shutil
        shutil.rmtree(self.dest); self.dest.symlink_to(other, target_is_directory=True)
        with self.assertRaises(ValueError): self.install()
        self.assertEqual((other / 'payload').read_text(), 'untouched')

    def test_concurrent_target_change_prevents_destructive_rollback(self):
        self.old_app(); original_verify = self.verify; visits = 0
        moved = self.root / 'moved-new.app'
        def concurrent_verify(path, expected):
            nonlocal visits
            result = original_verify(path, expected)
            if path == self.dest:
                visits += 1
                if visits == 2:
                    path.rename(moved)
                    path.mkdir(); (path / 'payload').write_text('other user change')
                    raise ValueError('target changed')
            return result
        with self.assertRaisesRegex(RuntimeError, 'rollback was incomplete'):
            module.install(self.source, self.dest, 'com.test.macstate', verify=concurrent_verify)
        self.assertEqual((self.dest / 'payload').read_text(), 'other user change')
        self.assertEqual((moved / 'payload').read_text(), 'new')
        backups = list(self.root.glob('.MacState-app-update-*/MacState.app/payload'))
        self.assertEqual(len(backups), 1); self.assertEqual(backups[0].read_text(), 'old')

    def test_restart_preflight_requires_matching_loaded_job_and_safe_plist(self):
        uid = os.getuid(); home = self.root / 'home'; agents = home / 'Library/LaunchAgents'
        agents.mkdir(parents=True); label = f'dev.macstate.installed-sync.{uid}'
        plist = agents / (label + '.plist')
        args = [str(self.dest / 'Contents/Helpers/macstatesync'), 'run', '--directory',
                str(home / 'Library/Application Support/MacStateFleet')]
        plist.write_bytes(plistlib.dumps({'Label': label, 'ProgramArguments': args})); plist.chmod(0o600)
        def run(command, **_):
            if command[-1] == 'system/dev.macstate.fleet-sync': return types.SimpleNamespace(returncode=1, stdout='')
            output = 'path = '+str(plist)+'\nprogram = '+args[0]+'\narguments = {\n'+'\n'.join('    '+x for x in args)+'\n}\n'
            return types.SimpleNamespace(returncode=0, stdout=output)
        target, note = module.fleet_restart_target(self.dest, uid, home, run, [])
        self.assertEqual(target, f'gui/{uid}/{label}'); self.assertIsNone(note)
        marker = self.root / 'system-marker'; marker.touch()
        self.assertIsNone(module.fleet_restart_target(self.dest, uid, home, run, [marker])[0])
        def wrong_loaded(command, **kwargs):
            result = run(command, **kwargs)
            if result.returncode == 0: result.stdout = result.stdout.replace('--directory', '--unexpected')
            return result
        self.assertIsNone(module.fleet_restart_target(self.dest, uid, home, wrong_loaded, [])[0])
        agents.chmod(0o777)
        self.assertIsNone(module.fleet_restart_target(self.dest, uid, home, run, [])[0])
        agents.chmod(0o755)
        hardlink = self.root / 'plist-hardlink'; os.link(plist, hardlink)
        self.assertIsNone(module.fleet_restart_target(self.dest, uid, home, run, [])[0])
        hardlink.unlink()
        plist.write_bytes(plistlib.dumps({'Label': label, 'ProgramArguments': args + ['extra']}))
        self.assertIsNone(module.fleet_restart_target(self.dest, uid, home, run, [])[0])
        plist.unlink(); plist.symlink_to(self.source / 'identity')
        self.assertIsNone(module.fleet_restart_target(self.dest, uid, home, run, [])[0])

    def test_bundle_verification_requires_matching_extension_identity_and_entitlements(self):
        host = 'com.test.macstate'; team = 'TEAM123456'; group = team + '.' + host
        contents = self.source / 'Contents'; (contents / 'Helpers').mkdir(parents=True)
        (contents / 'Info.plist').write_bytes(plistlib.dumps({'CFBundleIdentifier': host, 'MacStateTeam': team}))
        helper = contents / 'Helpers/macstatesync'; helper.write_text('helper')
        ext = contents / 'Library/SystemExtensions' / (host + '.endpoint.systemextension')
        (ext / 'Contents').mkdir(parents=True)
        ext_info = ext / 'Contents/Info.plist'
        ext_info.write_bytes(plistlib.dumps({'CFBundleIdentifier': host + '.endpoint', 'MacStateTeam': team}))
        host_rights = {'com.apple.developer.system-extension.install': True, 'com.apple.security.application-groups': [group]}
        ext_rights = {'com.apple.developer.endpoint-security.client': True, 'com.apple.security.application-groups': [group]}
        def fake_command(args, **_):
            target = Path(args[-1])
            if '--verify' in args: return types.SimpleNamespace(stdout=b'', stderr='')
            if '--entitlements' in args:
                return types.SimpleNamespace(stdout=plistlib.dumps(ext_rights if target == ext else host_rights), stderr='')
            identifier = module.HELPER_ID if target == helper else host + '.endpoint' if target == ext else host
            return types.SimpleNamespace(stdout='', stderr=f'Identifier={identifier}\nTeamIdentifier={team}\n')
        with mock.patch.object(module, 'command', side_effect=fake_command):
            self.assertEqual(module.verify_bundle(self.source, host), (host, team))
            ext_rights['com.apple.security.application-groups'] = ['wrong']
            with self.assertRaisesRegex(ValueError, 'application-group'): module.verify_bundle(self.source, host)
            ext_rights['com.apple.security.application-groups'] = [group]
            host_rights['com.apple.developer.system-extension.install'] = False
            with self.assertRaisesRegex(ValueError, 'system-extension'): module.verify_bundle(self.source, host)
            host_rights['com.apple.developer.system-extension.install'] = True
            ext_info.write_bytes(plistlib.dumps({'CFBundleIdentifier': host + '.wrong', 'MacStateTeam': team}))
            with self.assertRaisesRegex(ValueError, 'bundle identifier'): module.verify_bundle(self.source, host)


if __name__ == '__main__': unittest.main()
