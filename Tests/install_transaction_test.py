import json
import os
from pathlib import Path
import plistlib
import signal
import subprocess
import tempfile
import time
import unittest


ROOT = Path(__file__).resolve().parents[1]
TRANSACTION = ROOT / 'scripts' / 'install-transaction.sh'
SIGNALLED_CLEANUP_TIMEOUT = 30


class InstallTransactionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.stage = self.root / 'stage'
        self.stage.mkdir()
        self.destination = self.root / 'installed'
        self.destination.mkdir()
        self.daemon = self.root / 'helper'
        self.plist = self.root / 'job.plist'
        (self.destination / 'bin').mkdir()
        (self.destination / 'state').mkdir()
        (self.destination / 'state' / 'managed.json').write_text('managed data')
        self.files = {
            'macstated': self.daemon,
            'macstate': self.destination / 'bin' / 'macstate',
            'config.json': self.destination / 'config.json',
            'job.plist': self.plist,
        }
        for name, target in self.files.items():
            (self.stage / name).write_text('new ' + name)
            target.write_text('old ' + name)
        self.state = self.root / 'launchd'
        self.state.mkdir()
        (self.state / 'running').touch()
        self.launchctl = self.root / 'launchctl'
        self.launchctl.write_text('''#!/bin/bash
case "$1" in
  print) test -e "$TEST_STATE/running" ;;
  bootout) rm -f "$TEST_STATE/running" ;;
  bootstrap)
    if test -e "$TEST_STATE/block-once"; then rm "$TEST_STATE/block-once"; touch "$TEST_STATE/entered"; /bin/sleep 20; fi
    if test -e "$TEST_STATE/fail-always"; then exit 1; fi
    if test -e "$TEST_STATE/fail-once"; then rm "$TEST_STATE/fail-once"; exit 1; fi
    touch "$TEST_STATE/running" ;;
  *) exit 2 ;;
esac
''')
        self.launchctl.chmod(0o700)
        self.probe = self.root / 'health-probe'
        self.probe.write_text('''#!/bin/bash
test -e "$TEST_STATE/running" || exit 1
test "$(cat "$1")" = 'new macstate' || exit 1
test "$(cat "$2")" = 'new config.json' || exit 1
touch "$TEST_STATE/probed"
test ! -e "$TEST_STATE/fail-health"
''')
        self.probe.chmod(0o700)

    def run_transaction(self):
        self.assertTrue(TRANSACTION.exists(), 'The installer must have a rollback transaction')
        env = dict(os.environ, TEST_STATE=str(self.state))
        return subprocess.run(['/bin/bash', '-c',
            'source "$1"; install_transaction "$2" "$3" "$4" "$5" "$6" "$(id -un)" "$(id -gn)" "$7"',
            'install-test', str(TRANSACTION), str(self.stage), str(self.destination), str(self.daemon),
            str(self.plist), str(self.launchctl), str(self.probe)], env=env, capture_output=True, text=True)

    def run_recovery(self):
        command = ['/bin/bash', '-c',
                   'source "$1"; recover_install_transaction "$2" "$3" "$4" "$5" "$(id -un)" "$(id -gn)"',
                   'install-recovery-test', str(TRANSACTION), str(self.destination), str(self.daemon),
                   str(self.plist), str(self.launchctl)]
        return subprocess.run(command, env=dict(os.environ, TEST_STATE=str(self.state)), capture_output=True, text=True)

    def test_recovery_is_noop_when_no_rollback_journal_exists(self):
        result = self.run_recovery()
        self.assertEqual(result.returncode, 0, result.stderr)
        for name, target in self.files.items():
            self.assertEqual(target.read_text(), 'old ' + name)
        self.assertTrue((self.state / 'running').exists())

    def test_success_publishes_matching_set_and_preserves_state(self):
        result = self.run_transaction()
        self.assertEqual(result.returncode, 0, result.stderr)
        for name, target in self.files.items():
            self.assertEqual(target.read_text(), 'new ' + name)
        self.assertTrue((self.state / 'running').exists())
        self.assertTrue((self.state / 'probed').exists())
        self.assertEqual((self.destination / 'state' / 'managed.json').read_text(), 'managed data')

    def test_upgrade_replaces_background_job_with_default_scheduled_job(self):
        old_job = {
            'Label': 'dev.macstate.agent',
            'ProgramArguments': ['/old/macstated', '--config', '/old/config.json'],
            'MachServices': {'dev.macstate.agent': True},
            'RunAtLoad': True,
            'KeepAlive': True,
            'ThrottleInterval': 10,
            'ProcessType': 'Background',
            'UserName': 'root',
            'GroupName': 'wheel',
        }
        new_job = {
            'Label': 'dev.macstate.agent',
            'ProgramArguments': ['/new/macstated', '--config', '/new/config.json'],
            'MachServices': {'dev.macstate.agent': True},
            'RunAtLoad': True,
            'KeepAlive': True,
            'ThrottleInterval': 10,
            'UserName': 'root',
            'GroupName': 'wheel',
        }
        self.plist.write_bytes(plistlib.dumps(old_job))
        (self.stage / 'job.plist').write_bytes(plistlib.dumps(new_job))
        result = self.run_transaction()
        self.assertEqual(result.returncode, 0, result.stderr)
        installed_job = plistlib.loads(self.plist.read_bytes())
        self.assertNotIn('ProcessType', installed_job)
        self.assertEqual(installed_job, new_job)
        self.assertTrue((self.state / 'running').exists())

    def test_failed_bootstrap_restores_previous_files_and_service(self):
        (self.state / 'fail-once').touch()
        result = self.run_transaction()
        self.assertNotEqual(result.returncode, 0)
        for name, target in self.files.items():
            self.assertEqual(target.read_text(), 'old ' + name)
        self.assertTrue((self.state / 'running').exists())
        self.assertEqual((self.destination / 'state' / 'managed.json').read_text(), 'managed data')

    def test_failed_health_check_after_bootstrap_restores_previous_install(self):
        (self.state / 'fail-health').touch()
        result = self.run_transaction()
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue((self.state / 'probed').exists())
        self.assertIn('previous files and service state were restored', result.stderr)
        for name, target in self.files.items():
            self.assertEqual(target.read_text(), 'old ' + name)
        self.assertTrue((self.state / 'running').exists())
        self.assertEqual((self.destination / 'state' / 'managed.json').read_text(), 'managed data')

    def test_failed_health_check_on_first_install_removes_published_files(self):
        for target in self.files.values(): target.unlink()
        (self.state / 'running').unlink()
        (self.state / 'fail-health').touch()
        result = self.run_transaction()
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue((self.state / 'probed').exists())
        self.assertTrue(all(not target.exists() for target in self.files.values()))
        self.assertFalse((self.state / 'running').exists())

    def test_health_check_uses_operator_and_accepts_drift_but_retries_errors(self):
        config = self.root / 'health-config.json'
        config.write_text(json.dumps({'allowedUID': 502}))
        sudo = self.root / 'fake-sudo'
        sudo.write_text('''#!/bin/bash
printf '%s\\n' "$*" >> "$TEST_STATE/health-arguments"
result=$(/usr/bin/head -n 1 "$TEST_STATE/results")
/usr/bin/tail -n +2 "$TEST_STATE/results" > "$TEST_STATE/next"
/bin/mv "$TEST_STATE/next" "$TEST_STATE/results"
exit "$result"
''')
        sudo.chmod(0o700)
        sleeper = self.root / 'fake-sleep'
        sleeper.write_text('#!/bin/bash\nprintf "%s\\n" "$1" >> "$TEST_STATE/sleeps"\n')
        sleeper.chmod(0o700)
        def run(results):
            (self.state / 'results').write_text(''.join(str(x) + '\n' for x in results))
            for name in ['health-arguments', 'sleeps']:
                (self.state / name).unlink(missing_ok=True)
            command = ['bash', '-c', 'source "$1"; check_install_health "$2" "$3" "$4" "$5"',
                       'health-test', str(TRANSACTION), str(self.files['macstate']), str(config), str(sudo), str(sleeper)]
            return subprocess.run(command, env=dict(os.environ, TEST_STATE=str(self.state)), capture_output=True, text=True)
        for result in [0, 2]:
            self.assertEqual(run([result]).returncode, 0)
            self.assertEqual((self.state / 'health-arguments').read_text().splitlines(),
                             [f'-u #502 {self.files["macstate"]} status'])
            self.assertFalse((self.state / 'sleeps').exists())
        self.assertEqual(run([1, 1, 0]).returncode, 0)
        self.assertEqual(len((self.state / 'health-arguments').read_text().splitlines()), 3)
        self.assertEqual((self.state / 'sleeps').read_text().splitlines(), ['1', '1'])
        failed = run([1, 1, 1])
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn('did not answer', failed.stderr)
        self.assertEqual(len((self.state / 'health-arguments').read_text().splitlines()), 3)
        self.assertEqual((self.state / 'sleeps').read_text().splitlines(), ['1', '1'])

    def test_missing_source_rolls_back_partial_replacement(self):
        (self.stage / 'config.json').unlink()
        result = self.run_transaction()
        self.assertNotEqual(result.returncode, 0)
        for name, target in self.files.items():
            self.assertEqual(target.read_text(), 'old ' + name)
        self.assertTrue((self.state / 'running').exists())

    def test_failed_first_install_removes_new_files(self):
        for target in self.files.values():
            target.unlink()
        (self.state / 'running').unlink()
        (self.state / 'fail-once').touch()
        result = self.run_transaction()
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue(all(not target.exists() for target in self.files.values()))
        self.assertFalse((self.state / 'running').exists())
        self.assertEqual((self.destination / 'state' / 'managed.json').read_text(), 'managed data')

    def test_failed_restore_keeps_backup_for_review(self):
        (self.state / 'fail-always').touch()
        result = self.run_transaction()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('rollback was incomplete', result.stderr)
        backups = list(self.destination.glob('.install-rollback.*'))
        self.assertEqual(len(backups), 1)
        self.assertEqual((backups[0] / 'macstated').read_text(), 'old macstated')
        self.assertFalse((self.state / 'running').exists())

    def test_failed_upgrade_preserves_previously_unloaded_service(self):
        (self.state / 'running').unlink()
        (self.state / 'fail-once').touch()
        result = self.run_transaction()
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.state / 'running').exists())
        for name, target in self.files.items():
            self.assertEqual(target.read_text(), 'old ' + name)

    def test_termination_during_bootstrap_restores_previous_install(self):
        (self.state / 'block-once').touch()
        command = ['/bin/bash', '-c',
                   'source "$1"; install_transaction "$2" "$3" "$4" "$5" "$6" "$(id -un)" "$(id -gn)" "$7"',
                   'install-test', str(TRANSACTION), str(self.stage), str(self.destination), str(self.daemon),
                   str(self.plist), str(self.launchctl), str(self.probe)]
        process = subprocess.Popen(command, env=dict(os.environ, TEST_STATE=str(self.state)),
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True)
        try:
            deadline = time.monotonic() + 10
            while not (self.state / 'entered').exists() and time.monotonic() < deadline:
                if process.poll() is not None: break
                time.sleep(0.02)
            self.assertTrue((self.state / 'entered').exists(), 'Installer did not reach bootstrap')
            os.killpg(process.pid, signal.SIGTERM)
            _, stderr = process.communicate(timeout=SIGNALLED_CLEANUP_TIMEOUT)
            self.assertNotEqual(process.returncode, 0)
            self.assertIn('previous files and service state were restored', stderr)
            for name, target in self.files.items():
                self.assertEqual(target.read_text(), 'old ' + name)
            self.assertTrue((self.state / 'running').exists())
        finally:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
                process.communicate()

    def test_sigkill_during_bootstrap_is_recovered_by_next_transaction(self):
        (self.state / 'block-once').touch()
        command = ['/bin/bash', '-c',
                   'source "$1"; install_transaction "$2" "$3" "$4" "$5" "$6" "$(id -un)" "$(id -gn)" "$7"',
                   'install-test', str(TRANSACTION), str(self.stage), str(self.destination), str(self.daemon),
                   str(self.plist), str(self.launchctl), str(self.probe)]
        process = subprocess.Popen(command, env=dict(os.environ, TEST_STATE=str(self.state)),
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True)
        try:
            deadline = time.monotonic() + 10
            while not (self.state / 'entered').exists() and time.monotonic() < deadline:
                if process.poll() is not None: break
                time.sleep(0.02)
            self.assertTrue((self.state / 'entered').exists(), 'Installer did not reach bootstrap')
            os.killpg(process.pid, signal.SIGKILL)
            process.communicate(timeout=SIGNALLED_CLEANUP_TIMEOUT)
            self.assertTrue(list(self.destination.glob('.install-rollback.*')))
            recovered = self.run_recovery()
            self.assertEqual(recovered.returncode, 0, recovered.stderr)
            self.assertIn('Recovered the previous MacState installation', recovered.stdout)
            for name, target in self.files.items():
                self.assertEqual(target.read_text(), 'old ' + name)
            self.assertTrue((self.state / 'running').exists())
            self.assertFalse(list(self.destination.glob('.install-rollback.*')))
        finally:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
                process.communicate()

    def test_recovery_refuses_target_changed_after_interrupted_install(self):
        (self.state / 'block-once').touch()
        command = ['/bin/bash', '-c',
                   'source "$1"; install_transaction "$2" "$3" "$4" "$5" "$6" "$(id -un)" "$(id -gn)" "$7"',
                   'install-test', str(TRANSACTION), str(self.stage), str(self.destination), str(self.daemon),
                   str(self.plist), str(self.launchctl), str(self.probe)]
        process = subprocess.Popen(command, env=dict(os.environ, TEST_STATE=str(self.state)),
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True)
        try:
            deadline = time.monotonic() + 10
            while not (self.state / 'entered').exists() and time.monotonic() < deadline:
                if process.poll() is not None: break
                time.sleep(0.02)
            self.assertTrue((self.state / 'entered').exists(), 'Installer did not reach bootstrap')
            os.killpg(process.pid, signal.SIGKILL)
            process.communicate(timeout=SIGNALLED_CLEANUP_TIMEOUT)
            self.files['config.json'].write_text('administrator changed this after crash')
            recovered = self.run_recovery()
            self.assertNotEqual(recovered.returncode, 0)
            self.assertIn('changed outside the interrupted install', recovered.stderr)
            self.assertEqual(self.files['config.json'].read_text(), 'administrator changed this after crash')
            self.assertTrue(list(self.destination.glob('.install-rollback.*')))
        finally:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
                process.communicate()

    def test_refuses_hard_linked_installed_file_before_stopping_service(self):
        os.link(self.daemon, self.root / 'hardlink')
        result = self.run_transaction()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('hard-linked', result.stderr)
        self.assertEqual(self.daemon.read_text(), 'old macstated')
        self.assertTrue((self.state / 'running').exists())

    def test_refuses_symlinked_installed_file_before_stopping_service(self):
        victim = self.root / 'victim'
        victim.write_text('untouched')
        self.daemon.unlink()
        self.daemon.symlink_to(victim)
        result = self.run_transaction()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(victim.read_text(), 'untouched')
        self.assertTrue((self.state / 'running').exists())

    def test_refuses_group_writable_installed_file_before_stopping_service(self):
        self.daemon.chmod(0o775)
        result = self.run_transaction()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.daemon.read_text(), 'old macstated')
        self.assertTrue((self.state / 'running').exists())

    def test_upgrade_rejects_operator_change(self):
        existing = self.root / 'existing.json'
        staged = self.root / 'staged.json'
        existing.write_text(json.dumps({'allowedUID': 501}))
        staged.write_text(json.dumps({'allowedUID': 502}))
        result = subprocess.run(['/bin/bash', '-c', 'source "$1"; verify_install_operator "$2" "$3"',
                                 'install-test', str(TRANSACTION), str(existing), str(staged)],
                                capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('operator', result.stderr.lower())
        staged.write_text(json.dumps({'allowedUID': 501}))
        result = subprocess.run(['/bin/bash', '-c', 'source "$1"; verify_install_operator "$2" "$3"',
                                 'install-test', str(TRANSACTION), str(existing), str(staged)],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == '__main__':
    unittest.main()
