import importlib.util
import contextlib
import io
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import tempfile
import time
import types
import unittest

SCRIPT=Path(__file__).resolve().parents[1]/'scripts/system-sync-install.py'
spec=importlib.util.spec_from_file_location('system_sync_install',SCRIPT)
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)

class FakeLaunchd:
    def __init__(self,loaded=False,fail_starts=0):
        self.active=loaded; self.fail_starts=fail_starts; self.events=[]
    def loaded(self): return self.active
    def stop(self): self.events.append('stop'); self.active=False
    def start(self,job):
        self.events.append('start')
        if self.fail_starts:
            self.fail_starts-=1; raise RuntimeError('simulated launchd failure')
        self.active=True

class SystemSyncInstallTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        root=Path(self.temp.name); self.base=root/'base'; self.base.mkdir(mode=0o700)
        (self.base/'bin').mkdir(mode=0o700); self.jobs=root/'jobs'; self.jobs.mkdir(mode=0o700)
        self.binary=self.base/'bin/macstatesync'; self.job=self.jobs/'service.plist'; self.marker=self.base/'fleet-system.json'
        self.stage=root/'stage'; self.stage.mkdir(mode=0o700)
        for name,value in [('binary',b'new binary'),('job.plist',b'new job'),('marker.json',b'new marker')]:
            (self.stage/name).write_bytes(value)
    def apply(self,stage,launchd):
        module.replace_service(self.base,self.binary,self.job,self.marker,stage,launchd,os.getuid())
    def artifacts(self,prefix):
        return [self.base/entry.name for entry in os.scandir(self.base) if entry.name.startswith(prefix)]
    def seed(self):
        for path,value,mode in [(self.binary,b'old binary',0o700),(self.job,b'old job',0o600),(self.marker,b'old marker',0o600)]:
            path.write_bytes(value); os.chmod(path,mode)
    def test_install_and_remove_leave_user_data_intact(self):
        data=self.base/'local-data'; data.mkdir(); credential=data/'credential'; credential.write_bytes(b'keep')
        launchd=FakeLaunchd(); self.apply(self.stage,launchd)
        self.assertTrue(launchd.active)
        self.assertEqual(self.binary.read_bytes(),b'new binary'); self.assertEqual(self.job.read_bytes(),b'new job')
        self.assertEqual(self.marker.read_bytes(),b'new marker')
        self.assertEqual(stat.S_IMODE(self.binary.stat().st_mode),0o755)
        self.apply(None,launchd)
        self.assertFalse(launchd.active)
        self.assertTrue(all(not path.exists() for path in [self.binary,self.job,self.marker]))
        self.assertEqual(credential.read_bytes(),b'keep')
    def test_failed_bootstrap_restores_old_files_modes_and_job(self):
        self.seed(); launchd=FakeLaunchd(loaded=True,fail_starts=1)
        with self.assertRaises(RuntimeError): self.apply(self.stage,launchd)
        self.assertTrue(launchd.active)
        for path,value,mode in [(self.binary,b'old binary',0o700),(self.job,b'old job',0o600),(self.marker,b'old marker',0o600)]:
            self.assertEqual(path.read_bytes(),value); self.assertEqual(stat.S_IMODE(path.stat().st_mode),mode)
        self.assertFalse(self.artifacts('.fleet-sync-rollback.'))
    def test_incomplete_rollback_retains_backup_and_blocks_next_install(self):
        self.seed(); launchd=FakeLaunchd(loaded=True,fail_starts=2)
        errors=io.StringIO()
        with contextlib.redirect_stderr(errors), self.assertRaises(RuntimeError): self.apply(self.stage,launchd)
        self.assertIn('rollback was incomplete',errors.getvalue())
        self.assertEqual(len(self.artifacts('.fleet-sync-rollback.')),1)
        self.apply(self.stage,launchd)
        self.assertTrue(launchd.active)
        self.assertEqual(self.binary.read_bytes(),b'new binary')
        self.assertFalse(self.artifacts('.fleet-sync-rollback.'))

    def test_sigkill_during_bootstrap_is_recovered_before_next_install(self):
        self.seed()
        state=self.base/'launchd-state'; state.mkdir(); (state/'running').touch()
        entered=self.base/'bootstrap-entered'
        command='''
import importlib.util, pathlib, sys, time
spec=importlib.util.spec_from_file_location('sync_install',sys.argv[1]); module=importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
class L:
 def loaded(self): return (pathlib.Path(sys.argv[7])/'running').exists()
 def stop(self): (pathlib.Path(sys.argv[7])/'running').unlink(missing_ok=True)
 def start(self,job): pathlib.Path(sys.argv[8]).touch(); time.sleep(60)
module.replace_service(pathlib.Path(sys.argv[2]),pathlib.Path(sys.argv[3]),pathlib.Path(sys.argv[4]),pathlib.Path(sys.argv[5]),pathlib.Path(sys.argv[6]),L(),__import__('os').getuid())
'''
        process=subprocess.Popen([sys.executable,'-c',command,str(SCRIPT),str(self.base),str(self.binary),str(self.job),
                                  str(self.marker),str(self.stage),str(state),str(entered)],
                                 stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,start_new_session=True)
        try:
            deadline=time.monotonic()+10
            while not entered.exists() and time.monotonic()<deadline:
                if process.poll() is not None: break
                time.sleep(0.02)
            self.assertTrue(entered.exists(),'Installer did not reach service bootstrap')
            os.killpg(process.pid,signal.SIGKILL); process.communicate(timeout=10)
            self.assertTrue(self.artifacts('.fleet-sync-rollback.'))
            next_launchd=FakeLaunchd()
            self.apply(self.stage,next_launchd)
            self.assertTrue(next_launchd.active)
            self.assertEqual(next_launchd.events,['start','stop','start'])
            for path,value in [(self.binary,b'new binary'),(self.job,b'new job'),(self.marker,b'new marker')]:
                self.assertEqual(path.read_bytes(),value)
            self.assertFalse(self.artifacts('.fleet-sync-rollback.'))
        finally:
            if process.poll() is None:
                os.killpg(process.pid,signal.SIGKILL); process.communicate()

    def test_recovery_refuses_unexpected_target_and_keeps_backup(self):
        self.seed()
        state=self.base/'launchd-state'; state.mkdir(); (state/'running').touch()
        entered=self.base/'bootstrap-entered'
        command='''
import importlib.util, pathlib, sys, time
spec=importlib.util.spec_from_file_location('sync_install',sys.argv[1]); module=importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
class L:
 def loaded(self): return (pathlib.Path(sys.argv[7])/'running').exists()
 def stop(self): (pathlib.Path(sys.argv[7])/'running').unlink(missing_ok=True)
 def start(self,job): pathlib.Path(sys.argv[8]).touch(); time.sleep(60)
module.replace_service(pathlib.Path(sys.argv[2]),pathlib.Path(sys.argv[3]),pathlib.Path(sys.argv[4]),pathlib.Path(sys.argv[5]),pathlib.Path(sys.argv[6]),L(),__import__('os').getuid())
'''
        process=subprocess.Popen([sys.executable,'-c',command,str(SCRIPT),str(self.base),str(self.binary),str(self.job),
                                  str(self.marker),str(self.stage),str(state),str(entered)],
                                 stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,start_new_session=True)
        try:
            deadline=time.monotonic()+10
            while not entered.exists() and time.monotonic()<deadline:
                if process.poll() is not None: break
                time.sleep(0.02)
            self.assertTrue(entered.exists(),'Installer did not reach service bootstrap')
            os.killpg(process.pid,signal.SIGKILL); process.communicate(timeout=10)
            self.binary.write_bytes(b'outside change')
            with self.assertRaisesRegex(RuntimeError,'unexpected change'):
                module.recover_service(self.base,self.binary,self.job,self.marker,FakeLaunchd(),os.getuid())
            self.assertEqual(self.binary.read_bytes(),b'outside change')
            self.assertTrue(self.artifacts('.fleet-sync-rollback.'))
        finally:
            if process.poll() is None:
                os.killpg(process.pid,signal.SIGKILL); process.communicate()

    def test_install_lock_rejects_a_second_writer_and_survives_release(self):
        with module.installation_lock(self.base,os.getuid()): pass
        lock=self.base/'.install-lock'
        self.assertTrue(lock.is_file())
        self.assertEqual(stat.S_IMODE(lock.stat().st_mode),0o600)
        with module.installation_lock(self.base,os.getuid()): pass

    def test_legacy_lock_directory_requires_review(self):
        legacy=self.base/'.fleet-sync-lock'; legacy.mkdir(mode=0o700)
        with self.assertRaisesRegex(RuntimeError,'Legacy fleet sync lock'):
            module.recover_service(self.base,self.binary,self.job,self.marker,FakeLaunchd(),os.getuid())
        self.assertTrue(legacy.is_dir())

    def test_system_and_root_installers_share_the_same_lock(self):
        lock=self.base/'.install-lock'; ready=self.base/'lockf-ready'
        lock.touch(mode=0o600); os.chmod(lock,0o600)
        command=['/usr/bin/lockf','-k','-t','0',str(lock),'/bin/sh','-c',
                 'touch "$1"; exec /bin/sleep 30','lockf-test',str(ready)]
        process=subprocess.Popen(command,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            deadline=time.monotonic()+5
            while not ready.exists() and time.monotonic()<deadline:
                if process.poll() is not None: break
                time.sleep(0.01)
            self.assertTrue(ready.exists(),'lockf did not enter its protected command')
            with self.assertRaisesRegex(RuntimeError,'already running'):
                with module.installation_lock(self.base,os.getuid()): pass
        finally:
            if process.poll() is None:
                process.terminate(); process.wait(timeout=5)

    def test_recovery_cleans_a_transaction_already_moved_to_completion(self):
        completed=self.base/'.fleet-sync-complete.interrupted'
        completed.mkdir(mode=0o700); (completed/'old-journal-fragment').write_bytes(b'private')
        module.recover_service(self.base,self.binary,self.job,self.marker,FakeLaunchd(),os.getuid())
        self.assertFalse(completed.exists())
    def test_refuses_linked_existing_file_without_changing_it(self):
        victim=self.base/'victim'; victim.write_bytes(b'keep')
        os.link(victim,self.binary)
        with self.assertRaises(RuntimeError): self.apply(self.stage,FakeLaunchd())
        self.assertEqual(victim.read_bytes(),b'keep')
        self.assertEqual(self.binary.read_bytes(),b'keep')

    def test_refuses_to_stop_loaded_job_without_a_restorable_plist(self):
        launchd=FakeLaunchd(loaded=True)
        with self.assertRaisesRegex(RuntimeError,'no restorable property list'):
            self.apply(self.stage,launchd)
        self.assertTrue(launchd.active)
        self.assertNotIn('stop',launchd.events)

    def test_probe_refuses_old_helper_and_uses_only_disposable_state(self):
        paths=[]
        def runner(binary,state,uid):
            paths.append((binary,state))
            self.assertEqual(uid,os.getuid())
            self.assertTrue(binary.is_file())
            self.assertFalse(state.exists())
            return 1
        with self.assertRaisesRegex(RuntimeError,'does not support scheduled'):
            module.probe_scheduled(self.stage/'binary',os.getuid(),os.getgid(),runner)
        self.assertTrue(paths and not paths[0][0].parent.exists())

    def test_system_helper_must_share_the_app_keychain_signing_identity(self):
        def signed(identifier,team='AD7493G5S3'):
            return subprocess.CompletedProcess([],0,'','Identifier='+identifier+'\nTeamIdentifier='+team+'\n')
        self.assertEqual(module.APP_HELPER,module.APP/'Contents/Helpers/macstatesync')
        module.verify_sync_helper_identity(self.stage/'binary',expected_team='AD7493G5S3',
            runner=lambda *args,**kwargs:signed(module.SYNC_HELPER_ID))
        with self.assertRaisesRegex(RuntimeError,'MacState app Keychain signing identity'):
            module.verify_sync_helper_identity(self.stage/'binary',expected_team='AD7493G5S3',
                runner=lambda *args,**kwargs:signed('dev.macstate.sync'))
        with self.assertRaisesRegex(RuntimeError,'MacState app Keychain signing identity'):
            module.verify_sync_helper_identity(self.stage/'binary',expected_team='AD7493G5S3',
                runner=lambda *args,**kwargs:signed(module.SYNC_HELPER_ID,'OTHERTEAM1'))

    def test_job_runs_as_configured_user_with_uid_guard_and_no_keepalive_loop(self):
        account=types.SimpleNamespace(pw_name='operator',pw_dir='/Users/operator')
        marker,job=module.service_definition(502,account,Path('/Library/Application Support/MacState/bin/macstatesync'))
        self.assertEqual(job['UserName'],'operator')
        self.assertEqual(job['ProgramArguments'][1:],['scheduled','--directory',marker['stateDirectory'],'--expected-uid','502'])
        self.assertEqual(marker['operatorUID'],502)
        self.assertEqual(job['StartInterval'],15)
        self.assertTrue(job['RunAtLoad'])
        self.assertNotIn('KeepAlive',job)
        self.assertNotIn('ProcessType',job)

if __name__=='__main__': unittest.main()
