import fcntl
import importlib.util
import json
import os
from pathlib import Path
import plistlib
import subprocess
import tempfile
import unittest
from datetime import datetime, timezone
from unittest import mock

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts/selfhost-backup-schedule.py'
spec = importlib.util.spec_from_file_location('macstate_selfhost_backup_schedule', SCRIPT)
schedule = importlib.util.module_from_spec(spec); spec.loader.exec_module(schedule)

class SelfHostBackupScheduleTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name); os.chmod(self.root,0o700)
        self.directory=self.root/'deployment'; self.directory.mkdir(mode=0o700)
        self.config=self.directory/'config.env'
        values={'MACSTATE_PROJECT_NAME':'macstate-test','MACSTATE_DEPLOY_DIR':str(self.directory),
                'MACSTATE_UID':str(os.getuid()),'MACSTATE_GID':str(os.getgid()),
                'MACSTATE_SERVER_IMAGE':'macstate-server:test','MACSTATE_ADMIN_EMAIL':'a@example.test',
                'MACSTATE_PUBLIC_ORIGIN':'https://macstate.example.test','MACSTATE_BIND_ADDRESS':'127.0.0.1',
                'MACSTATE_PORT':'443'}
        self.config.write_text(''.join(f"{key}='{value}'\n" for key,value in values.items())); self.config.chmod(0o600)
        self.password=self.root/'restic-password'; self.password.write_text('restic-secret-for-tests\n'); self.password.chmod(0o600)

    def restic_success_runner(self, archive, *, retention_code=0, downloaded=None):
        calls=[]; snapshot='a'*64
        def runner(command,**kwargs):
            calls.append((command,kwargs))
            if command[1]=='backup':
                output=json.dumps({'message_type':'summary','snapshot_id':snapshot})+'\n'
                return subprocess.CompletedProcess(command,0,output,'')
            if command[1]=='restore':
                target=Path(command[command.index('--target')+1])
                included=Path(command[command.index('--include')+1])
                target=target.joinpath(*included.parts[1:])
                target.parent.mkdir(mode=0o700,parents=True)
                target.write_bytes(archive.read_bytes() if downloaded is None else downloaded)
                target.chmod(0o600)
                return subprocess.CompletedProcess(command,0,'','')
            return subprocess.CompletedProcess(command,retention_code,'snapshots pruned\n',
                'could not prune old snapshot\n' if retention_code else '')
        return runner,calls,snapshot

    def test_launchagent_runs_daily_with_private_config_and_docker_path(self):
        payload=schedule.build_plist(self.config,docker_path='/opt/homebrew/bin/docker',python_path='/usr/bin/python3')
        self.assertEqual(payload['Label'],schedule.LABEL)
        self.assertEqual(payload['StartCalendarInterval'],{'Hour':3,'Minute':15})
        self.assertFalse(payload['RunAtLoad'])
        self.assertEqual(payload['EnvironmentVariables']['PATH'].split(':')[0],'/opt/homebrew/bin')
        self.assertIn(str(self.config),payload['ProgramArguments'])
        self.assertEqual(payload['ProgramArguments'][-1],'run')

    def test_systemd_user_units_are_daily_persistent_and_do_not_embed_secrets(self):
        repository='sftp:backup@backup.example.test:/srv/macstate/repository'
        units=schedule.build_systemd_units(self.config,docker_path='/opt/docker/bin/docker',
            python_path='/usr/bin/python3',restic_path='/opt/restic/bin/restic',
            offsite_repository=repository,restic_password_file=self.password)
        service=units['service']; timer=units['timer']
        self.assertIn('Type=oneshot',service)
        self.assertIn('ProtectSystem=full',service)
        self.assertIn('NoNewPrivileges=true',service)
        self.assertIn('Environment="PATH=/opt/docker/bin:/opt/restic/bin:',service)
        self.assertIn('ExecStart="'+str(Path('/usr/bin/python3').resolve())+'"',service)
        self.assertIn('--config',service); self.assertIn(str(self.config),service)
        self.assertIn(repository,service); self.assertIn(str(self.password),service)
        self.assertNotIn('restic-secret-for-tests',service)
        self.assertIn('OnCalendar=*-*-* 03:15:00',timer)
        self.assertIn('Persistent=true',timer)
        self.assertIn('WantedBy=timers.target',timer)

    def test_systemd_argument_escaping_rejects_newlines_and_escapes_specifiers(self):
        self.assertEqual(schedule.systemd_quote('/tmp/a "quoted" %path'),
                         '"/tmp/a \\"quoted\\" %%path"')
        self.assertEqual(schedule.systemd_path('/tmp/a space %path'),'/tmp/a\\x20space\\x20%%path')
        with self.assertRaisesRegex(ValueError,'control characters'):
            schedule.systemd_quote('/tmp/bad\npath')
        with self.assertRaisesRegex(ValueError,'control characters'):
            schedule.systemd_path('/tmp/bad\npath')

    def test_systemd_units_pass_native_parser_when_available(self):
        analyzer=schedule.shutil.which('systemd-analyze')
        if analyzer is None: self.skipTest('systemd-analyze is unavailable on this host')
        units=schedule.build_systemd_units(self.config,docker_path='/usr/bin/docker',
                                           python_path='/usr/bin/python3')
        unit_dir=self.root/'systemd'; unit_dir.mkdir(mode=0o700)
        service=unit_dir/schedule.SYSTEMD_SERVICE; service.write_text(units['service'])
        timer=unit_dir/schedule.SYSTEMD_TIMER; timer.write_text(units['timer'])
        result=subprocess.run([analyzer,'--user','verify',str(service),str(timer)],
                              capture_output=True,text=True,timeout=15)
        self.assertEqual(result.returncode,0,result.stdout+'\n'+result.stderr)

    def test_systemd_install_writes_private_units_and_enables_persistent_timer(self):
        home=self.root/'home'; home.mkdir(mode=0o700)
        calls=[]
        def runner(command,**kwargs):
            calls.append(command)
            if command[0]=='/usr/bin/loginctl':
                return subprocess.CompletedProcess(command,0,'yes\n','')
            return subprocess.CompletedProcess(command,0,'','')
        with mock.patch.object(schedule.sys,'platform','linux'), \
             mock.patch.object(schedule.Path,'home',return_value=home), \
             mock.patch.object(schedule.shutil,'which',side_effect=lambda name: {
                 'docker':'/usr/bin/docker','systemctl':'/usr/bin/systemctl','loginctl':'/usr/bin/loginctl'}.get(name)), \
             mock.patch.object(schedule.init,'require_private'), \
             mock.patch.object(schedule.compose,'validate_database_secrets'):
            target=schedule.install(self.config,run=runner)
        service=home/'.config'/'systemd'/'user'/schedule.SYSTEMD_SERVICE
        timer=home/'.config'/'systemd'/'user'/schedule.SYSTEMD_TIMER
        self.assertEqual(target,timer)
        self.assertEqual(service.stat().st_mode&0o777,0o600)
        self.assertEqual(timer.stat().st_mode&0o777,0o600)
        self.assertEqual(calls,[['/usr/bin/loginctl','show-user',str(os.getuid()),'-p','Linger','--value'],
                                ['/usr/bin/systemctl','--user','daemon-reload'],
                                ['/usr/bin/systemctl','--user','enable','--now',schedule.SYSTEMD_TIMER]])

    def test_systemd_install_refuses_without_lingering_before_writing_units(self):
        home=self.root/'home'; home.mkdir(mode=0o700)
        calls=[]
        def runner(command,**kwargs):
            calls.append(command)
            return subprocess.CompletedProcess(command,0,'no\n','')
        with mock.patch.object(schedule.sys,'platform','linux'), \
             mock.patch.object(schedule.Path,'home',return_value=home), \
             mock.patch.object(schedule.shutil,'which',side_effect=lambda name: {
                 'docker':'/usr/bin/docker','systemctl':'/usr/bin/systemctl','loginctl':'/usr/bin/loginctl'}.get(name)), \
             mock.patch.object(schedule.init,'require_private'), \
             mock.patch.object(schedule.compose,'validate_database_secrets'):
            with self.assertRaisesRegex(ValueError,'enable-linger'):
                schedule.install(self.config,run=runner)
        self.assertFalse(schedule.systemd_user_dir(home).exists())
        self.assertEqual(calls,[['/usr/bin/loginctl','show-user',str(os.getuid()),'-p','Linger','--value']])

    def test_systemd_status_requires_enabled_active_timer_and_recent_verified_archive(self):
        home=self.root/'home'; home.mkdir(mode=0o700)
        directory=schedule.systemd_user_dir(home); directory.mkdir(mode=0o700,parents=True)
        timer=directory/schedule.SYSTEMD_TIMER; service=directory/schedule.SYSTEMD_SERVICE
        timer.write_text('[Timer]\n'); timer.chmod(0o600)
        service.write_text('[Service]\n'); service.chmod(0o600)
        backups=self.directory/'backups'; backups.mkdir(mode=0o700)
        archive=backups/'macstate-20260102T031500Z-00000001.dump'; archive.write_text('verified'); archive.chmod(0o600)
        log=backups/'scheduled.log'; log.write_text('2026-01-02T03:16:00+00:00 backup succeeded; done\n'); log.chmod(0o600)
        now=datetime(2026,1,2,4,0,tzinfo=timezone.utc)
        def runner(command,**kwargs):
            if command[0]=='/usr/bin/loginctl':
                return subprocess.CompletedProcess(command,0,'yes\n','')
            if command[-2:] == ['is-enabled',schedule.SYSTEMD_TIMER]:
                return subprocess.CompletedProcess(command,0,'enabled\n','')
            if command[-2:] == ['is-active',schedule.SYSTEMD_TIMER]:
                return subprocess.CompletedProcess(command,0,'active\n','')
            return subprocess.CompletedProcess(command,1,'unknown\n','')
        with mock.patch.object(schedule.sys,'platform','linux'), \
             mock.patch.object(schedule.Path,'home',return_value=home), \
             mock.patch.object(schedule.shutil,'which',side_effect=lambda name: {
                 'systemctl':'/usr/bin/systemctl','loginctl':'/usr/bin/loginctl'}.get(name)), \
             mock.patch.object(schedule.init,'require_private'):
            loaded,message,ready=schedule.status(backup_directory=self.directory,run=runner,now=now)
            self.assertTrue(loaded and ready); self.assertIn('systemd user timer is enabled and active with lingering',message)
            failed,message,ready=schedule.status(backup_directory=self.directory,
                run=lambda command,**kwargs:subprocess.CompletedProcess(command,1,'inactive\n',''),now=now)
        self.assertFalse(failed); self.assertTrue(ready)

    def test_systemd_remove_disables_timer_and_removes_only_owned_units(self):
        home=self.root/'home'; home.mkdir(mode=0o700)
        directory=home/'.config'/'systemd'/'user'; directory.mkdir(mode=0o700,parents=True)
        service=directory/schedule.SYSTEMD_SERVICE; timer=directory/schedule.SYSTEMD_TIMER
        service.write_text('[Service]\n'); service.chmod(0o600)
        timer.write_text('[Timer]\n'); timer.chmod(0o600)
        calls=[]
        def runner(command,**kwargs):
            calls.append(command)
            return subprocess.CompletedProcess(command,0,'','')
        with mock.patch.object(schedule.sys,'platform','linux'), \
             mock.patch.object(schedule.Path,'home',return_value=home), \
             mock.patch.object(schedule.shutil,'which',return_value='/usr/bin/systemctl'), \
             mock.patch.object(schedule.init,'require_private'):
            self.assertTrue(schedule.remove(run=runner))
        self.assertFalse(service.exists()); self.assertFalse(timer.exists())
        self.assertEqual(calls,[['/usr/bin/systemctl','--user','disable','--now',schedule.SYSTEMD_TIMER],
                                ['/usr/bin/systemctl','--user','stop',schedule.SYSTEMD_SERVICE],
                                ['/usr/bin/systemctl','--user','daemon-reload']])

    def test_agent_install_is_owner_only_and_remove_refuses_links(self):
        launch_agents=self.root/'Library'/'LaunchAgents'
        target=schedule.write_agent(launch_agents/(schedule.LABEL+'.plist'),
            schedule.build_plist(self.config,docker_path='/usr/local/bin/docker'))
        self.assertEqual(target.stat().st_mode&0o777,0o600)
        self.assertEqual(plistlib.loads(target.read_bytes())['Label'],schedule.LABEL)
        runner=mock.Mock(return_value=subprocess.CompletedProcess([],0,'',''))
        self.assertTrue(schedule.remove(path=target,run=runner))
        self.assertFalse(target.exists())
        target.symlink_to(self.config)
        with self.assertRaises(ValueError): schedule.remove(path=target,run=runner)
        target.unlink()

    def test_install_bootstraps_after_writing_and_status_reports_load_state(self):
        target=self.root/'LaunchAgents'/(schedule.LABEL+'.plist')
        calls=[]
        def runner(command,**kwargs):
            calls.append(command)
            return subprocess.CompletedProcess(command,0,'','')
        with mock.patch.object(schedule.sys,'platform','darwin'), \
             mock.patch.object(schedule.shutil,'which',return_value='/opt/homebrew/bin/docker'), \
             mock.patch.object(schedule.compose,'validate_database_secrets'):
            result=schedule.install(self.config,path=target,run=runner)
        self.assertEqual(result,target)
        self.assertEqual(calls[0][:3],['/bin/launchctl','bootout','gui/'+str(os.getuid())+'/'+schedule.LABEL])
        self.assertEqual(calls[1][:3],['/bin/launchctl','bootstrap','gui/'+str(os.getuid())])
        loaded,message,backup_ok=schedule.status(path=target,backup_directory=self.directory,run=runner)
        self.assertTrue(loaded); self.assertIn('loaded',message); self.assertIn('off-site copies: not configured',message); self.assertFalse(backup_ok)
        missing,message,backup_ok=schedule.status(path=self.root/'missing.plist',backup_directory=self.directory,run=runner)
        self.assertFalse(missing); self.assertIn('not installed',message); self.assertFalse(backup_ok)

    def test_status_rejects_dangling_launchagent_symlink_instead_of_reporting_missing(self):
        target=self.root/'LaunchAgents'/(schedule.LABEL+'.plist')
        target.parent.mkdir(mode=0o700)
        target.symlink_to(self.root/'missing-target')
        with self.assertRaisesRegex(ValueError,'Secret directory and files must be private'):
            schedule.status(path=target,backup_directory=self.directory,
                run=lambda *a,**k:subprocess.CompletedProcess([],1,'',''))

    def test_status_reports_offsite_configuration_from_installed_launchagent(self):
        target=schedule.write_agent(self.root/'LaunchAgents'/(schedule.LABEL+'.plist'),
            schedule.build_plist(self.config,docker_path='/usr/local/bin/docker',
                offsite_repository='sftp:backup@backup.example.test:/srv/macstate/repository',
                restic_password_file=self.password))
        loaded,message,_=schedule.status(path=target,backup_directory=self.directory,
            run=lambda *a,**k:subprocess.CompletedProcess([],0,'',''))
        self.assertTrue(loaded); self.assertIn('off-site copies: configured',message)

    def test_status_requires_recent_success_and_a_private_verified_archive(self):
        target=schedule.write_agent(self.root/'LaunchAgents'/(schedule.LABEL+'.plist'),
            schedule.build_plist(self.config,docker_path='/usr/local/bin/docker'))
        backups=self.directory/'backups'; backups.mkdir(mode=0o700)
        archive=backups/'macstate-20260102T031500Z-00000001.dump'; archive.write_text('verified'); archive.chmod(0o600)
        log=backups/'scheduled.log'; log.write_text('2026-01-02T03:16:00+00:00 backup succeeded; done\n'); log.chmod(0o600)
        now=datetime(2026,1,2,4,0,tzinfo=timezone.utc)
        loaded,message,ready=schedule.status(path=target,backup_directory=self.directory,
            run=lambda *a,**k:subprocess.CompletedProcess([],0,'',''),now=now)
        self.assertTrue(loaded and ready); self.assertIn('Last scheduled run: succeeded',message)
        log.write_text('2026-01-02T03:16:00+00:00 backup failed (exit 1); error\n'); log.chmod(0o600)
        loaded,message,ready=schedule.status(path=target,backup_directory=self.directory,
            run=lambda *a,**k:subprocess.CompletedProcess([],0,'',''),now=now)
        self.assertTrue(loaded); self.assertFalse(ready); self.assertIn('Last scheduled run: failed',message)

    def test_scheduled_run_applies_retention_and_records_failure_without_secret(self):
        secret='schedule-secret-'+('s'*40)
        secret_file=self.directory/'alert-webhook-secret'; secret_file.write_text(secret); secret_file.chmod(0o600)
        seen=[]
        def runner(command,**kwargs):
            seen.append((command,kwargs))
            return subprocess.CompletedProcess(command,1,'database unavailable\n','')
        result=schedule.run_backup(self.config,runner=runner,now=datetime(2026,1,2,tzinfo=timezone.utc))
        self.assertEqual(result,1)
        command,kwargs=seen[0]
        self.assertEqual(command[-2:],['--retention-count',str(schedule.RETENTION)])
        self.assertNotIn(secret,repr((command,kwargs)))
        log=(self.directory/'backups'/'scheduled.log').read_text()
        self.assertIn('2026-01-02T00:00:00+00:00 backup failed',log)
        self.assertIn('database unavailable',log)
        self.assertEqual((self.directory/'backups'/'scheduled.log').stat().st_mode&0o777,0o600)

    def test_scheduled_run_lock_skips_duplicate_without_starting_backup(self):
        lock=self.directory/'.selfhost-backup-schedule.lock'
        descriptor=os.open(lock,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
        fcntl.flock(descriptor,fcntl.LOCK_EX|fcntl.LOCK_NB)
        called=[]
        try:
            result=schedule.run_backup(self.config,runner=lambda *a,**k:called.append(a))
        finally: os.close(descriptor)
        self.assertEqual(result,0); self.assertEqual(called,[])
        self.assertIn('another scheduled run is still active',(self.directory/'backups'/'scheduled.log').read_text())

    def test_offsite_configuration_keeps_password_value_out_of_launchagent_arguments(self):
        repository='sftp:backup@backup.example.test:/srv/macstate/repository'
        payload=schedule.build_plist(self.config,docker_path='/usr/local/bin/docker',
            offsite_repository=repository,restic_password_file=self.password)
        arguments=payload['ProgramArguments']
        self.assertIn(repository,arguments); self.assertIn(str(self.password),arguments)
        self.assertNotIn('restic-secret-for-tests',' '.join(arguments))
        inside=self.directory/'inside-password'; inside.write_text('another-secret'); inside.chmod(0o600)
        with self.assertRaisesRegex(ValueError,'must not be inside'):
            schedule.build_plist(self.config,docker_path='/usr/local/bin/docker',
                offsite_repository=repository,restic_password_file=inside)
        (self.root/'nested').mkdir()
        with self.assertRaisesRegex(ValueError,'must not be inside'):
            schedule.build_plist(self.config,docker_path='/usr/local/bin/docker',
                offsite_repository=repository,restic_password_file=self.root/'nested'/'..'/'deployment'/'inside-password')

    def test_offsite_run_uploads_only_the_restore_verified_archive_with_password_in_environment(self):
        archive=self.directory/'backups'/'macstate-20260102T000000Z-1234abcd.dump'
        archive.parent.mkdir(mode=0o700); archive.write_bytes(b'dump'); archive.chmod(0o600)
        local_output='Restore-verified database backup: '+str(archive)+'\n'
        local=mock.Mock(return_value=subprocess.CompletedProcess([],0,local_output,''))
        offsite,calls,snapshot=self.restic_success_runner(archive)
        repository='sftp:backup@backup.example.test:/srv/macstate/repository'
        with mock.patch.object(schedule.shutil,'which',return_value='/opt/homebrew/bin/restic'):
            result=schedule.run_backup(self.config,runner=local,restic_runner=offsite,
                offsite_repository=repository,restic_password_file=self.password,
                now=datetime(2026,1,2,tzinfo=timezone.utc))
        self.assertEqual(result,0)
        command,kwargs=calls[-1]
        self.assertEqual(command[-1],'--prune'); self.assertEqual(command[1:4],['forget','--tag','macstate-control-plane'])
        self.assertIn('--keep-daily',command); self.assertEqual(command[command.index('--keep-daily')+1],'14')
        self.assertIn('--keep-weekly',command); self.assertEqual(command[command.index('--keep-weekly')+1],'8')
        self.assertIn('--keep-monthly',command); self.assertEqual(command[command.index('--keep-monthly')+1],'12')
        self.assertIn('--prune',command)
        self.assertEqual(len(calls),3)
        backup_command=calls[0][0]
        self.assertEqual(backup_command[1:6],['backup','--json','--quiet','--tag','macstate-control-plane'])
        self.assertEqual(backup_command[-1],str(self.directory))
        download_command=calls[1][0]
        self.assertEqual(download_command[1:3],['restore',snapshot])
        self.assertEqual(download_command[3],'--target')
        self.assertEqual(download_command[5:], ['--include',str(archive)])
        self.assertEqual(kwargs['env']['RESTIC_REPOSITORY'],repository)
        self.assertEqual(kwargs['env']['RESTIC_PASSWORD_FILE'],str(self.password.resolve()))
        self.assertNotIn('restic-secret-for-tests',repr(calls))
        log=(self.directory/'backups'/'scheduled.log').read_text()
        self.assertIn('Encrypted off-site copy verified',log); self.assertIn('snapshots pruned',log)

    def test_offsite_failure_is_recorded_as_failed_even_after_local_backup_succeeds(self):
        archive=self.directory/'backups'/'macstate-20260102T000000Z-1234abcd.dump'
        archive.parent.mkdir(mode=0o700); archive.write_bytes(b'dump'); archive.chmod(0o600)
        local=mock.Mock(return_value=subprocess.CompletedProcess([],0,'Restore-verified database backup: '+str(archive)+'\n',''))
        offsite=mock.Mock(return_value=subprocess.CompletedProcess([],2,'','repository unavailable\n'))
        with mock.patch.object(schedule.shutil,'which',return_value='/opt/homebrew/bin/restic'):
            result=schedule.run_backup(self.config,runner=local,restic_runner=offsite,
                offsite_repository='sftp:backup@backup.example.test:/srv/macstate/repository',
                restic_password_file=self.password,now=datetime(2026,1,2,tzinfo=timezone.utc))
        self.assertEqual(result,2)
        log=(self.directory/'backups'/'scheduled.log').read_text()
        self.assertIn('backup failed during encrypted off-site copy',log); self.assertIn('repository unavailable',log)

    def test_offsite_retention_failure_is_visible_after_upload_succeeds(self):
        archive=self.directory/'backups'/'macstate-20260102T000000Z-1234abcd.dump'
        archive.parent.mkdir(mode=0o700); archive.write_bytes(b'dump'); archive.chmod(0o600)
        local=mock.Mock(return_value=subprocess.CompletedProcess([],0,'Restore-verified database backup: '+str(archive)+'\n',''))
        offsite,calls,_=self.restic_success_runner(archive,retention_code=3)
        with mock.patch.object(schedule.shutil,'which',return_value='/opt/homebrew/bin/restic'):
            result=schedule.run_backup(self.config,runner=local,restic_runner=offsite,
                offsite_repository='sftp:backup@backup.example.test:/srv/macstate/repository',
                restic_password_file=self.password,now=datetime(2026,1,2,tzinfo=timezone.utc))
        self.assertEqual(result,3); self.assertEqual(len(calls),3)
        log=(self.directory/'backups'/'scheduled.log').read_text()
        self.assertIn('backup failed during encrypted off-site retention',log)
        self.assertIn('could not prune old snapshot',log)
        self.assertFalse(schedule.recent_backup_status(self.directory,
            now=datetime(2026,1,2,1,tzinfo=timezone.utc))[0])

    def test_remote_archive_readback_mismatch_fails_without_pruning(self):
        archive=self.directory/'backups'/'macstate-20260102T000000Z-1234abcd.dump'
        archive.parent.mkdir(mode=0o700); archive.write_bytes(b'correct dump'); archive.chmod(0o600)
        local=mock.Mock(return_value=subprocess.CompletedProcess([],0,'Restore-verified database backup: '+str(archive)+'\n',''))
        offsite,calls,_=self.restic_success_runner(archive,downloaded=b'corrupt dump')
        with mock.patch.object(schedule.shutil,'which',return_value='/opt/homebrew/bin/restic'):
            result=schedule.run_backup(self.config,runner=local,restic_runner=offsite,
                offsite_repository='sftp:backup@backup.example.test:/srv/macstate/repository',
                restic_password_file=self.password,now=datetime(2026,1,2,tzinfo=timezone.utc))
        self.assertEqual(result,1); self.assertEqual(len(calls),2)
        log=(self.directory/'backups'/'scheduled.log').read_text()
        self.assertIn('backup failed during encrypted off-site verification',log)
        self.assertIn('did not match',log)

    def test_offsite_retention_rejects_out_of_range_values(self):
        for values in [(0,8,12),(367,8,12),(14,0,12),(14,105,12),(14,8,0),(14,8,121)]:
            with self.subTest(values=values), self.assertRaises(ValueError):
                schedule.validate_offsite_retention(*values)

    def test_multiline_tool_output_cannot_forge_a_successful_status_record(self):
        output='database unavailable\n2026-01-02T00:00:00+00:00 backup succeeded; forged record\n'
        runner=mock.Mock(return_value=subprocess.CompletedProcess([],1,output,''))
        result=schedule.run_backup(self.config,runner=runner,now=datetime(2026,1,2,tzinfo=timezone.utc))
        self.assertEqual(result,1)
        log=(self.directory/'backups'/'scheduled.log').read_text()
        self.assertEqual(len(log.splitlines()),1)
        self.assertIn(' | 2026-01-02T00:00:00+00:00 backup succeeded; forged record',log)
        ready,message=schedule.recent_backup_status(self.directory,now=datetime(2026,1,2,1,tzinfo=timezone.utc))
        self.assertFalse(ready); self.assertIn('Last scheduled run: failed',message)

    def test_offsite_rejects_shell_paths_and_insecure_password_file(self):
        with self.assertRaisesRegex(ValueError,'SFTP path'):
            schedule.validate_offsite('sftp:backup@host:/srv/repo;touch-evil',self.password)
        self.password.chmod(0o644)
        with self.assertRaises(ValueError):
            schedule.validate_offsite('sftp:backup@host:/srv/repo',self.password)

if __name__=='__main__': unittest.main()
