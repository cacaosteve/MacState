#!/usr/bin/env python3
"""Install and operate a daily, restore-verified self-hosted MacState backup."""
import argparse
import datetime as dt
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile

root=Path(__file__).resolve().parent.parent
spec=importlib.util.spec_from_file_location('macstate_selfhost_compose',root/'scripts/selfhost-compose.py')
compose=importlib.util.module_from_spec(spec); spec.loader.exec_module(compose)
init=compose.init
LABEL='com.macstate.selfhost.daily-backup'
SYSTEMD_SERVICE=LABEL+'.service'
SYSTEMD_TIMER=LABEL+'.timer'
RETENTION=14
OFFSITE_KEEP_DAILY=14
OFFSITE_KEEP_WEEKLY=8
OFFSITE_KEEP_MONTHLY=12
LOG_LIMIT=512*1024
ARCHIVE_NAME=re.compile(r'macstate-([0-9]{8}T[0-9]{6}Z)-[0-9a-f]{8}\.dump\Z')
RESTIC_REPOSITORY=re.compile(r'sftp:[A-Za-z0-9_.-]+@[A-Za-z0-9_.-]+:/[A-Za-z0-9_./-]+\Z')

def validate_offsite_retention(daily, weekly, monthly):
    if not 1<=daily<=366 or not 1<=weekly<=104 or not 1<=monthly<=120:
        raise ValueError('Off-site retention must keep 1–366 daily, 1–104 weekly, and 1–120 monthly snapshots')

def restic_snapshot_id(output):
    for line in reversed(output.splitlines()):
        try: message=json.loads(line)
        except (json.JSONDecodeError,TypeError): continue
        snapshot=message.get('snapshot_id') if isinstance(message,dict) and message.get('message_type')=='summary' else None
        if isinstance(snapshot,str) and re.fullmatch(r'[0-9a-f]{64}',snapshot): return snapshot
    return None

def file_digest(path):
    hasher=hashlib.sha256()
    with Path(path).open('rb') as stream:
        for chunk in iter(lambda:stream.read(1024*1024),b''): hasher.update(chunk)
    return hasher.digest()

def validate_offsite(repository, password_file, *, restic_path=None, deployment_directory=None):
    if (repository is None) != (password_file is None):
        raise ValueError('Off-site backup needs both an SFTP repository and a password file')
    if repository is None: return None, None
    if not RESTIC_REPOSITORY.fullmatch(repository) or '/..' in repository or repository.endswith('/.'):
        raise ValueError('Restic repository must be an absolute SFTP path without traversal or shell characters')
    secret=Path(password_file).resolve(strict=True)
    init.require_private(secret)
    info=secret.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or info.st_uid!=os.getuid() or info.st_mode&0o077 or info.st_size<1 or info.st_size>4096:
        raise ValueError('Restic password file must be a small, owner-only regular file')
    if deployment_directory is not None and secret.is_relative_to(Path(deployment_directory).resolve(strict=True)):
        raise ValueError('Restic password file must not be inside the deployment backup directory')
    if restic_path is not None and not Path(restic_path).is_file():
        raise ValueError('Restic executable was not found')
    return repository, secret

def agent_path(home=None):
    return Path(home or Path.home())/'Library'/'LaunchAgents'/(LABEL+'.plist')

def systemd_user_dir(home=None):
    return Path(home or Path.home())/'.config'/'systemd'/'user'

def systemd_timer_path(home=None):
    return systemd_user_dir(home)/SYSTEMD_TIMER

def systemd_quote(value):
    value=str(value)
    if any(character in value for character in '\0\n\r'):
        raise ValueError('systemd unit arguments cannot contain control characters')
    return '"'+value.replace('\\','\\\\').replace('"','\\"').replace('%','%%').replace('\t','\\t')+'"'

def systemd_path(value):
    value=str(value)
    if any(character in value for character in '\0\n\r'):
        raise ValueError('systemd paths cannot contain control characters')
    return value.replace('\\','\\\\').replace('%','%%').replace(' ','\\x20').replace('\t','\\t')

def build_plist(config, *, docker_path, python_path=sys.executable, offsite_repository=None, restic_password_file=None,
                offsite_keep_daily=OFFSITE_KEEP_DAILY, offsite_keep_weekly=OFFSITE_KEEP_WEEKLY,
                offsite_keep_monthly=OFFSITE_KEEP_MONTHLY):
    validate_offsite(offsite_repository,restic_password_file,deployment_directory=Path(config).absolute().parent)
    validate_offsite_retention(offsite_keep_daily,offsite_keep_weekly,offsite_keep_monthly)
    path=Path(config).absolute()
    arguments=[str(Path(python_path).resolve()),str((root/'scripts/selfhost-backup-schedule.py').resolve()),'--config',str(path)]
    if offsite_repository is not None:
        arguments += ['--offsite-repository',offsite_repository,'--restic-password-file',str(Path(restic_password_file).absolute()),
                      '--offsite-keep-daily',str(offsite_keep_daily),'--offsite-keep-weekly',str(offsite_keep_weekly),
                      '--offsite-keep-monthly',str(offsite_keep_monthly)]
    arguments += ['run']
    return {
        'Label':LABEL,'ProgramArguments':arguments,
        'WorkingDirectory':str(root),
        'StartCalendarInterval':{'Hour':3,'Minute':15},
        'RunAtLoad':False,
        'ProcessType':'Background',
        'LowPriorityIO':True,
        'EnvironmentVariables':{'PATH':str(Path(docker_path).parent)+':/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin'},
    }

def build_systemd_units(config, *, docker_path, python_path=sys.executable, restic_path=None,
                        offsite_repository=None, restic_password_file=None,
                        offsite_keep_daily=OFFSITE_KEEP_DAILY, offsite_keep_weekly=OFFSITE_KEEP_WEEKLY,
                        offsite_keep_monthly=OFFSITE_KEEP_MONTHLY):
    validate_offsite(offsite_repository,restic_password_file,deployment_directory=Path(config).absolute().parent)
    validate_offsite_retention(offsite_keep_daily,offsite_keep_weekly,offsite_keep_monthly)
    config=Path(config).absolute()
    script=(root/'scripts/selfhost-backup-schedule.py').resolve()
    arguments=[str(Path(python_path).resolve()),str(script),'--config',str(config)]
    if offsite_repository is not None:
        arguments += ['--offsite-repository',offsite_repository,'--restic-password-file',str(Path(restic_password_file).absolute()),
                      '--offsite-keep-daily',str(offsite_keep_daily),'--offsite-keep-weekly',str(offsite_keep_weekly),
                      '--offsite-keep-monthly',str(offsite_keep_monthly)]
    arguments += ['run']
    search_path=[str(Path(docker_path).resolve().parent)]
    if restic_path is not None: search_path.append(str(Path(restic_path).resolve().parent))
    search_path += ['/usr/local/sbin','/usr/local/bin','/usr/sbin','/usr/bin','/sbin','/bin']
    command=' '.join(systemd_quote(argument) for argument in arguments)
    service='\n'.join([
        '[Unit]',
        'Description=MacState daily verified self-host backup',
        'After=network-online.target',
        '',
        '[Service]',
        'Type=oneshot',
        'WorkingDirectory='+systemd_path(root),
        'Environment='+systemd_quote('HOME='+str(Path.home())),
        'Environment='+systemd_quote('PATH='+':'.join(search_path)),
        'UMask=0077',
        'NoNewPrivileges=true',
        'PrivateTmp=true',
        'ProtectSystem=full',
        'ExecStart='+command,
        ''
    ])
    timer='\n'.join([
        '[Unit]',
        'Description=Run MacState verified backup daily',
        '',
        '[Timer]',
        'OnCalendar=*-*-* 03:15:00',
        'Persistent=true',
        'AccuracySec=1min',
        'RandomizedDelaySec=5min',
        'Unit='+SYSTEMD_SERVICE,
        '',
        '[Install]',
        'WantedBy=timers.target',
        ''
    ])
    return {'service':service,'timer':timer}

def write_systemd_unit(path, text):
    path=Path(path).absolute(); directory=path.parent
    if not directory.exists(): directory.mkdir(mode=0o700,parents=True)
    info=directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.getuid() or info.st_mode&0o022:
        raise ValueError('systemd user unit directory must be a real, user-owned directory')
    fd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    temporary='.'+path.name+'.'+os.urandom(12).hex()
    try:
        try:
            current=os.stat(path.name,dir_fd=fd,follow_symlinks=False)
            if not stat.S_ISREG(current.st_mode) or current.st_nlink!=1 or current.st_uid!=os.getuid() or current.st_mode&0o077:
                raise ValueError('Existing systemd user unit is unsafe')
            init.require_private(path)
            identity=(current.st_dev,current.st_ino)
        except FileNotFoundError: identity=None
        descriptor=os.open(temporary,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=fd)
        try:
            with os.fdopen(descriptor,'wb',closefd=False) as stream:
                stream.write(text.encode('utf-8')); stream.flush(); os.fsync(stream.fileno())
        finally: os.close(descriptor)
        init.require_private(directory/temporary)
        try: current=os.stat(path.name,dir_fd=fd,follow_symlinks=False)
        except FileNotFoundError: current=None
        if identity is None:
            if current is not None: raise ValueError('systemd user unit changed while being installed')
        elif current is None or (current.st_dev,current.st_ino)!=identity:
            raise ValueError('systemd user unit changed while being installed')
        os.replace(temporary,path.name,src_dir_fd=fd,dst_dir_fd=fd); os.fsync(fd)
    finally:
        try: os.unlink(temporary,dir_fd=fd)
        except FileNotFoundError: pass
        os.close(fd)
    return path

def write_agent(path, payload):
    path=Path(path).absolute(); directory=path.parent
    if not directory.exists(): directory.mkdir(mode=0o700,parents=True)
    info=directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.getuid() or info.st_mode&0o022:
        raise ValueError('LaunchAgents directory must be a real, user-owned directory')
    fd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
    temporary='.'+path.name+'.'+os.urandom(12).hex()
    try:
        try:
            current=os.stat(path.name,dir_fd=fd,follow_symlinks=False)
            if not stat.S_ISREG(current.st_mode) or current.st_nlink!=1 or current.st_uid!=os.getuid() or current.st_mode&0o077:
                raise ValueError('Existing backup LaunchAgent file is unsafe')
            init.require_private(path)
            identity=(current.st_dev,current.st_ino)
        except FileNotFoundError: identity=None
        descriptor=os.open(temporary,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=fd)
        try:
            with os.fdopen(descriptor,'wb',closefd=False) as stream:
                stream.write(plistlib.dumps(payload,fmt=plistlib.FMT_XML,sort_keys=True)); stream.flush(); os.fsync(stream.fileno())
        finally: os.close(descriptor)
        init.require_private(directory/temporary)
        try: current=os.stat(path.name,dir_fd=fd,follow_symlinks=False)
        except FileNotFoundError: current=None
        if identity is None:
            if current is not None: raise ValueError('LaunchAgent changed while being installed')
        elif current is None or (current.st_dev,current.st_ino)!=identity:
            raise ValueError('LaunchAgent changed while being installed')
        os.replace(temporary,path.name,src_dir_fd=fd,dst_dir_fd=fd); os.fsync(fd)
    finally:
        try: os.unlink(temporary,dir_fd=fd)
        except FileNotFoundError: pass
        os.close(fd)
    return path

def append_log(directory, text):
    directory=Path(directory)/'backups'
    try: directory.mkdir(mode=0o700)
    except FileExistsError: pass
    init.require_private(directory,directory=True)
    path=directory/'scheduled.log'
    descriptor=os.open(path,os.O_WRONLY|os.O_APPEND|os.O_CREAT|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        info=os.fstat(descriptor)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or info.st_uid!=os.getuid() or info.st_mode&0o077):
            raise ValueError('Backup schedule log must be a private regular file')
        init.require_private(path)
        if info.st_size>LOG_LIMIT: os.ftruncate(descriptor,0)
        # Keep each run on one physical line. Docker/restic diagnostics can
        # contain filenames, so embedded line separators must not become
        # forged status records when the log is read later.
        separators={'\r','\n','\v','\f','\x1c','\x1d','\x1e','\x85','\u2028','\u2029'}
        flattened=''.join(' | ' if character in separators else character
                          for character in text).rstrip()+'\n'
        data=flattened.encode('utf-8','replace')[:16*1024]
        view=memoryview(data)
        while view:
            written=os.write(descriptor,view); view=view[written:]
        os.fsync(descriptor)
    finally: os.close(descriptor)

def run_backup(config, *, runner=subprocess.run, now=None, offsite_repository=None, restic_password_file=None,
               restic_runner=subprocess.run, offsite_keep_daily=OFFSITE_KEEP_DAILY,
               offsite_keep_weekly=OFFSITE_KEEP_WEEKLY, offsite_keep_monthly=OFFSITE_KEEP_MONTHLY):
    path,_=compose.load_config(config)
    repository,password_file=validate_offsite(offsite_repository,restic_password_file,deployment_directory=path.parent)
    validate_offsite_retention(offsite_keep_daily,offsite_keep_weekly,offsite_keep_monthly)
    lock_path=path.parent/'.selfhost-backup-schedule.lock'
    lock_fd=os.open(lock_path,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        info=os.fstat(lock_fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or info.st_uid!=os.getuid() or info.st_mode&0o077:
            raise ValueError('Backup schedule lock must be a private regular file')
        init.require_private(lock_path)
        try: fcntl.flock(lock_fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            append_log(path.parent,'Skipped backup: another scheduled run is still active.\n')
            return 0
        stamp=(now or dt.datetime.now(dt.timezone.utc)).isoformat(timespec='seconds')
        command=[sys.executable,str(root/'scripts/selfhost-backup.py'),'--config',str(path),
                 '--retention-count',str(RETENTION)]
        try:
            result=runner(command,capture_output=True,text=True,timeout=6*60*60,
                          env=compose.environment(os.environ))
            output=(result.stdout or '')+(result.stderr or '')
            if result.returncode==0:
                if repository is not None:
                    match=re.search(r'Restore-verified database backup:\s*(.+)',output)
                    if not match: raise ValueError('Local backup did not report its verified archive')
                    archive=Path(match.group(1).strip()).absolute()
                    expected=(path.parent/'backups').absolute()
                    if archive.parent!=expected or not ARCHIVE_NAME.fullmatch(archive.name):
                        raise ValueError('Local backup reported an unexpected archive path')
                    init.require_private(archive)
                    info=archive.lstat()
                    if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or info.st_uid!=os.getuid() or info.st_mode&0o077:
                        raise ValueError('Verified archive has unsafe metadata')
                    restic=shutil.which('restic')
                    if not restic: raise ValueError('Restic was not found in PATH')
                    restic_env=os.environ.copy(); restic_env.update({'RESTIC_REPOSITORY':repository,'RESTIC_PASSWORD_FILE':str(password_file)})
                    # The deployment directory is deliberately dedicated and
                    # private: its encrypted snapshot contains config and
                    # service secrets needed to recover a lost host, plus
                    # the restore-verified database archive.
                    copied=restic_runner([restic,'backup','--json','--quiet','--tag','macstate-control-plane',str(path.parent)],
                        capture_output=True,text=True,timeout=6*60*60,env=restic_env)
                    restic_output=(copied.stdout or '')+(copied.stderr or '')
                    if copied.returncode!=0:
                        append_log(path.parent,stamp+' backup failed during encrypted off-site copy (exit '+str(copied.returncode)+'); '+restic_output)
                        return copied.returncode or 1
                    snapshot_id=restic_snapshot_id(copied.stdout or '')
                    if snapshot_id is None:
                        append_log(path.parent,stamp+' backup failed during encrypted off-site verification: restic did not report a snapshot ID.\n')
                        return 1
                    try:
                        with tempfile.TemporaryDirectory(prefix='macstate-offsite-verify-') as temporary:
                            restore_directory=Path(temporary)
                            init.require_private(restore_directory,directory=True)
                            downloaded=restic_runner([restic,'restore',snapshot_id,'--target',str(restore_directory),
                                                      '--include',str(archive)],
                                capture_output=True,text=True,timeout=6*60*60,env=restic_env)
                            if downloaded.returncode!=0:
                                diagnostic=(downloaded.stdout or '')+(downloaded.stderr or '')
                                append_log(path.parent,stamp+' backup failed during encrypted off-site verification (exit '+str(downloaded.returncode)+'); '+diagnostic)
                                return downloaded.returncode or 1
                            matches=tuple(restore_directory.rglob(archive.name))
                            if len(matches)!=1:
                                raise ValueError('Remote restore did not produce exactly one copy of the verified archive')
                            restored=matches[0]
                            descriptor=os.open(restored,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
                            try:
                                saved=os.fstat(descriptor)
                                if not stat.S_ISREG(saved.st_mode) or saved.st_nlink!=1 or saved.st_uid!=os.getuid():
                                    raise ValueError('Restored verification archive has unsafe metadata')
                                os.fchmod(descriptor,0o600)
                                current=os.stat(restored,follow_symlinks=False)
                                saved=os.fstat(descriptor)
                                if (current.st_dev,current.st_ino)!=(saved.st_dev,saved.st_ino):
                                    raise ValueError('Restored verification archive changed during validation')
                            finally: os.close(descriptor)
                            init.require_private(restored)
                            downloaded_info=restored.lstat()
                            if (not stat.S_ISREG(downloaded_info.st_mode) or downloaded_info.st_nlink!=1 or
                                downloaded_info.st_uid!=os.getuid() or downloaded_info.st_size!=info.st_size or
                                file_digest(restored)!=file_digest(archive)):
                                append_log(path.parent,stamp+' backup failed during encrypted off-site verification: restored archive did not match the local verified archive.\n')
                                return 1
                    except (OSError,ValueError,subprocess.SubprocessError) as error:
                        append_log(path.parent,stamp+' backup failed during encrypted off-site verification: '+str(error)+'\n')
                        return 1
                    retained=restic_runner([restic,'forget','--tag','macstate-control-plane',
                        '--keep-daily',str(offsite_keep_daily),'--keep-weekly',str(offsite_keep_weekly),
                        '--keep-monthly',str(offsite_keep_monthly),'--prune'],
                        capture_output=True,text=True,timeout=6*60*60,env=restic_env)
                    retention_output=(retained.stdout or '')+(retained.stderr or '')
                    if retained.returncode!=0:
                        append_log(path.parent,stamp+' backup failed during encrypted off-site retention (exit '+str(retained.returncode)+'); '+retention_output)
                        return retained.returncode or 1
                    output += ('Encrypted off-site copy verified; remote retention keeps '+str(offsite_keep_daily)+' daily, '+
                               str(offsite_keep_weekly)+' weekly, and '+str(offsite_keep_monthly)+' monthly snapshots. '+
                               restic_output+retention_output)
                append_log(path.parent,stamp+' backup succeeded; '+output)
                return 0
            append_log(path.parent,stamp+' backup failed (exit '+str(result.returncode)+'); '+output)
            return result.returncode or 1
        except (OSError,subprocess.SubprocessError) as error:
            append_log(path.parent,stamp+' backup could not run: '+str(error)+'\n')
            return 1
    finally: os.close(lock_fd)

def install(config, *, path=None, run=subprocess.run, offsite_repository=None, restic_password_file=None,
            offsite_keep_daily=OFFSITE_KEEP_DAILY, offsite_keep_weekly=OFFSITE_KEEP_WEEKLY,
            offsite_keep_monthly=OFFSITE_KEEP_MONTHLY):
    if not (sys.platform=='darwin' or sys.platform.startswith('linux')):
        raise ValueError('Scheduled backups are available on macOS and Linux hosts')
    config,values=compose.load_config(config)
    compose.validate_database_secrets(config.parent)
    validate_offsite(offsite_repository,restic_password_file,deployment_directory=config.parent)
    validate_offsite_retention(offsite_keep_daily,offsite_keep_weekly,offsite_keep_monthly)
    if offsite_repository is not None and not shutil.which('restic'):
        raise ValueError('Install restic and make it available in PATH before enabling off-site backups')
    docker=shutil.which('docker')
    if not docker: raise ValueError('Docker was not found in PATH; install with the same account that can run Docker')
    if sys.platform.startswith('linux'):
        systemctl=shutil.which('systemctl')
        if not systemctl: raise ValueError('systemctl was not found; install systemd before enabling scheduled backups')
        loginctl=shutil.which('loginctl')
        if not loginctl: raise ValueError('loginctl was not found; systemd user lingering is required for unattended backups')
        linger=run([loginctl,'show-user',str(os.getuid()),'-p','Linger','--value'],
                   capture_output=True,text=True,check=False,timeout=10)
        if linger.returncode!=0 or (linger.stdout or '').strip()!='yes':
            raise ValueError('Enable unattended systemd user timers first: sudo '+loginctl+' enable-linger '+str(os.getuid()))
        restic=shutil.which('restic') if offsite_repository is not None else None
        units=build_systemd_units(config,docker_path=docker,restic_path=restic,
            offsite_repository=offsite_repository,restic_password_file=restic_password_file,
            offsite_keep_daily=offsite_keep_daily,offsite_keep_weekly=offsite_keep_weekly,
            offsite_keep_monthly=offsite_keep_monthly)
        directory=systemd_user_dir()
        write_systemd_unit(directory/SYSTEMD_SERVICE,units['service'])
        target=write_systemd_unit(directory/SYSTEMD_TIMER,units['timer'])
        run([systemctl,'--user','daemon-reload'],check=True,timeout=15)
        run([systemctl,'--user','enable','--now',SYSTEMD_TIMER],check=True,timeout=15)
        return target
    target=write_agent(path or agent_path(),build_plist(config,docker_path=docker,
        offsite_repository=offsite_repository,restic_password_file=restic_password_file,
        offsite_keep_daily=offsite_keep_daily,offsite_keep_weekly=offsite_keep_weekly,
        offsite_keep_monthly=offsite_keep_monthly))
    domain='gui/'+str(os.getuid())
    run(['/bin/launchctl','bootout',domain+'/'+LABEL],capture_output=True,text=True,check=False)
    run(['/bin/launchctl','bootstrap',domain,str(target)],check=True,timeout=15)
    return target

def remove(*, path=None, run=subprocess.run):
    if sys.platform.startswith('linux'):
        directory=systemd_user_dir()
        service=directory/SYSTEMD_SERVICE; timer=Path(path or directory/SYSTEMD_TIMER).absolute()
        present=[candidate for candidate in (service,timer) if os.path.lexists(candidate)]
        if not present: return False
        systemctl=shutil.which('systemctl')
        if not systemctl: raise ValueError('systemctl was not found; cannot safely unload the scheduled backup timer')
        run([systemctl,'--user','disable','--now',SYSTEMD_TIMER],capture_output=True,text=True,check=False,timeout=15)
        run([systemctl,'--user','stop',SYSTEMD_SERVICE],capture_output=True,text=True,check=False,timeout=15)
        for candidate in present:
            init.require_private(candidate)
            info=candidate.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or info.st_uid!=os.getuid():
                raise ValueError('Existing systemd user unit is unsafe')
            candidate.unlink()
        run([systemctl,'--user','daemon-reload'],check=True,timeout=15)
        return True
    target=Path(path or agent_path()).absolute()
    try:
        init.require_private(target)
    except FileNotFoundError: return False
    run(['/bin/launchctl','bootout','gui/'+str(os.getuid())+'/'+LABEL],capture_output=True,text=True,check=False)
    fd=os.open(target.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
    try:
        current=os.stat(target.name,dir_fd=fd,follow_symlinks=False)
        init.require_private(target)
        if not stat.S_ISREG(current.st_mode) or current.st_nlink!=1 or current.st_uid!=os.getuid():
            raise ValueError('Existing backup LaunchAgent file is unsafe')
        os.unlink(target.name,dir_fd=fd); os.fsync(fd)
        return True
    finally: os.close(fd)

def recent_backup_status(directory, *, now=None):
    directory=Path(directory).absolute(); log=directory/'backups'/'scheduled.log'
    outcome=None; at=None
    try:
        init.require_private(log)
        for line in reversed(log.read_text(encoding='utf-8',errors='replace').splitlines()):
            _,separator,entry=line.partition(' ')
            if not separator: continue
            if entry.startswith('backup succeeded;'): outcome='succeeded'
            elif entry.startswith('backup failed') or entry.startswith('backup could not run:'): outcome='failed'
            elif entry=='Skipped backup: another scheduled run is still active.': continue
            else: continue
            try: at=dt.datetime.fromisoformat(line.split(' ',1)[0])
            except ValueError: at=None
            break
    except FileNotFoundError: pass
    if outcome is None: return False,'Last scheduled run: none recorded.'
    archives=directory/'backups'; newest=None
    try:
        init.require_private(archives,directory=True)
        for name in os.listdir(archives):
            match=ARCHIVE_NAME.fullmatch(name)
            if not match: continue
            info=(archives/name).lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or info.st_nlink!=1 or info.st_mode&0o077:
                return False,'Latest backup: a managed archive has unsafe metadata.'
            init.require_private(archives/name)
            if newest is None or match.group(1)>newest[0]: newest=(match.group(1),name)
    except FileNotFoundError: pass
    if newest is None: return False,'Last scheduled run: '+outcome+'; no verified archive is present.'
    parsed=dt.datetime.strptime(newest[0],'%Y%m%dT%H%M%SZ').replace(tzinfo=dt.timezone.utc)
    age=(now or dt.datetime.now(dt.timezone.utc))-parsed
    hours=age.total_seconds()/3600
    age_text='clock is ahead of the archive timestamp' if hours<0 else 'latest archive is '+str(int(hours))+' hours old'
    message='Last scheduled run: '+outcome+((' at '+at.isoformat()) if at else '')+'; '+age_text+'.'
    return outcome=='succeeded' and 0<=hours<=36,message

def status(*, path=None, backup_directory=None, run=subprocess.run, now=None):
    if sys.platform.startswith('linux'):
        directory=systemd_user_dir()
        timer=Path(path or directory/SYSTEMD_TIMER).absolute()
        if not os.path.lexists(timer):
            backup_ok,backup_message=recent_backup_status(backup_directory,now=now) if backup_directory else (False,'Last scheduled run: unavailable.')
            return False,'Daily backup systemd user timer is not installed.\n'+backup_message,backup_ok
        init.require_private(timer)
        service=timer.parent/SYSTEMD_SERVICE
        init.require_private(service)
        systemctl=shutil.which('systemctl') or '/usr/bin/systemctl'
        loginctl=shutil.which('loginctl') or '/usr/bin/loginctl'
        try:
            linger=run([loginctl,'show-user',str(os.getuid()),'-p','Linger','--value'],capture_output=True,text=True,check=False,timeout=10)
            enabled=run([systemctl,'--user','is-enabled',SYSTEMD_TIMER],capture_output=True,text=True,check=False,timeout=10)
            active=run([systemctl,'--user','is-active',SYSTEMD_TIMER],capture_output=True,text=True,check=False,timeout=10)
        except (OSError,subprocess.SubprocessError):
            linger=enabled=active=subprocess.CompletedProcess([],1,'','')
        lingering=linger.returncode==0 and (linger.stdout or '').strip()=='yes'
        on=enabled.returncode==0 and (enabled.stdout or '').strip() in {'enabled','enabled-runtime'}
        active_now=active.returncode==0 and (active.stdout or '').strip()=='active'
        message=('Daily backup systemd user timer is enabled and active with lingering.' if on and active_now and lingering else
                 'Daily backup systemd user timer is not ready for unattended runs; verify lingering and run install again.')
        backup_ok,backup_message=recent_backup_status(backup_directory,now=now) if backup_directory else (False,'Last scheduled run: unavailable.')
        return on and active_now and lingering,message+'\n'+backup_message,backup_ok
    target=Path(path or agent_path()).absolute()
    if not os.path.lexists(target):
        backup_ok,backup_message=recent_backup_status(backup_directory,now=now) if backup_directory else (False,'Last scheduled run: unavailable.')
        return False,'Daily backup LaunchAgent is not installed.\n'+backup_message,backup_ok
    init.require_private(target)
    try:
        payload=plistlib.loads(target.read_bytes())
        arguments=payload.get('ProgramArguments',[]) if isinstance(payload,dict) else []
        offsite_flags=['--offsite-repository','--restic-password-file','--offsite-keep-daily',
                       '--offsite-keep-weekly','--offsite-keep-monthly']
        present=[flag in arguments for flag in offsite_flags]
        offsite_partial=any(present) and not all(present)
        offsite_configured=all(present)
    except (OSError,ValueError,plistlib.InvalidFileException):
        offsite_configured=False; offsite_partial=True
    result=run(['/bin/launchctl','print','gui/'+str(os.getuid())+'/'+LABEL],capture_output=True,text=True,check=False,timeout=10)
    message=('Daily backup LaunchAgent is loaded.' if result.returncode==0 else
             'Daily backup LaunchAgent is installed but not loaded; run install again.')
    message+='\nEncrypted off-site copies: '+('configured.' if offsite_configured else 'not configured.')
    if offsite_partial: message+=' Its off-site settings are incomplete or unreadable; reinstall it.'
    backup_ok,backup_message=recent_backup_status(backup_directory,now=now) if backup_directory else (False,'Last scheduled run: unavailable.')
    return result.returncode==0 and not offsite_partial,message+'\n'+backup_message,backup_ok

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config',required=True,help='Path to the private deployment config.env')
    parser.add_argument('--offsite-repository',help='Encrypted restic SFTP repository (sftp:user@host:/absolute/path)')
    parser.add_argument('--restic-password-file',help='Private file containing the restic repository password')
    parser.add_argument('--offsite-keep-daily',type=int,default=OFFSITE_KEEP_DAILY)
    parser.add_argument('--offsite-keep-weekly',type=int,default=OFFSITE_KEEP_WEEKLY)
    parser.add_argument('--offsite-keep-monthly',type=int,default=OFFSITE_KEEP_MONTHLY)
    parser.add_argument('action',choices=['install','remove','status','run'])
    args=parser.parse_args()
    if args.action=='install':
        target=install(args.config,offsite_repository=args.offsite_repository,restic_password_file=args.restic_password_file,
            offsite_keep_daily=args.offsite_keep_daily,offsite_keep_weekly=args.offsite_keep_weekly,
            offsite_keep_monthly=args.offsite_keep_monthly)
        scheduler='systemd user timer' if sys.platform.startswith('linux') else 'LaunchAgent'
        print('Daily backup installed:',target,'('+scheduler+' runs around 03:15 local time; keeps',RETENTION,'local verified archives)')
        return 0
    if args.action=='remove':
        print('Daily backup schedule removed.' if remove() else 'Daily backup was not installed.'); return 0
    if args.action=='status':
        loaded,message,backup_ok=status(backup_directory=Path(args.config).absolute().parent)
        print(message); return 0 if loaded and backup_ok else 1
    try: return run_backup(args.config,offsite_repository=args.offsite_repository,restic_password_file=args.restic_password_file,
        offsite_keep_daily=args.offsite_keep_daily,offsite_keep_weekly=args.offsite_keep_weekly,
        offsite_keep_monthly=args.offsite_keep_monthly)
    except (OSError,ValueError,RuntimeError,UnicodeError,subprocess.SubprocessError) as error:
        try: append_log(Path(args.config).absolute().parent,
            dt.datetime.now(dt.timezone.utc).isoformat(timespec='seconds')+' backup failed before execution: '+str(error)+'\n')
        except (OSError,ValueError): pass
        return 1

if __name__=='__main__':
    try: sys.exit(main())
    except (OSError,ValueError,RuntimeError,UnicodeError,subprocess.SubprocessError) as error:
        print('Backup schedule failed:',str(error),file=sys.stderr); sys.exit(1)
