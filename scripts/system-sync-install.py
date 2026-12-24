#!/usr/bin/env python3
"""Install or remove the optional system-domain fleet reporting job (macOS)."""
import argparse
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import plistlib
import pwd
import re
import shutil
import secrets
import stat
import subprocess
import sys
import tempfile

LABEL='dev.macstate.fleet-sync'
SYNC_HELPER_ID='dev.macstate.macstatesync'
APP=Path('/Applications/MacState Endpoint Security.app')
APP_ID='com.nexatrode.macstate'
APP_HELPER=APP/'Contents/Helpers/macstatesync'
BASE=Path('/Library/Application Support/MacState')
JOB=Path('/Library/LaunchDaemons')/(LABEL+'.plist')

def no_acl(path):
    result=subprocess.run(['/bin/ls','-lde',str(path)],capture_output=True,text=True,check=True)
    return len(result.stdout.splitlines())==1

def safe_directory(path, owner):
    info=path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid!=owner or info.st_mode & 0o022 or not no_acl(path):
        raise RuntimeError('Unsafe system installation directory: '+str(path))

def safe_file(path, owner):
    info=path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or info.st_uid!=owner or
            info.st_mode & (0o022|stat.S_ISUID|stat.S_ISGID) or not no_acl(path)):
        raise RuntimeError('Unsafe installed system file: '+str(path))
    return info

def publish(source, destination, mode, uid=None, gid=None):
    descriptor,temp=tempfile.mkstemp(prefix='.macstate-fleet-',dir=destination.parent)
    try:
        os.fchmod(descriptor,mode)
        info=os.fstat(descriptor)
        if uid is not None and gid is not None and (info.st_uid,info.st_gid)!=(uid,gid):
            os.fchown(descriptor,uid,gid)
        with source.open('rb') as incoming, os.fdopen(descriptor,'wb',closefd=False) as output:
            shutil.copyfileobj(incoming,output); output.flush(); os.fsync(descriptor)
        os.close(descriptor); descriptor=-1
        os.replace(temp,destination)
        directory=os.open(destination.parent,os.O_RDONLY|os.O_DIRECTORY)
        try: os.fsync(directory)
        finally: os.close(directory)
    finally:
        if descriptor>=0: os.close(descriptor)
        try: os.unlink(temp)
        except FileNotFoundError: pass

def digest(path):
    hasher=hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda:stream.read(1024*1024),b''): hasher.update(chunk)
    return hasher.hexdigest()

def sync_directory(path):
    descriptor=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try: os.fsync(descriptor)
    finally: os.close(descriptor)

def write_marker(path, payload, owner):
    descriptor,temp=tempfile.mkstemp(prefix='.fleet-journal-',dir=path.parent)
    try:
        os.fchmod(descriptor,0o600)
        info=os.fstat(descriptor)
        if info.st_uid!=owner: os.fchown(descriptor,owner,info.st_gid)
        with os.fdopen(descriptor,'wb',closefd=False) as output:
            output.write(payload); output.flush(); os.fsync(descriptor)
        os.close(descriptor); descriptor=-1
        os.replace(temp,path)
        sync_directory(path.parent)
    finally:
        if descriptor>=0: os.close(descriptor)
        try: os.unlink(temp)
        except FileNotFoundError: pass

@contextlib.contextmanager
def installation_lock(base,owner):
    path=base/'.install-lock'
    flags=os.O_RDWR|os.O_CLOEXEC|os.O_NOFOLLOW
    try:
        try:
            descriptor=os.open(path,flags|os.O_CREAT|os.O_EXCL,0o600)
            os.fchmod(descriptor,0o600)
        except FileExistsError: descriptor=os.open(path,flags)
        info=os.fstat(descriptor)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid!=owner or stat.S_IMODE(info.st_mode)!=0o600 or info.st_nlink!=1):
            raise RuntimeError('Unsafe fleet sync install lock')
        path_info=path.lstat()
        if (path_info.st_dev,path_info.st_ino)!=(info.st_dev,info.st_ino) or not no_acl(path):
            raise RuntimeError('Unsafe fleet sync install lock')
        try: fcntl.lockf(descriptor,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError: raise RuntimeError('A fleet sync installation is already running') from None
        yield
    except IsADirectoryError:
        raise RuntimeError('Legacy fleet sync lock needs manual review') from None
    finally:
        if 'descriptor' in locals():
            os.close(descriptor)

def safe_journal_file(path,owner,mode=None):
    info=path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or info.st_uid!=owner or
            (mode is not None and stat.S_IMODE(info.st_mode)!=mode) or not no_acl(path)):
        raise RuntimeError('Unsafe fleet sync transaction journal')
    return info

def complete_transaction(base,backup,owner):
    completed=base/('.fleet-sync-complete.'+secrets.token_hex(12))
    os.rename(backup,completed)
    directory=os.open(base,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try: os.fsync(directory)
    finally: os.close(directory)
    shutil.rmtree(completed)

def clean_completed_transactions(base,owner):
    for completed in sorted(base/entry.name for entry in os.scandir(base) if entry.name.startswith('.fleet-sync-complete.')):
        safe_directory(completed,owner)
        if stat.S_IMODE(completed.lstat().st_mode)!=0o700:
            raise RuntimeError('Unsafe completed fleet sync transaction directory')
        shutil.rmtree(completed)

def recover_service(base,binary,job,marker,launchd,owner):
    legacy_lock=base/'.fleet-sync-lock'
    if legacy_lock.exists() or legacy_lock.is_symlink():
        raise RuntimeError('Legacy fleet sync lock needs manual review: '+str(legacy_lock))
    clean_completed_transactions(base,owner)
    backups=sorted(base/entry.name for entry in os.scandir(base) if entry.name.startswith('.fleet-sync-rollback.'))
    if not backups: return
    if len(backups)!=1: raise RuntimeError('Multiple fleet sync transaction journals need manual review')
    backup=backups[0]
    safe_directory(backup,owner)
    if stat.S_IMODE(backup.lstat().st_mode)!=0o700: raise RuntimeError('Unsafe fleet sync transaction journal directory')
    version=backup/'journal-version'; manifest_path=backup/'manifest'; committed=backup/'committed'
    if not version.exists() and not version.is_symlink():
        raise RuntimeError('Legacy fleet sync rollback needs manual review: '+str(backup))
    safe_journal_file(version,owner,0o600)
    if version.read_bytes()!=b'1\n': raise RuntimeError('Unsupported fleet sync transaction journal')
    if committed.exists() or committed.is_symlink():
        safe_journal_file(committed,owner,0o600)
        if committed.read_bytes()!=b'1\n': raise RuntimeError('Invalid fleet sync commit marker')
        complete_transaction(base,backup,owner)
        return
    if not manifest_path.exists() and not manifest_path.is_symlink():
        # No live file or service mutation occurs until the complete manifest is durable.
        complete_transaction(base,backup,owner)
        return
    safe_journal_file(manifest_path,owner,0o600)
    if manifest_path.stat().st_size>8192: raise RuntimeError('Fleet sync transaction journal is too large')
    try: manifest=json.loads(manifest_path.read_text())
    except (UnicodeDecodeError,json.JSONDecodeError) as error: raise RuntimeError('Invalid fleet sync transaction journal') from error
    if (not isinstance(manifest,dict) or set(manifest)!={'version','loaded','entries'} or type(manifest['version']) is not int or manifest['version']!=1 or
            type(manifest['loaded']) is not bool or not isinstance(manifest['entries'],list)):
        raise RuntimeError('Invalid fleet sync transaction journal')
    targets=[binary,job,marker]; names=['binary','job.plist','marker.json']
    entries={}
    for entry in manifest['entries']:
        if not isinstance(entry,dict) or set(entry)!={'name','existed','old_hash','new_hash','mode','uid','gid'}:
            raise RuntimeError('Invalid fleet sync transaction entry')
        name=entry['name']
        if name not in names or name in entries or type(entry['existed']) is not bool:
            raise RuntimeError('Invalid fleet sync transaction entry')
        if entry['new_hash'] is not None and (not isinstance(entry['new_hash'],str) or len(entry['new_hash'])!=64 or
                                               any(c not in '0123456789abcdef' for c in entry['new_hash'])):
            raise RuntimeError('Invalid fleet sync transaction hash')
        if entry['existed']:
            if (not isinstance(entry['old_hash'],str) or len(entry['old_hash'])!=64 or
                    any(c not in '0123456789abcdef' for c in entry['old_hash']) or
                    any(type(entry[key]) is not int or entry[key]<0 for key in ('mode','uid','gid')) or
                    entry['mode']>0o777 or entry['mode']&0o022 or entry['uid']!=owner or entry['gid']>=2**32):
                raise RuntimeError('Invalid fleet sync transaction backup metadata')
            old=backup/name
            old_info=safe_journal_file(old,owner)
            if (stat.S_IMODE(old_info.st_mode),old_info.st_uid,old_info.st_gid)!=(entry['mode'],entry['uid'],entry['gid']):
                raise RuntimeError('Fleet sync backup metadata changed: '+name)
            if digest(old)!=entry['old_hash']: raise RuntimeError('Fleet sync backup content changed: '+name)
        elif entry['old_hash'] is not None or any(entry[key] is not None for key in ('mode','uid','gid')):
            raise RuntimeError('Invalid fleet sync transaction backup metadata')
        entries[name]=entry
    if set(entries)!=set(names): raise RuntimeError('Incomplete fleet sync transaction journal')
    for target,name in zip(targets,names):
        entry=entries[name]
        if target.exists() or target.is_symlink():
            safe_file(target,owner)
            current=digest(target)
            allowed={entry['new_hash']}
            if entry['existed']: allowed.add(entry['old_hash'])
            if current not in allowed: raise RuntimeError('Refusing fleet sync recovery over an unexpected change: '+str(target))
    if launchd.loaded(): launchd.stop()
    rollback_failed=False
    try:
        for target,name in zip(targets,names):
            entry=entries[name]
            if entry['existed']:
                publish(backup/name,target,entry['mode'],entry['uid'],entry['gid'])
            else:
                try: target.unlink()
                except FileNotFoundError: pass
        if manifest['loaded']: launchd.start(job)
    except Exception:
        rollback_failed=True
        raise
    finally:
        if not rollback_failed: complete_transaction(base,backup,owner)
    print('Recovered the previous system fleet reporting installation after interruption.')

class Launchd:
    def loaded(self):
        return subprocess.run(['/bin/launchctl','print','system/'+LABEL],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode==0
    def stop(self): subprocess.run(['/bin/launchctl','bootout','system/'+LABEL],check=True)
    def start(self,job): subprocess.run(['/bin/launchctl','bootstrap','system',str(job)],check=True)

def run_as_operator(binary, state, uid):
    return subprocess.run(['/usr/bin/sudo','-n','-u','#'+str(uid),str(binary),'scheduled','--directory',str(state),
                           '--expected-uid',str(uid)],
                          stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=20).returncode

def code_identity(binary, runner=subprocess.run):
    result=runner(['/usr/bin/codesign','-dv','--verbose=4',str(binary)],capture_output=True,text=True,check=True)
    details=result.stderr or ''
    identifier=re.search(r'^Identifier=(.+)$',details,re.MULTILINE)
    team=re.search(r'^TeamIdentifier=([A-Z0-9]{10}|not set)$',details,re.MULTILINE)
    if not identifier or not team: raise RuntimeError('Could not verify MacState code-signing identity')
    return identifier.group(1),team.group(1)

def verify_sync_helper_identity(binary, expected_team=None, runner=subprocess.run):
    identifier,team=code_identity(binary,runner)
    if identifier!=SYNC_HELPER_ID or (expected_team is not None and team!=expected_team):
        raise RuntimeError('Installed sync helper does not share the MacState app Keychain signing identity')

def probe_scheduled(binary, uid, gid, runner=run_as_operator):
    # The probe uses a separate empty directory; it never reads or changes the
    # operator's real enrollment. It also rejects an older signed helper that
    # lacks the scheduled command before publishing any system files.
    with tempfile.TemporaryDirectory(prefix='macstate-fleet-probe-',dir='/private/tmp') as directory:
        directory=Path(directory)
        info=directory.stat()
        if (info.st_uid,info.st_gid)!=(uid,gid): os.chown(directory,uid,gid)
        os.chmod(directory,0o700)
        candidate=directory/'macstatesync'
        shutil.copyfile(binary,candidate)
        info=candidate.stat()
        if (info.st_uid,info.st_gid)!=(uid,gid): os.chown(candidate,uid,gid)
        os.chmod(candidate,0o700)
        if runner(candidate,directory/'state',uid)!=0:
            raise RuntimeError('Prepared sync executable does not support scheduled reporting; rebuild it')

# The caller supplies fixed, already validated paths in production. Tests use
# private fixtures and a fake launchd so failure and rollback need no privileges.
def replace_service(base, binary, job, marker, staged, launchd, owner, lock_held=False):
    targets=[binary,job,marker]; names=['binary','job.plist','marker.json']; modes=[0o755,0o644,0o644]
    with (contextlib.nullcontext() if lock_held else installation_lock(base,owner)):
        recover_service(base,binary,job,marker,launchd,owner)
        backup=Path(tempfile.mkdtemp(prefix='.fleet-sync-rollback.',dir=base)); os.chmod(backup,0o700)
        changed=False
        try:
            write_marker(backup/'journal-version',b'1\n',owner)
            entries=[]
            for target,name in zip(targets,names):
                if target.exists() or target.is_symlink():
                    info=safe_file(target,owner)
                    shutil.copy2(target,backup/name)
                    with (backup/name).open('rb') as snapshot: os.fsync(snapshot.fileno())
                    entries.append(dict(name=name,existed=True,old_hash=digest(backup/name),
                                        new_hash=digest(staged/name) if staged is not None else None,
                                        mode=stat.S_IMODE(info.st_mode),uid=info.st_uid,gid=info.st_gid))
                else:
                    entries.append(dict(name=name,existed=False,old_hash=None,
                                        new_hash=digest(staged/name) if staged is not None else None,
                                        mode=None,uid=None,gid=None))
            was_loaded=launchd.loaded()
            if was_loaded and not entries[1]['existed']:
                raise RuntimeError('Loaded system job has no restorable property list')
            sync_directory(backup)
            manifest=dict(version=1,loaded=was_loaded,entries=entries)
            write_marker(backup/'manifest',(json.dumps(manifest,sort_keys=True,separators=(',',':'))+'\n').encode(),owner)
            changed=True
            try:
                if was_loaded: launchd.stop()
                if staged is None:
                    for target in [marker,job,binary]:
                        try: target.unlink()
                        except FileNotFoundError: pass
                else:
                    publish(staged/'binary',binary,modes[0]); publish(staged/'job.plist',job,modes[1])
                    launchd.start(job)
                    if not launchd.loaded(): raise RuntimeError('System fleet reporting job did not load')
                    # Publish the marker last, after launchd accepted the job.
                    publish(staged/'marker.json',marker,modes[2])
                write_marker(backup/'committed',b'1\n',owner)
            except BaseException:
                rollback_failed=False
                try:
                    if launchd.loaded(): launchd.stop()
                    for target,name,entry in zip(targets,names,entries):
                        if entry['existed']:
                            publish(backup/name,target,entry['mode'],entry['uid'],entry['gid'])
                        else:
                            try: target.unlink()
                            except FileNotFoundError: pass
                    if was_loaded: launchd.start(job)
                except Exception:
                    rollback_failed=True
                    print('Fleet sync rollback was incomplete; retain and inspect '+str(backup),file=sys.stderr)
                if not rollback_failed: complete_transaction(base,backup,owner)
                raise
            complete_transaction(base,backup,owner)
        except BaseException:
            if not changed:
                if backup.exists(): complete_transaction(base,backup,owner)
            raise

def installed_configuration():
    for directory in [Path('/Library'),Path('/Library/Application Support'),BASE,BASE/'bin',JOB.parent]:
        safe_directory(directory,0)
    config=BASE/'config.json'; info=safe_file(config,0)
    if not 0<info.st_size<=16384: raise RuntimeError('Installed policy configuration has an invalid size')
    data=json.loads(config.read_text())
    uid=data.get('allowedUID')
    if not isinstance(uid,int) or isinstance(uid,bool) or not 0<uid<2**32:
        raise RuntimeError('Installed policy operator must be a non-root account')
    account=pwd.getpwuid(uid)
    if not account.pw_dir.startswith('/') or not account.pw_name:
        raise RuntimeError('Installed operator account has no usable home directory')
    return uid,account

def service_definition(uid,account,binary):
    state=str(Path(account.pw_dir)/'Library/Application Support/MacStateFleet')
    marker=dict(version=1,label=LABEL,operatorUID=uid,stateDirectory=state)
    job=dict(Label=LABEL,UserName=account.pw_name,
             ProgramArguments=[str(binary),'scheduled','--directory',state,'--expected-uid',str(uid)],
             EnvironmentVariables={'HOME':account.pw_dir,'PATH':'/usr/bin:/bin:/usr/sbin:/sbin'},
             RunAtLoad=True,StartInterval=15)
    return marker,job

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=['install','uninstall'])
    parser.add_argument('--parent-lock-held',action='store_true',help=argparse.SUPPRESS)
    args=parser.parse_args()
    if os.geteuid()!=0: raise RuntimeError('Run this command with administrator privileges')
    if args.parent_lock_held and os.environ.get('MACSTATE_UNINSTALL_LOCK_HELD')!='1':
        raise RuntimeError('Parent-held install lock was not authorized by the installer environment')
    lock_context=contextlib.nullcontext() if args.parent_lock_held else installation_lock(BASE,0)
    with lock_context:
        uid,account=installed_configuration()
        binary=BASE/'bin/macstatesync'; marker=BASE/'fleet-system.json'
        if args.action=='uninstall':
            replace_service(BASE,binary,JOB,marker,None,Launchd(),0,lock_held=True)
            print('System fleet reporting removed. Local enrollment and policy enforcement were preserved.')
            return
        app_identity,app_team=code_identity(APP)
        if app_identity!=APP_ID or app_team=='not set':
            raise RuntimeError('Install the current team-signed MacState Endpoint Security app before system reporting')
        source=APP_HELPER
        info=source.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or info.st_uid not in (uid,0) or
                info.st_mode & 0o022 or not no_acl(source) or not 0<info.st_size<=64*1024*1024):
            raise RuntimeError('The prepared sync executable is unsafe; rebuild it as the configured operator')
        # Copy to a private root-owned directory before signature verification.
        with tempfile.TemporaryDirectory(prefix='.fleet-input.',dir=BASE) as directory:
            stage=Path(directory); os.chmod(stage,0o700)
            fd=os.open(source,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
            try:
                current=os.fstat(fd)
                if (current.st_dev,current.st_ino)!=(info.st_dev,info.st_ino): raise RuntimeError('Prepared sync executable changed')
                with os.fdopen(fd,'rb',closefd=False) as incoming, (stage/'binary').open('wb') as output:
                    shutil.copyfileobj(incoming,output)
            finally: os.close(fd)
            os.chmod(stage/'binary',0o755)
            subprocess.run(['/usr/bin/codesign','--verify','--strict',str(stage/'binary')],check=True)
            verify_sync_helper_identity(stage/'binary',expected_team=app_team)
            probe_scheduled(stage/'binary',uid,account.pw_gid)
            marker_data,job_data=service_definition(uid,account,binary)
            (stage/'marker.json').write_text(json.dumps(marker_data,sort_keys=True)+'\n')
            (stage/'job.plist').write_bytes(plistlib.dumps(job_data))
            replace_service(BASE,binary,JOB,marker,stage,Launchd(),0,lock_held=True)
        print('System fleet reporting job registered for '+account.pw_name+'. Open MacState and choose Reconnect to hand over from the login agent; verify its next check-in.')

if __name__=='__main__':
    try: main()
    except (OSError,ValueError,RuntimeError,KeyError,subprocess.SubprocessError) as error:
        print('System fleet reporting setup failed:',str(error),file=sys.stderr); sys.exit(1)
