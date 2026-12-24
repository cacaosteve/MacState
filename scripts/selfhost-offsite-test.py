#!/usr/bin/env python3
"""Exercise scheduled encrypted restic backups against disposable SFTP."""
import importlib.util
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
from unittest import mock

root=Path(__file__).resolve().parent.parent
restic=shutil.which('restic')
docker=shutil.which('docker')
if not restic: raise SystemExit('Install restic before running this integration test')
if not docker: raise SystemExit('Docker or OrbStack is required for the disposable SFTP test')

spec=importlib.util.spec_from_file_location('selfhost_backup_schedule',root/'scripts/selfhost-backup-schedule.py')
schedule=importlib.util.module_from_spec(spec); spec.loader.exec_module(schedule)
container='macstate-offsite-test-'+uuid.uuid4().hex[:12]

with tempfile.TemporaryDirectory(prefix='macstate-offsite-test-') as temporary:
    base=Path(temporary); base.chmod(0o700)
    ssh_home=base/'ssh-home'; ssh_home.mkdir(mode=0o700)
    ssh_directory=ssh_home/'.ssh'; ssh_directory.mkdir(mode=0o700)
    key=ssh_directory/'id_ed25519'
    subprocess.run(['/usr/bin/ssh-keygen','-q','-t','ed25519','-N','','-f',str(key)],check=True)
    public_key=key.with_suffix('.pub').read_text(encoding='utf-8').strip()
    try:
        subprocess.run([docker,'run','-d','--rm','--name',container,'-p','127.0.0.1::2222',
                        '-e','USER_NAME=macstate','-e','PASSWORD_ACCESS=false','-e','SUDO_ACCESS=false',
                        '-e','PUBLIC_KEY='+public_key,'lscr.io/linuxserver/openssh-server:latest'],
                       check=True,capture_output=True,text=True,timeout=120)
    except subprocess.CalledProcessError as error:
        detail=(error.stderr or error.stdout or '').strip()
        if detail:
            print('Disposable SFTP container failed to start: '+detail[-4000:],file=sys.stderr)
        raise
    try:
        published=subprocess.run([docker,'port',container,'2222/tcp'],check=True,
                                 capture_output=True,text=True,timeout=15).stdout.strip()
        port=published.rsplit(':',1)[1]
        config=ssh_directory/'config'
        config.write_text('Host macstate-offsite-test\n'
                          '  HostName 127.0.0.1\n'
                          '  Port '+port+'\n'
                          '  User macstate\n'
                          '  IdentityFile '+str(key)+'\n'
                          '  IdentitiesOnly yes\n'
                          '  StrictHostKeyChecking accept-new\n'
                          '  UserKnownHostsFile '+str(ssh_directory/'known_hosts')+'\n',encoding='utf-8')
        config.chmod(0o600)
        bin_directory=base/'bin'; bin_directory.mkdir(mode=0o700)
        ssh_wrapper=bin_directory/'ssh'
        ssh_wrapper.write_text('#!/bin/sh\nexec /usr/bin/ssh -F '+str(config)+' "$@"\n',encoding='utf-8')
        ssh_wrapper.chmod(0o700)
        environment=os.environ.copy()
        environment.update({'HOME':str(ssh_home),'PATH':str(bin_directory)+os.pathsep+environment.get('PATH','/usr/bin:/bin')})
        for _ in range(60):
            ready=subprocess.run(['ssh','macstate-offsite-test','true'],capture_output=True,
                                 text=True,timeout=5,env=environment)
            if ready.returncode==0: break
            time.sleep(1)
        else: raise RuntimeError('Disposable SFTP service did not accept its temporary SSH key')

        deployment=base/'deployment'
        schedule.init.initialize(deployment,'https://fleet.macstate.dev','admin@example.test',None,None,
                                 443,'0.0.0.0','macstate-server:test',automatic_tls=True)
        deployment_config=deployment/'config.env'
        caddy_state=deployment/'caddy-data'/'caddy'/'certificates'/'acme-v02.api.letsencrypt.org-directory'/'fleet.macstate.dev'
        caddy_state.mkdir(mode=0o700,parents=True)
        caddy_marker=secrets.token_bytes(48)
        (caddy_state/'acme-state.json').write_bytes(b'protected Caddy ACME state fixture\n'+caddy_marker)
        (caddy_state/'acme-state.json').chmod(0o600)
        password_file=base/'restic-password'
        password_file.write_text(secrets.token_urlsafe(32)+'\n',encoding='utf-8'); password_file.chmod(0o600)
        repository='sftp:macstate@macstate-offsite-test:/config/macstate-offsite-test-repository'
        restic_environment=environment|{'RESTIC_REPOSITORY':repository,'RESTIC_PASSWORD_FILE':str(password_file)}
        subprocess.run([restic,'init'],check=True,capture_output=True,text=True,timeout=120,env=restic_environment)

        unrelated=base/'unrelated-data'; unrelated.mkdir(mode=0o700)
        (unrelated/'keep.txt').write_text('unrelated tagged snapshot\n',encoding='utf-8')
        subprocess.run([restic,'backup','--tag','unrelated-retention-test',str(unrelated)],
                       check=True,capture_output=True,text=True,timeout=120,env=restic_environment)

        archive=deployment/'backups'/'macstate-20261224T000000Z-1234abcd.dump'
        archive.parent.mkdir(mode=0o700)
        marker=secrets.token_bytes(48)
        archive.write_bytes(b'MacState disposable integration archive\n'+marker); archive.chmod(0o600)
        local_backup=mock.Mock(return_value=subprocess.CompletedProcess(
            [],0,'Restore-verified database backup: '+str(archive)+'\n',''))
        with mock.patch.dict(os.environ,{'HOME':str(ssh_home),'PATH':environment['PATH']}):
            result=schedule.run_backup(deployment_config,runner=local_backup,offsite_repository=repository,
                                       restic_password_file=password_file)
        if result!=0:
            log=(deployment/'backups'/'scheduled.log').read_text(encoding='utf-8')
            raise RuntimeError('Scheduled off-site backup failed: '+log[-2000:])

        snapshots=json.loads(subprocess.run([restic,'snapshots','--json'],check=True,capture_output=True,
                                            text=True,timeout=120,env=restic_environment).stdout)
        tagged={tag for item in snapshots for tag in item.get('tags',[])}
        if len(snapshots)!=2 or not {'macstate-control-plane','unrelated-retention-test'}<=tagged:
            raise RuntimeError('MacState retention removed an unrelated snapshot or the MacState snapshot is missing')
        macstate_snapshot=next(item for item in snapshots if 'macstate-control-plane' in item.get('tags',[]))
        target=base/'restore'; target.mkdir(mode=0o700)
        subprocess.run([restic,'restore',macstate_snapshot['id'],'--target',str(target)],check=True,capture_output=True,
                       text=True,timeout=120,env=restic_environment)
        restored=list(target.rglob(archive.name))
        if len(restored)!=1 or restored[0].read_bytes()!=archive.read_bytes():
            raise RuntimeError('Restored database archive does not match the local source')
        restored_caddy=list(target.rglob('acme-state.json'))
        if len(restored_caddy)!=1 or restored_caddy[0].read_bytes()!=caddy_state.joinpath('acme-state.json').read_bytes():
            raise RuntimeError('Restored Caddy ACME state does not match the private source')
        if restored_caddy[0].stat().st_mode&0o077:
            raise RuntimeError('Restored Caddy ACME state permissions are not private')
        repository_files=subprocess.run([docker,'exec',container,'sh','-lc',
            'find /config/macstate-offsite-test-repository -type f -print'],check=True,
            capture_output=True,text=True,timeout=30).stdout.splitlines()
        for item in repository_files:
            content=subprocess.run([docker,'exec',container,'cat',item],check=True,capture_output=True,timeout=30).stdout
            if marker in content or caddy_marker in content:
                raise RuntimeError('Plaintext MacState backup marker was found in the restic repository')
        print('PASS: encrypted SFTP upload and read-back verification, MacState-only retention, unrelated-snapshot preservation, byte-for-byte database and Caddy-state restore, and ciphertext check')
    finally:
        subprocess.run([docker,'stop',container],capture_output=True,text=True,timeout=30)
