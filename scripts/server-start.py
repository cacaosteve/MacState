#!/usr/bin/env python3
"""Run isolated Postgres in the active Docker context and Vapor on localhost."""
import fcntl, json, os, pathlib, plistlib, secrets, subprocess, tempfile
import sys
from server_deploy import deploy, LocalLaunchdJob
from server_upgrade import deploy_with_backup
from server_build_path import executable_path, scratch_path
from dev_paths import development_directory
from server_runtime_guard import require_safe_runtime_initialization
root=pathlib.Path(__file__).resolve().parent.parent
local=root/'.local'; local.mkdir(exist_ok=True,mode=0o700); os.chmod(local,0o700)
runtime=local/'runtime.json'
existing_runtime=os.path.lexists(runtime)
if not existing_runtime:
    try:
        require_safe_runtime_initialization(runtime, 'macstate-control')
    except RuntimeError as error:
        print('MacState local server startup refused: '+str(error),file=sys.stderr)
        raise SystemExit(1)
    password=secrets.token_urlsafe(32)
    runtime.write_text(json.dumps(dict(DATABASE_URL=f'postgres://macstate:{password}@127.0.0.1:55432/macstate?sslmode=disable',
        PUBLIC_ORIGIN='http://127.0.0.1:8787',BIND_HOST='127.0.0.1',PORT='8787',ADMIN_EMAIL='admin@macstate.local',
        ADMIN_PASSWORD=secrets.token_urlsafe(24)),indent=2)+'\n')
    (local/'postgres.env').write_text('MACSTATE_DB_PASSWORD='+password+'\nMACSTATE_DB_PORT=55432\n')
for file in [runtime,local/'postgres.env']: os.chmod(file,0o600)
config=json.loads(runtime.read_text())
server_scratch=scratch_path()
subprocess.run(['docker','compose','--env-file',str(local/'postgres.env'),'-f',str(root/'Server/compose.yaml'),'up','-d','--wait'],check=True)
subprocess.run(['swift','build','--package-path',str(root/'Server'),'-c','release','--jobs','4',
                '--scratch-path',str(server_scratch)],check=True)
stage=development_directory()
name=f'dev.macstate.server.{os.getuid()}'; domain=f'gui/{os.getuid()}'
job=dict(Label=name,ProgramArguments=[str(stage/'MacStateServer')],WorkingDirectory=str(stage),
         EnvironmentVariables=config,RunAtLoad=True,KeepAlive=True,ThrottleInterval=10,
         StandardOutPath=str(stage/'server.log'),StandardErrorPath=str(stage/'server-error.log'))
plist=local/(name+'.plist')

controller=LocalLaunchdJob(domain,name,plist)

# Serialize local deployment attempts; the lock is held until health or rollback.
with (stage/'.server-deploy.lock').open('a') as lock:
    os.chmod(lock.name,0o600)
    fcntl.flock(lock,fcntl.LOCK_EX)
    fd, new_job=tempfile.mkstemp(prefix='.server-job-',dir=local)
    try:
        with os.fdopen(fd,'wb') as output:
            output.write(plistlib.dumps(job)); output.flush(); os.fsync(output.fileno())
        loaded=controller.state() is not None
        existing=existing_runtime or (stage/'MacStateServer').exists() or plist.exists()
        deploy_with_backup(root,stage,config,existing,loaded,
            lambda: deploy(stage/'MacStateServer',plist,executable_path(),new_job,
                           loaded,controller.stop,controller.start,controller.healthy),
            archive_ready=lambda path: print('Verified pre-upgrade database backup: '+str(path),flush=True))
    finally:
        os.unlink(new_job)
print('MacState dashboard: '+config['PUBLIC_ORIGIN'])
print('Local login details: '+str(runtime))
print('Database: dedicated macstate-control Postgres container in '+subprocess.check_output(['docker','context','show'],text=True).strip())
