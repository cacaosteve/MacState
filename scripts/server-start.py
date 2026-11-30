#!/usr/bin/env python3
"""Run isolated Postgres in the active Docker context and Vapor on localhost."""
import json, os, pathlib, plistlib, secrets, subprocess, time, urllib.request
root=pathlib.Path(__file__).resolve().parent.parent
local=root/'.local'; local.mkdir(exist_ok=True,mode=0o700); os.chmod(local,0o700)
runtime=local/'runtime.json'
if not runtime.exists():
    password=secrets.token_urlsafe(32)
    runtime.write_text(json.dumps(dict(DATABASE_URL=f'postgres://macstate:{password}@127.0.0.1:55432/macstate?sslmode=disable',
        PUBLIC_ORIGIN='http://127.0.0.1:8787',BIND_HOST='127.0.0.1',PORT='8787',ADMIN_EMAIL='admin@macstate.local',
        ADMIN_PASSWORD=secrets.token_urlsafe(24)),indent=2)+'\n')
    (local/'postgres.env').write_text('MACSTATE_DB_PASSWORD='+password+'\nMACSTATE_DB_PORT=55432\n')
for file in [runtime,local/'postgres.env']: os.chmod(file,0o600)
config=json.loads(runtime.read_text())
subprocess.run(['docker','compose','--env-file',str(local/'postgres.env'),'-f',str(root/'Server/compose.yaml'),'up','-d','--wait'],check=True)
subprocess.run(['swift','build','--package-path',str(root/'Server')],check=True)
name=f'dev.macstate.server.{os.getuid()}'; domain=f'gui/{os.getuid()}'
job=dict(Label=name,ProgramArguments=[str(root/'Server/.build/debug/MacStateServer')],WorkingDirectory=str(root/'Server'),
         EnvironmentVariables=config,RunAtLoad=True,KeepAlive=True,ThrottleInterval=10,
         StandardOutPath=str(local/'server.log'),StandardErrorPath=str(local/'server-error.log'))
plist=local/(name+'.plist'); plist.write_bytes(plistlib.dumps(job)); os.chmod(plist,0o600)
subprocess.run(['/bin/launchctl','bootout',domain+'/'+name],capture_output=True)
for _ in range(50):
    if subprocess.run(['/bin/launchctl','print',domain+'/'+name],capture_output=True).returncode != 0: break
    time.sleep(.2)
subprocess.run(['/bin/launchctl','bootstrap',domain,str(plist)],check=True)
for attempt in range(60):
    try:
        with urllib.request.urlopen(config['PUBLIC_ORIGIN']+'/health',timeout=2) as response:
            if response.status==200 and response.read().decode()=='macstate-control-plane':
                print('MacState dashboard: '+config['PUBLIC_ORIGIN'])
                print('Local login details: '+str(runtime))
                print('Database: dedicated macstate-control Postgres container in '+subprocess.check_output(['docker','context','show'],text=True).strip())
                break
    except Exception: time.sleep(1)
else: raise SystemExit('Server did not become healthy; inspect .local/server-error.log')
