#!/usr/bin/env python3
"""Verify upgrade and restart of policy history in a disposable PostgreSQL database."""
import json, os, secrets, socket, subprocess, sys, tempfile, time, urllib.parse, urllib.request, uuid
from pathlib import Path
root=Path(__file__).resolve().parent.parent
old,new=(Path(value).resolve(strict=True) for value in sys.argv[1:3])
config=json.loads((root/'.local/runtime.json').read_text())
compose=['docker','compose','--env-file',str(root/'.local/postgres.env'),'-f',str(root/'Server/compose.yaml'),'exec','-T','postgres']
database='macstate_test_'+uuid.uuid4().hex
with socket.socket() as sock:
    sock.bind(('127.0.0.1',0)); port=sock.getsockname()[1]
origin=f'http://127.0.0.1:{port}'; url=urllib.parse.urlsplit(config['DATABASE_URL'])
env=dict(os.environ,**config)
env.update(DATABASE_URL=urllib.parse.urlunsplit((url.scheme,url.netloc,'/'+database,url.query,'')),
           PUBLIC_ORIGIN=origin,BIND_HOST='127.0.0.1',PORT=str(port),
           ADMIN_EMAIL='test@macstate.invalid',ADMIN_PASSWORD=secrets.token_urlsafe(24))
created=False; process=None

def sql(statement):
    return subprocess.run(compose+['psql','-U','macstate','-d',database,'-tA','-v','ON_ERROR_STOP=1'],
                          input=statement,text=True,capture_output=True,check=True).stdout.strip()
def stop():
    global process
    if process is not None:
        process.terminate()
        try: process.wait(timeout=10)
        except subprocess.TimeoutExpired: process.kill(); process.wait()
        process=None

def start(binary,log):
    global process
    process=subprocess.Popen([str(binary)],env=env,stdout=log,stderr=log)
    for _ in range(120):
        if process.poll() is not None: raise RuntimeError('Temporary server exited during migration')
        try:
            with urllib.request.urlopen(origin+'/health',timeout=1) as response:
                if response.read()==b'macstate-control-plane': return
        except OSError: time.sleep(.25)
    raise RuntimeError('Temporary migration server did not become healthy')

try:
    subprocess.run(compose+['createdb','-U','macstate',database],check=True,capture_output=True); created=True
    with tempfile.TemporaryFile() as log:
        start(old,log)
        assert sql("SELECT count(*) FROM information_schema.tables WHERE table_name='policy_history';")=='0'
        sql("UPDATE posture_policy SET require_filevault=true,minimum_macos_version='15.4',freshness_seconds=300;")
        stop(); start(new,log)
        assert sql("SELECT require_filevault AND minimum_macos_version='15.4' AND freshness_seconds=300 FROM posture_policy;")=='t'
        assert sql('SELECT count(*) FROM policy_history;')=='0', 'Migration invented a historical change'
        stop(); start(new,log)
        assert sql('SELECT count(*) FROM policy_history;')=='0'
        assert sql("SELECT require_filevault AND minimum_macos_version='15.4' AND freshness_seconds=300 FROM posture_policy;")=='t'
        stop(); start(old,log)
        assert sql("SELECT require_filevault AND minimum_macos_version='15.4' AND freshness_seconds=300 FROM posture_policy;")=='t'
        print('PASS: policy-history upgrade preserved existing settings, invented no changes, survived restart, and allowed old-server restart')
finally:
    stop()
    if created: subprocess.run(compose+['dropdb','-U','macstate','--if-exists','--force',database],check=True,capture_output=True)
