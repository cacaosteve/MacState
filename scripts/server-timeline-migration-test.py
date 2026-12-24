#!/usr/bin/env python3
"""Verify the check-in timeline index upgrades an existing disposable database."""
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
import uuid

root=Path(__file__).resolve().parent.parent
old,new=(Path(value).resolve(strict=True) for value in sys.argv[1:3])
config=json.loads((root/'.local/runtime.json').read_text())
compose=['docker','compose','--env-file',str(root/'.local/postgres.env'),'-f',str(root/'Server/compose.yaml'),'exec','-T','postgres']
database='macstate_test_'+uuid.uuid4().hex
with socket.socket() as sock:
    sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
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
        except subprocess.TimeoutExpired: process.kill();process.wait()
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
    subprocess.run(compose+['createdb','-U','macstate',database],check=True,capture_output=True);created=True
    with tempfile.TemporaryFile() as log:
        start(old,log)
        assert sql("SELECT count(*) FROM pg_indexes WHERE indexname='check_in_receipts_device_received_idx';")=='0'
        device=str(uuid.uuid4());receipt=str(uuid.uuid4());batch=str(uuid.uuid4())
        sql("INSERT INTO devices(id,name,platform_version,token_hash,enrolled_at) VALUES ('"+device+"','Migration Mac','macOS','"+('a'*64)+"',NOW());")
        sql("INSERT INTO check_in_receipts(id,device_id,batch_id,received_at) VALUES ('"+receipt+"','"+device+"','"+batch+"',NOW());")
        stop();start(new,log)
        assert sql("SELECT count(*) FROM pg_indexes WHERE indexname='check_in_receipts_device_received_idx';")=='1'
        assert sql("SELECT count(*) FROM check_in_receipts WHERE id='"+receipt+"' AND device_id='"+device+"';")=='1'
        print('PASS: timeline index migration preserved an existing device and receipt')
finally:
    stop()
    if created: subprocess.run(compose+['dropdb','-U','macstate','--if-exists','--force',database],check=True,capture_output=True)
