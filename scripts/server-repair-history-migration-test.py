#!/usr/bin/env python3
"""Verify repair-history migration and restart against a disposable database."""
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
        assert sql("SELECT count(*) FROM information_schema.tables WHERE table_name='repair_history';")=='0'
        sql("UPDATE posture_policy SET require_filevault=true, minimum_macos_version='15.4';")
        device=str(uuid.uuid4());receipt=str(uuid.uuid4());batch=str(uuid.uuid4())
        saved={'protocolVersion':1,'repaired':False,'events':[{'time':'2020-01-01T00:00:00Z','trigger':'timer',
                 'outcome':'repaired','details':['legacy repair']}]}
        sql("INSERT INTO devices(id,name,platform_version,token_hash,enrolled_at,latest_report) VALUES ('"+device+"','Migration Mac','macOS','"+('a'*64)+"',NOW(),'"+json.dumps(saved)+"');")
        sql("INSERT INTO check_in_receipts(id,device_id,batch_id,received_at) VALUES ('"+receipt+"','"+device+"','"+batch+"',NOW());")
        if sys.argv[3:]==['--partial']:
            # Simulate interruption after table creation, before index,
            # backfill, or migration bookkeeping.
            sql("""CREATE TABLE repair_history (
                sequence BIGSERIAL PRIMARY KEY, device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
                event_key VARCHAR(80) NOT NULL, event_time TIMESTAMPTZ NOT NULL,
                received_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), is_imported BOOLEAN NOT NULL DEFAULT FALSE,
                outcome TEXT NOT NULL CHECK (outcome IN ('repaired','error')),
                event_json TEXT CHECK (event_json IS NULL OR octet_length(event_json)<=16384),
                UNIQUE(device_id,event_key))""")
        stop();start(new,log)
        assert sql("SELECT count(*) FROM information_schema.tables WHERE table_name='repair_history';")=='1'
        assert sql("SELECT count(*) FROM pg_indexes WHERE indexname='repair_history_device_sequence_idx';")=='1'
        assert sql("SELECT require_filevault AND minimum_macos_version='15.4' FROM posture_policy;")=='t'
        assert sql("SELECT count(*) FROM check_in_receipts WHERE id='"+receipt+"' AND device_id='"+device+"';")=='1'
        assert sql("SELECT count(*) FROM repair_history WHERE device_id='"+device+"' AND is_imported AND event_json LIKE '%legacy repair%';")=='1'
        stop();start(new,log)
        assert sql("SELECT count(*) FROM repair_history WHERE device_id='"+device+"';")=='1'
        stop();start(old,log)
        assert sql("SELECT count(*) FROM repair_history WHERE device_id='"+device+"';")=='1'
        assert sql("SELECT require_filevault AND minimum_macos_version='15.4' FROM posture_policy;")=='t'
        assert sql("SELECT count(*) FROM check_in_receipts WHERE id='"+receipt+"' AND device_id='"+device+"';")=='1'
        print('PASS: repair-history migration retained policy and receipts, imported the saved legacy event, survived restart, and allowed old-server restart')
finally:
    stop()
    if created: subprocess.run(compose+['dropdb','-U','macstate','--if-exists','--force',database],check=True,capture_output=True)
