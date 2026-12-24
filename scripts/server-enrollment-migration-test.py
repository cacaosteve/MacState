#!/usr/bin/env python3
"""Test the enrollment upgrade against a disposable PostgreSQL database."""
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

root = Path(__file__).resolve().parent.parent
old, new = (Path(arg).resolve(strict=True) for arg in sys.argv[1:3])
config = json.loads((root / '.local/runtime.json').read_text())
compose = ['docker', 'compose', '--env-file', str(root / '.local/postgres.env'),
           '-f', str(root / 'Server/compose.yaml'), 'exec', '-T', 'postgres']
database = 'macstate_test_' + uuid.uuid4().hex
created = False
process = None
with socket.socket() as sock:
    sock.bind(('127.0.0.1', 0)); port = sock.getsockname()[1]
origin = f'http://127.0.0.1:{port}'
url = urllib.parse.urlsplit(config['DATABASE_URL'])
environment = dict(os.environ, **config)
environment.update(DATABASE_URL=urllib.parse.urlunsplit((url.scheme, url.netloc, '/' + database, url.query, '')),
                   PUBLIC_ORIGIN=origin, BIND_HOST='127.0.0.1', PORT=str(port),
                   ADMIN_EMAIL='test@macstate.invalid', ADMIN_PASSWORD=secrets.token_urlsafe(24))

def sql(statement):
    return subprocess.run(compose + ['psql','-U','macstate','-d',database,'-tA','-v','ON_ERROR_STOP=1'],
                          input=statement, text=True, capture_output=True, check=True).stdout.strip()

def stop():
    global process
    if process is not None:
        process.terminate()
        try: process.wait(timeout=10)
        except subprocess.TimeoutExpired: process.kill(); process.wait()
        process = None

def start(binary, log):
    global process
    process = subprocess.Popen([str(binary)], env=environment, stdout=log, stderr=log)
    for _ in range(120):
        if process.poll() is not None: raise RuntimeError('Temporary server exited during migration')
        try:
            with urllib.request.urlopen(origin + '/health', timeout=1) as response:
                if response.read() == b'macstate-control-plane': return
        except OSError: time.sleep(.25)
    raise RuntimeError('Temporary migration server did not become healthy')

try:
    subprocess.run(compose + ['createdb','-U','macstate',database], check=True, capture_output=True); created=True
    with tempfile.TemporaryFile() as log:
        start(old, log)
        assert sql("SELECT count(*) FROM information_schema.columns WHERE table_name='enrollment_tokens' AND column_name='device_id';")=='0'
        marker=str(uuid.uuid4()); token_hash='a'*64
        sql("INSERT INTO enrollment_tokens(id,label,token_hash,expires_at) VALUES ('"+marker+"','migration marker','"+token_hash+"',NOW()+INTERVAL '1 hour');")
        stop(); start(new, log)
        assert sql("SELECT count(*) FROM information_schema.columns WHERE table_name='enrollment_tokens' AND column_name='device_id';")=='1'
        assert sql("SELECT label || ':' || (device_id IS NULL)::text FROM enrollment_tokens WHERE id='"+marker+"';")=='migration marker:true'
        print('PASS: existing enrollment rows survive the retryable-enrollment migration')
finally:
    stop()
    if created: subprocess.run(compose + ['dropdb','-U','macstate','--if-exists','--force',database],check=True,capture_output=True)
