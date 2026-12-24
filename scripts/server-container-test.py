#!/usr/bin/env python3
"""Test the Linux server image against a disposable database and Mac agent.

Uses a private Docker network and publishes only a loopback test port. It never
changes the configured development server or its database.
"""
import importlib.util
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
sys.path.insert(0, str(root / 'scripts'))
image = sys.argv[1] if len(sys.argv) > 1 else 'macstate-server:local-validation'
config = json.loads((root / '.local/runtime.json').read_text())
compose = ['docker', 'compose', '--env-file', str(root / '.local/postgres.env'),
           '-f', str(root / 'Server/compose.yaml'), 'exec', '-T', 'postgres']
run_id = uuid.uuid4().hex
database = 'macstate_test_' + run_id
network = 'macstate-test-' + run_id
container = 'macstate-test-' + run_id
with socket.socket() as sock:
    sock.bind(('127.0.0.1', 0)); port = sock.getsockname()[1]
origin = f'http://127.0.0.1:{port}'
url = urllib.parse.urlsplit(config['DATABASE_URL'])
auth = url.netloc.rsplit('@', 1)[0]
container_url = urllib.parse.urlunsplit((url.scheme, auth + '@host.docker.internal:' + str(url.port),
                                       '/' + database, url.query, ''))
test_config = dict(DATABASE_URL=container_url, PUBLIC_ORIGIN=origin, BIND_HOST='0.0.0.0', PORT='8080',
                   ADMIN_EMAIL='test@macstate.invalid', ADMIN_PASSWORD=secrets.token_urlsafe(24))
if any(any(character in value for character in '\r\n\0') for value in test_config.values()):
    raise RuntimeError('Container test configuration contains invalid characters')
created_db = created_network = started = False
try:
    subprocess.run(compose + ['createdb', '-U', 'macstate', database], check=True)
    created_db = True
    subprocess.run(['docker', 'network', 'create', network], check=True, stdout=subprocess.DEVNULL)
    created_network = True
    with tempfile.TemporaryDirectory(prefix='macstate-container-test-') as directory:
        env_file = Path(directory) / 'server.env'
        env_file.write_text(''.join(f'{key}={value}\n' for key,value in test_config.items()))
        os.chmod(env_file, 0o600)
        subprocess.run(['docker', 'run', '--detach', '--rm', '--name', container, '--network', network,
                        '--read-only', '--tmpfs', '/tmp:rw,nosuid,nodev,noexec,size=16m',
                        '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
                        '--pids-limit', '256', '--memory', '768m', '--cpus', '2',
                        '-p', f'127.0.0.1:{port}:8080', '--env-file', str(env_file), image],
                       check=True, stdout=subprocess.DEVNULL)
        started = True
        user = subprocess.check_output(['docker','inspect','--format','{{.Config.User}}',container], text=True).strip()
        if user != '10001:10001': raise RuntimeError('Test container did not run as the expected non-root user')
        for _ in range(120):
            try:
                with urllib.request.urlopen(origin + '/health', timeout=2) as response:
                    if response.read() == b'macstate-control-plane': break
            except OSError:
                time.sleep(.25)
        else: raise RuntimeError('Container server did not become healthy')
        spec = importlib.util.spec_from_file_location('macstate_integration', root / 'scripts/server-integration.py')
        integration = importlib.util.module_from_spec(spec); spec.loader.exec_module(integration)
        integration.BASE, integration.RUNTIME = origin, test_config
        def sql(statement):
            result = subprocess.run(compose + ['psql','-U','macstate','-d',database,'-tA','-v','ON_ERROR_STOP=1'],
                                    input=statement, text=True, capture_output=True, check=True)
            return result.stdout.strip()
        integration.sql = sql
        integration.main()
        def hold_admin_lock():
            process = subprocess.Popen(compose + ['psql','-U','macstate','-d',database,'-qAt','-v','ON_ERROR_STOP=1'],
                                       stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)
            process.stdin.write("BEGIN; SELECT id FROM administrators FOR UPDATE; SELECT 'LOCK_READY';\n")
            process.stdin.flush()
            while True:
                line = process.stdout.readline()
                if not line:
                    process.kill(); process.wait()
                    raise RuntimeError('Could not acquire test administrator lock')
                if line.strip() == 'LOCK_READY': return process
        def run_password_reset(email, password):
            return subprocess.run(['docker','exec','-i',container,'/app/MacStateServer','reset-admin-password'],
                                  input=json.dumps({'email':email,'newPassword':password}), text=True,
                                  capture_output=True, timeout=30)
        integration.hold_admin_lock = hold_admin_lock
        integration.run_password_reset = run_password_reset
        # The constrained container may queue a second request in its database
        # pool before it opens another PostgreSQL connection. The macOS test
        # separately requires two observable row-lock waiters.
        integration.expect_multiple_db_waiters = False
        password_spec = importlib.util.spec_from_file_location('macstate_password_tests',root/'scripts/server-password-tests.py')
        password_tests = importlib.util.module_from_spec(password_spec); password_spec.loader.exec_module(password_tests)
        password_tests.run(integration)
        print('PASS: Linux container ran non-root with a read-only filesystem and passed the full Mac agent integration')
finally:
    already_failed = sys.exc_info()[0] is not None
    cleanup_failures = []
    def cleanup(label, command):
        try: subprocess.run(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
        except (OSError, subprocess.SubprocessError): cleanup_failures.append(label)
    if started: cleanup('container '+container, ['docker','stop','--time','10',container])
    if created_network: cleanup('network '+network, ['docker','network','rm',network])
    if created_db: cleanup('database '+database, compose + ['dropdb','-U','macstate','--if-exists','--force',database])
    if cleanup_failures:
        print('Manual cleanup required for: '+', '.join(cleanup_failures), file=sys.stderr)
        if not already_failed: raise RuntimeError('Container test cleanup failed')
