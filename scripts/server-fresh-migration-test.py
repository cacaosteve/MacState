#!/usr/bin/env python3
"""Verify fresh PostgreSQL migrations in an isolated throwaway database."""
import json, os, pathlib, socket, subprocess, tempfile, time, urllib.parse, urllib.request, uuid
from server_build_path import executable_path

root = pathlib.Path(__file__).resolve().parent.parent
config = json.loads((root / '.local/runtime.json').read_text())
compose = ['docker', 'compose', '--env-file', str(root / '.local/postgres.env'),
           '-f', str(root / 'Server/compose.yaml'), 'exec', '-T', 'postgres']
name = 'macstate_test_' + uuid.uuid4().hex
created = False
process = None
try:
    subprocess.run(compose + ['createdb', '-U', 'macstate', name], check=True, capture_output=True)
    created = True
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
    url = urllib.parse.urlsplit(config['DATABASE_URL'])
    environment = dict(os.environ, **config)
    environment.update(DATABASE_URL=urllib.parse.urlunsplit((url.scheme, url.netloc, '/' + name, url.query, '')),
                       PUBLIC_ORIGIN=f'http://127.0.0.1:{port}', BIND_HOST='127.0.0.1', PORT=str(port))
    with tempfile.TemporaryFile() as log:
        process = subprocess.Popen([str(executable_path())], env=environment,
                                   stdout=log, stderr=log)
        for _ in range(100):
            if process.poll() is not None:
                raise RuntimeError('Fresh server exited during migration')
            try:
                with urllib.request.urlopen(f'http://127.0.0.1:{port}/health', timeout=1) as response:
                    if response.read() == b'macstate-control-plane':
                        break
            except (OSError, urllib.error.URLError):
                time.sleep(0.1)
        else:
            raise RuntimeError('Fresh server did not become healthy')
        result = subprocess.run(compose + ['psql', '-U', 'macstate', '-d', name, '-tA', '-v', 'ON_ERROR_STOP=1',
            '-c', "SELECT require_filevault, require_firewall, minimum_macos_version IS NULL FROM posture_policy;"],
            check=True, capture_output=True, text=True)
        assert result.stdout.strip() == 'f|f|t', 'Unexpected fresh policy defaults'
        groups = subprocess.run(compose + ['psql', '-U', 'macstate', '-d', name, '-tA', '-v', 'ON_ERROR_STOP=1',
            '-c', "SELECT to_regclass('posture_policy_groups') IS NOT NULL, to_regclass('policy_group_history') IS NOT NULL, "
                 "EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='devices' AND column_name='policy_group_id'), "
                 "EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid='devices'::regclass AND confrelid='posture_policy_groups'::regclass AND confdeltype='n');"],
            check=True, capture_output=True, text=True)
        assert groups.stdout.strip() == 't|t|t|t', 'Policy group schema or ON DELETE SET NULL foreign key is missing'
        print('PASS: fresh migrations create fleet policy, posture groups, bounded audit history, and nullable device assignments')
finally:
    if process is not None:
        process.terminate()
        try: process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill(); process.wait()
    if created:
        subprocess.run(compose + ['dropdb', '-U', 'macstate', '--if-exists', name], check=True, capture_output=True)
