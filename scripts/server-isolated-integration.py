#!/usr/bin/env python3
"""Run HTTP/agent integration against a temporary server and Postgres database.

Build the server first and pass its executable path. The temporary database is
created in the local development Compose container and dropped at the end.
"""
import importlib.util
import csv
import concurrent.futures
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
import re
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
import uuid

root = Path(__file__).resolve().parent.parent
# The integration's real-agent scenarios invoke scripts/build.sh. Keep those
# temporary products off the checkout path, which can stall launchd and dsymutil
# on privacy-managed or file-provider-backed folders.
os.environ.setdefault('MACSTATE_SCRATCH_PATH', str(Path.home() / 'Library/Caches/MacStateLab/build'))
sys.path.insert(0, str(root / 'scripts'))
server = Path(sys.argv[1]).resolve(strict=True)
config = json.loads((root / '.local/runtime.json').read_text())
compose = ['docker', 'compose', '--env-file', str(root / '.local/postgres.env'),
           '-f', str(root / 'Server/compose.yaml'), 'exec', '-T', 'postgres']
database = 'macstate_test_' + uuid.uuid4().hex
with socket.socket() as sock:
    sock.bind(('127.0.0.1', 0))
    port = sock.getsockname()[1]
origin = f'http://127.0.0.1:{port}'
url = urllib.parse.urlsplit(config['DATABASE_URL'])
config.update(DATABASE_URL=urllib.parse.urlunsplit((url.scheme, url.netloc, '/' + database, url.query, '')),
              PUBLIC_ORIGIN=origin, BIND_HOST='127.0.0.1', PORT=str(port),
              ADMIN_EMAIL='test@macstate.invalid', ADMIN_PASSWORD=secrets.token_urlsafe(24))
alert_receiver = None
alert_receiver_thread = None
alert_secret = None
alert_secret_path = None
alert_events = []
alert_lock = threading.Lock()
if '--alert-webhook-only' in sys.argv[2:]:
    alert_secret = secrets.token_hex(32)
    secret_fd, alert_secret_path = tempfile.mkstemp(prefix='macstate-alert-webhook-secret-')
    os.write(secret_fd, alert_secret.encode()); os.close(secret_fd)
    os.chmod(alert_secret_path, 0o600)
    class AlertReceiver(BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers.get('Content-Length', '0')))
            timestamp = self.headers.get('X-MacState-Timestamp', '')
            supplied = self.headers.get('X-MacState-Signature', '')
            expected = 'sha256=' + hmac.new(alert_secret.encode(), timestamp.encode() + b'.' + body, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(supplied, expected):
                self.send_error(403); return
            with alert_lock:
                alert_events.append((self.headers.get('X-MacState-Event-ID'), self.headers.get('Idempotency-Key'), body))
                fail_once = len(alert_events) == 1
            self.send_response(500 if fail_once else 204)
            self.end_headers()
        def log_message(self, *_): pass
    alert_receiver = ThreadingHTTPServer(('127.0.0.1', 0), AlertReceiver)
    alert_receiver_thread = threading.Thread(target=alert_receiver.serve_forever, daemon=True)
    alert_receiver_thread.start()
    config.update(ALERT_WEBHOOK_URL=f'http://127.0.0.1:{alert_receiver.server_port}/events',
                  ALERT_WEBHOOK_SECRET_FILE=alert_secret_path, ALERT_WEBHOOK_ALLOW_LOOPBACK_HTTP='1',
                  ALERT_WEBHOOK_POLL_SECONDS='1', VAPOR_ENV='testing')
proc = None
created = False
with tempfile.TemporaryFile() as log:
    try:
        subprocess.run(compose + ['createdb', '-U', 'macstate', database], check=True)
        created = True
        proc = subprocess.Popen([str(server)], env=dict(os.environ, **config), stdout=log, stderr=log)
        for _ in range(120):
            if proc.poll() is not None:
                raise RuntimeError('Temporary server exited during startup')
            try:
                with urllib.request.urlopen(origin + '/health', timeout=1) as response:
                    if response.read() == b'macstate-control-plane': break
            except OSError:
                time.sleep(.25)
        else:
            raise RuntimeError('Temporary server did not become healthy')
        spec = importlib.util.spec_from_file_location('macstate_integration', root / 'scripts/server-integration.py')
        integration = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(integration)
        integration.BASE, integration.RUNTIME = origin, config
        def sql(statement):
            result = subprocess.run(compose + ['psql', '-U', 'macstate', '-d', database, '-tA', '-v', 'ON_ERROR_STOP=1'],
                                    input=statement, text=True, capture_output=True, check=True)
            return result.stdout.strip()
        sql('ALTER TABLE posture_policy RENAME TO posture_policy_health_fixture;')
        try:
            with urllib.request.urlopen(origin+'/health',timeout=3):
                raise AssertionError('Readiness reported healthy while the required policy table was unavailable')
        except urllib.error.HTTPError as error:
            assert error.code==503, 'Database readiness failure should return 503'
        finally:
            sql('ALTER TABLE posture_policy_health_fixture RENAME TO posture_policy;')
        with urllib.request.urlopen(origin+'/health',timeout=3) as response:
            assert response.status==200 and response.read()==b'macstate-control-plane'
        print('PASS: readiness returns 503 when required database state is unavailable and recovers afterward')
        integration.sql = sql
        def run_password_reset(email, password):
            payload=json.dumps({'email':email,'newPassword':password})
            return subprocess.run([str(server),'reset-admin-password'], input=payload, text=True,
                                  capture_output=True, env=dict(os.environ, **config), timeout=30)
        integration.run_password_reset = run_password_reset
        def run_local_recovery(email, password):
            recovery_spec = importlib.util.spec_from_file_location('macstate_recovery', root / 'scripts/reset-admin-password.py')
            recovery = importlib.util.module_from_spec(recovery_spec)
            recovery_spec.loader.exec_module(recovery)
            with tempfile.TemporaryDirectory(prefix='macstate-recovery-test-') as directory:
                fixture = Path(directory); local = fixture / '.local'; local.mkdir(mode=0o700)
                runtime = local / 'runtime.json'
                runtime.write_text(json.dumps({'DATABASE_URL':config['DATABASE_URL'], 'ADMIN_EMAIL':email}))
                os.chmod(runtime, 0o600)
                postgres = local / 'postgres.env'
                postgres.write_text('MACSTATE_DB_PORT='+str(urllib.parse.urlsplit(config['DATABASE_URL']).port)+'\n')
                os.chmod(postgres, 0o600)
                executable = fixture / 'MacStateServer'; shutil.copyfile(server, executable); os.chmod(executable, 0o700)
                prepared = recovery.prepare(fixture, fixture, lambda: config['DATABASE_URL'])
                recovery.recover(prepared, password, password)
        integration.run_local_recovery = run_local_recovery
        def hold_admin_lock():
            process = subprocess.Popen(compose + ['psql', '-U', 'macstate', '-d', database, '-qAt', '-v', 'ON_ERROR_STOP=1'],
                                       stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)
            process.stdin.write("BEGIN; SELECT id FROM administrators FOR UPDATE; SELECT 'LOCK_READY';\n")
            process.stdin.flush()
            while True:
                line = process.stdout.readline()
                if not line:
                    process.kill(); process.wait()
                    raise RuntimeError('Could not acquire test administrator lock')
                if line.strip() == 'LOCK_READY': return process
        integration.hold_admin_lock = hold_admin_lock
        if '--alert-webhook-only' in sys.argv[2:]:
            for _ in range(60):
                if sql('SELECT count(*) FROM alert_notification_cursor;') == '1': break
                time.sleep(.1)
            else: raise RuntimeError('Alert monitor did not establish its initial baseline')
            device_id = str(uuid.uuid4())
            sql("INSERT INTO devices(id,name,platform_version,token_hash,enrolled_at) VALUES ('"+device_id+"','Webhook fixture','macOS','"+integration.digest('webhook-device-token')+"',NOW());")
            for _ in range(60):
                with alert_lock: received = list(alert_events)
                if received: break
                time.sleep(.1)
            assert received, 'Alert webhook did not send the changed fleet state'
            for _ in range(60):
                if sql('SELECT count(*) FROM alert_notification_outbox WHERE last_error IS NOT NULL;') == '1': break
                time.sleep(.1)
            assert sql('SELECT count(*) FROM alert_notification_outbox WHERE last_error IS NOT NULL;') == '1'
            web = integration.Web(); _, login, _ = web.request('/login')
            assert web.request('/login', {'email':config['ADMIN_EMAIL'],'password':config['ADMIN_PASSWORD'],
                'csrf':integration.field(login)}, {'Origin':origin}, form=True)[0] == 303
            status, failed_page, _ = web.request('/alerts')
            assert status == 200 and 'Latest delivery issue: Receiver returned HTTP 500. The event will retry.' in failed_page
            for _ in range(160):
                with alert_lock: received = list(alert_events)
                if len(received) >= 2: break
                time.sleep(.1)
            else: raise RuntimeError('Alert webhook did not retry after an HTTP 500 response')
            first_id, first_key, first_body = received[0]
            second_id, second_key, second_body = received[1]
            assert first_id == first_key == second_id == second_key
            assert first_body == second_body, 'Retry must reuse event ID and exact payload: ' + repr((first_body, second_body))
            payload = json.loads(first_body)
            assert payload['event'] == 'fleet.alerts.changed' and payload['affectedDevices'] == 1
            assert 'Webhook fixture' not in first_body.decode() and integration.digest('webhook-device-token') not in first_body.decode()
            for _ in range(60):
                if sql("SELECT attempt_count>=2 AND delivered_at IS NOT NULL AND last_error IS NULL FROM alert_notification_outbox WHERE event_id='"+first_id+"';") == 't': break
                time.sleep(.1)
            else: raise AssertionError('Webhook retry was received but its successful state was not committed')
            sql("DELETE FROM devices WHERE id='"+device_id+"';")
            for _ in range(60):
                with alert_lock: received = list(alert_events)
                if len(received) >= 3: break
                time.sleep(.1)
            assert len(received) >= 3 and json.loads(received[2][2])['affectedDevices'] == 0
            for _ in range(60):
                status, page, _ = web.request('/alerts')
                if status == 200 and 'Server webhook is enabled' in page and '0 event(s) pending' in page: break
                time.sleep(.1)
            else: raise AssertionError('Resolved alert webhook event did not finish delivery')
            status, history, _ = web.request('/alerts/history')
            assert status == 200 and 'No alerts remain' in history and '2 attempt(s)' in history
            assert 'Webhook fixture' not in history and 'Alert delivery history' in history
            csrf = integration.field(page)
            assert 'Send test event' in page
            assert web.request('/alerts/webhook/test', {'csrf':'wrong'}, {'Origin':origin}, form=True)[0] == 403
            assert sql('SELECT count(*) FROM alert_notification_outbox;') == '2'
            status, _, headers = web.request('/alerts/webhook/test', {'csrf':csrf}, {'Origin':origin}, form=True)
            assert status == 303 and headers.get('Location') == '/alerts/history'
            for _ in range(60):
                with alert_lock: received = list(alert_events)
                if len(received) >= 4: break
                time.sleep(.1)
            assert len(received) >= 4, 'Queued webhook test event was not delivered'
            test_id, test_key, test_body = received[3]
            test_payload = json.loads(test_body)
            assert test_id == test_key == test_payload['eventID']
            assert test_payload['event'] == 'fleet.alerts.test' and test_payload['test'] is True
            assert test_payload['affectedDevices'] == 0
            assert sql("SELECT is_test AND delivered_at IS NOT NULL FROM alert_notification_outbox WHERE event_id='"+test_id+"';") == 't'
            status, history, _ = web.request('/alerts/history')
            assert status == 200 and 'Webhook test event' in history and test_id.lower() in history
            expired_id = str(uuid.uuid4())
            sql("INSERT INTO alert_notification_outbox (event_id,fingerprint,affected_count,created_at,attempt_count,delivered_at,is_test) VALUES ('" +
                expired_id + "','" + 'a' * 64 + "',0,NOW()-INTERVAL '31 days',1,NOW()-INTERVAL '31 days',true);")
            for _ in range(60):
                if sql("SELECT count(*) FROM alert_notification_outbox WHERE event_id='" + expired_id + "';") == '0': break
                time.sleep(.1)
            else: raise AssertionError('Old delivered webhook history was not pruned without a fleet alert change')
            print('PASS: server alert webhook establishes a silent baseline, signs transition and admin-requested test payloads, retries the same event after HTTP 500, enforces CSRF, exposes delivery status/history, and reports resolution')
            print('PASS: delivered webhook history expires after 30 days even when the fleet alert fingerprint is unchanged')
        if '--device-rename-only' in sys.argv[2:]:
            device_id = str(uuid.uuid4())
            enrollment_secret = secrets.token_hex(32)
            sql("INSERT INTO devices (id,name,platform_version,token_hash,enrolled_at) VALUES ('" +
                device_id + "','Original Mac','macOS','" + integration.digest(enrollment_secret) + "',NOW());")
            anonymous = integration.Web()
            assert anonymous.request('/devices/' + device_id + '/name', {'csrf':'x','name':'Nope'},
                                     {'Origin':origin}, form=True)[0] == 401
            web = integration.Web(); _, login, _ = web.request('/login')
            assert web.request('/login', dict(email=config['ADMIN_EMAIL'], password=config['ADMIN_PASSWORD'],
                                               csrf=integration.field(login)), {'Origin':origin}, form=True)[0] == 303
            status, detail, _ = web.request('/devices/' + device_id)
            assert status == 200 and 'name="name" value="Original Mac"' in detail
            csrf = integration.field(detail)
            assert web.request('/devices/' + device_id + '/name', {'csrf':'wrong','name':'Changed'},
                               {'Origin':origin}, form=True)[0] == 403
            for invalid in ('', 'x' * 81, 'bad\nname'):
                assert web.request('/devices/' + device_id + '/name', {'csrf':csrf,'name':invalid},
                                   {'Origin':origin}, form=True)[0] == 400
            assert sql("SELECT name='Original Mac' FROM devices WHERE id='" + device_id + "';") == 't'
            assert sql("SELECT count(*) FROM device_name_history WHERE device_id='" + device_id + "';") == '0'
            new_name = 'Renamed <Mac> & Team'
            assert web.request('/devices/' + device_id + '/name', {'csrf':csrf,'name':'  '+new_name+'  '},
                               {'Origin':origin}, form=True)[0] == 303
            assert sql("SELECT name='" + new_name.replace("'", "''") + "' AND token_hash='" +
                       integration.digest(enrollment_secret) + "' FROM devices WHERE id='" + device_id + "';") == 't'
            assert sql("SELECT previous_name='Original Mac' AND current_name='" + new_name.replace("'", "''") +
                       "' AND administrator_id=(SELECT id FROM administrators LIMIT 1) FROM device_name_history WHERE device_id='" + device_id + "';") == 't'
            assert web.request('/devices/' + device_id + '/name', {'csrf':csrf,'name':new_name},
                               {'Origin':origin}, form=True)[0] == 303
            assert sql("SELECT count(*) FROM device_name_history WHERE device_id='" + device_id + "';") == '1'
            sql("CREATE FUNCTION reject_device_name_history() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected'; END $$; CREATE TRIGGER reject_device_name_history BEFORE INSERT ON device_name_history FOR EACH ROW EXECUTE FUNCTION reject_device_name_history();")
            assert web.request('/devices/' + device_id + '/name', {'csrf':csrf,'name':'Blocked rename'},
                               {'Origin':origin}, form=True)[0] == 500
            assert sql("SELECT name='" + new_name.replace("'", "''") + "' FROM devices WHERE id='" + device_id + "';") == 't'
            assert sql("SELECT count(*) FROM device_name_history WHERE device_id='" + device_id + "';") == '1'
            sql("DROP TRIGGER reject_device_name_history ON device_name_history; DROP FUNCTION reject_device_name_history();")
            sql("INSERT INTO device_name_history(device_id,administrator_id,previous_name,current_name) SELECT '" + device_id + "',(SELECT id FROM administrators LIMIT 1),'prior '||i,'next '||i FROM generate_series(1,101) AS i;")
            final_name = 'Final <name>'
            assert web.request('/devices/' + device_id + '/name', {'csrf':csrf,'name':final_name},
                               {'Origin':origin}, form=True)[0] == 303
            assert sql("SELECT count(*) FROM device_name_history WHERE device_id='" + device_id + "';") == '100'
            status, detail, _ = web.request('/devices/' + device_id)
            assert status == 200 and 'value="Final &lt;name&gt;"' in detail
            assert 'Name changes' in detail and 'Final &lt;name&gt;' in detail
            status, dashboard, _ = web.request('/?q=' + urllib.parse.quote(final_name))
            assert status == 200 and 'Final &lt;name&gt;' in dashboard
            sql("DELETE FROM devices WHERE id='" + device_id + "';")
            print('PASS: device renames are authenticated, validated, escaped, attributed, bounded, and atomic with their audit history')
            print('PASS: no-op renames add no history, audit failures roll back the rename, and device credentials remain unchanged')
        if '--administrator-invites-only' in sys.argv[2:]:
            admin = integration.Web(); _, login, _ = admin.request('/login')
            assert admin.request('/login', dict(email=config['ADMIN_EMAIL'], password=config['ADMIN_PASSWORD'],
                                                csrf=integration.field(login)), {'Origin':origin}, form=True)[0] == 303
            anon = integration.Web()
            assert anon.request('/administrators')[0] == 303
            _, account, _ = admin.request('/administrators')
            csrf = integration.field(account)
            assert admin.request('/administrators/invites', {'csrf':'wrong','email':'next@example.test'},
                                 {'Origin':origin}, form=True)[0] == 403
            for bad_email in ('nope', 'a@localhost', 'a b@example.test', 'x'*250+'@example.test'):
                assert admin.request('/administrators/invites', {'csrf':csrf,'email':bad_email},
                                     {'Origin':origin}, form=True)[0] == 400
            assert admin.request('/administrators/invites', {'csrf':csrf,'email':config['ADMIN_EMAIL']},
                                 {'Origin':origin}, form=True)[0] == 409
            email = 'Second.Admin+MacState@example.test'
            status, created, _ = admin.request('/administrators/invites', {'csrf':csrf,'email':email},
                                                {'Origin':origin}, form=True)
            assert status == 200 and email.lower() in created
            invite_token = re.search(r'<code class="secret">([a-f0-9]{64})</code>', created).group(1)
            assert sql("SELECT count(*) FROM administrator_invites WHERE email='"+email.lower()+"' AND token_hash='"+integration.digest(invite_token)+"';") == '1'
            assert admin.request('/administrators/invites', {'csrf':csrf,'email':email},
                                 {'Origin':origin}, form=True)[0] == 409
            status, management, _ = admin.request('/administrators')
            assert status == 200 and email.lower() in management and invite_token not in management

            recipient = integration.Web(); _, accept_page, _ = recipient.request('/invite')
            accept_csrf = integration.field(accept_page)
            wrong_origin = recipient.request('/invite', {'csrf':accept_csrf,'token':invite_token,
                'password':'A-valid-Password-123','confirmPassword':'A-valid-Password-123'}, {'Origin':'https://attacker.test'}, form=True)[0]
            assert wrong_origin == 403
            assert recipient.request('/invite', {'csrf':'wrong','token':invite_token,'password':'A-valid-Password-123',
                'confirmPassword':'A-valid-Password-123'}, {'Origin':origin}, form=True)[0] == 403
            assert recipient.request('/invite', {'csrf':accept_csrf,'token':invite_token,'password':'too-short',
                'confirmPassword':'too-short'}, {'Origin':origin}, form=True)[0] == 400
            password = 'A-valid-Password-123'
            assert recipient.request('/invite', {'csrf':accept_csrf,'token':invite_token,'password':password,
                'confirmPassword':password}, {'Origin':origin}, form=True)[0] == 303
            assert sql("SELECT count(*) FROM administrators WHERE email='"+email.lower()+"';") == '1'
            assert sql("SELECT consumed_at IS NOT NULL FROM administrator_invites WHERE email='"+email.lower()+"';") == 't'
            replay_csrf = integration.field(recipient.request('/invite')[1])
            assert recipient.request('/invite', {'csrf':replay_csrf,'token':invite_token,'password':password,
                'confirmPassword':password}, {'Origin':origin}, form=True)[0] == 401
            second = integration.Web(); _, second_login, _ = second.request('/login')
            assert second.request('/login', {'email':email.lower(),'password':password,'csrf':integration.field(second_login)},
                                  {'Origin':origin}, form=True)[0] == 303
            assert second.request('/administrators')[0] == 200

            race_email = 'race@example.test'
            _, race_created, _ = admin.request('/administrators/invites', {'csrf':csrf,'email':race_email},
                                                {'Origin':origin}, form=True)
            race_token = re.search(r'<code class="secret">([a-f0-9]{64})</code>', race_created).group(1)
            clients = [integration.Web(), integration.Web()]
            race_csrf = [integration.field(client.request('/invite')[1]) for client in clients]
            race_passwords = ['Concurrent-Password-123-A', 'Concurrent-Password-123-B']
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                results = list(pool.map(lambda args: args[0].request('/invite',
                    {'csrf':args[1],'token':race_token,'password':args[2],'confirmPassword':args[2]},
                    {'Origin':origin}, form=True)[0], zip(clients, race_csrf, race_passwords)))
            assert sorted(results) == [303, 401]
            assert sql("SELECT count(*) FROM administrators WHERE email='"+race_email+"';") == '1'

            revoke_email = 'revoke@example.test'
            _, revoke_created, _ = admin.request('/administrators/invites', {'csrf':csrf,'email':revoke_email},
                                                  {'Origin':origin}, form=True)
            revoke_token = re.search(r'<code class="secret">([a-f0-9]{64})</code>', revoke_created).group(1)
            status, management, _ = admin.request('/administrators')
            invite_id = re.search(r'action="/administrators/invites/([0-9A-Fa-f-]{36})/revoke"', management).group(1)
            assert admin.request('/administrators/invites/'+invite_id+'/revoke', {'csrf':'wrong'},
                                 {'Origin':origin}, form=True)[0] == 403
            assert admin.request('/administrators/invites/'+invite_id+'/revoke', {'csrf':csrf},
                                 {'Origin':origin}, form=True)[0] == 303
            revoke_client = integration.Web(); revoke_csrf = integration.field(revoke_client.request('/invite')[1])
            assert revoke_client.request('/invite', {'csrf':revoke_csrf,'token':revoke_token,
                'password':password,'confirmPassword':password}, {'Origin':origin}, form=True)[0] == 401
            print('PASS: one-time administrator invites are out-of-band, hash-only, origin/CSRF protected, expiring, revocable, and single-use')
            print('PASS: accepted teammates set their own password, can sign in, and concurrent acceptance creates only one account')
        if '--administrator-access-only' in sys.argv[2:]:
            owner = integration.Web(); _, login, _ = owner.request('/login')
            assert owner.request('/login', {'email':config['ADMIN_EMAIL'],'password':config['ADMIN_PASSWORD'],
                'csrf':integration.field(login)}, {'Origin':origin}, form=True)[0] == 303
            owner_csrf = integration.field(owner.request('/administrators')[1])
            email = 'access-test@example.test'; password = 'Access-Test-Password-123'
            assert owner.request('/administrators/invites', {'csrf':owner_csrf,'email':'bad-role@example.test',
                'role':'superuser'}, {'Origin':origin}, form=True)[0] == 400
            _, created, _ = owner.request('/administrators/invites', {'csrf':owner_csrf,'email':email},
                                           {'Origin':origin}, form=True)
            token = re.search(r'<code class="secret">([a-f0-9]{64})</code>', created).group(1)
            teammate = integration.Web(); accept_csrf = integration.field(teammate.request('/invite')[1])
            assert teammate.request('/invite', {'csrf':accept_csrf,'token':token,'password':password,
                'confirmPassword':password}, {'Origin':origin}, form=True)[0] == 303
            _, teammate_login, _ = teammate.request('/login')
            assert teammate.request('/login', {'email':email,'password':password,'csrf':integration.field(teammate_login)},
                                    {'Origin':origin}, form=True)[0] == 303
            owner_id = sql("SELECT id FROM administrators WHERE email='"+config['ADMIN_EMAIL'].lower()+"';")
            teammate_id = sql("SELECT id FROM administrators WHERE email='"+email+"';")
            _, owner_page, _ = owner.request('/administrators'); owner_csrf = integration.field(owner_page)
            _, teammate_page, _ = teammate.request('/administrators'); teammate_csrf = integration.field(teammate_page)
            assert '/administrators/'+owner_id+'/disable' not in owner_page
            assert owner.request('/administrators/'+teammate_id+'/disable', {'csrf':'bad'},
                                 {'Origin':origin}, form=True)[0] == 403
            assert owner.request('/administrators/'+owner_id+'/disable', {'csrf':owner_csrf},
                                 {'Origin':origin}, form=True)[0] == 400
            sql("CREATE FUNCTION reject_administrator_access_history() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected'; END $$; CREATE TRIGGER reject_administrator_access_history BEFORE INSERT ON administrator_access_history FOR EACH ROW EXECUTE FUNCTION reject_administrator_access_history();")
            assert owner.request('/administrators/'+teammate_id+'/disable', {'csrf':owner_csrf},
                                 {'Origin':origin}, form=True)[0] == 500
            assert sql("SELECT disabled_at IS NULL AND disabled_by IS NULL FROM administrators WHERE id='"+teammate_id+"';") == 't'
            assert sql("SELECT count(*) FROM admin_sessions WHERE admin_id='"+teammate_id+"';") == '1'
            assert sql('SELECT count(*) FROM administrator_access_history;') == '0'
            sql('DROP TRIGGER reject_administrator_access_history ON administrator_access_history; DROP FUNCTION reject_administrator_access_history();')
            # Race both valid administrators disabling the other. The global
            # transaction lock serializes the actions and locks out the loser.
            calls = [(owner, owner_csrf, teammate_id), (teammate, teammate_csrf, owner_id)]
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                outcomes = list(pool.map(lambda args: args[0].request('/administrators/'+args[2]+'/disable',
                    {'csrf':args[1]}, {'Origin':origin}, form=True)[0], calls))
            assert sorted(outcomes) == [303, 401]
            active_id = sql("SELECT id FROM administrators WHERE disabled_at IS NULL;")
            disabled_id = sql("SELECT id FROM administrators WHERE disabled_at IS NOT NULL;")
            assert active_id and disabled_id and active_id != disabled_id
            active_client = owner if active_id == owner_id else teammate
            disabled_client = teammate if disabled_id == teammate_id else owner
            assert disabled_client.request('/administrators')[0] == 303
            # Disabled credentials cannot make a new session either.
            disabled_email = email if disabled_id == teammate_id else config['ADMIN_EMAIL']
            disabled_password = password if disabled_id == teammate_id else config['ADMIN_PASSWORD']
            _, disabled_login, _ = disabled_client.request('/login')
            assert disabled_client.request('/login', {'email':disabled_email,'password':disabled_password,
                'csrf':integration.field(disabled_login)}, {'Origin':origin}, form=True)[0] == 401
            active_page = active_client.request('/administrators')[1]; active_csrf = integration.field(active_page)
            assert active_client.request('/administrators/'+disabled_id+'/enable', {'csrf':active_csrf},
                                         {'Origin':origin}, form=True)[0] == 303
            assert sql("SELECT disabled_at IS NULL AND disabled_by IS NULL FROM administrators WHERE id='"+disabled_id+"';") == 't'
            # Re-enabling is explicit; the previous browser session was removed.
            assert disabled_client.request('/administrators')[0] == 303
            _, disabled_login, _ = disabled_client.request('/login')
            assert disabled_client.request('/login', {'email':disabled_email,'password':disabled_password,
                'csrf':integration.field(disabled_login)}, {'Origin':origin}, form=True)[0] == 303
            active_page = active_client.request('/administrators')[1]; active_csrf = integration.field(active_page)
            assert active_client.request('/administrators/'+disabled_id+'/disable', {'csrf':active_csrf},
                                         {'Origin':origin}, form=True)[0] == 303
            assert sql("SELECT count(*) FROM admin_sessions WHERE admin_id='"+disabled_id+"';") == '0'
            assert disabled_client.request('/administrators')[0] == 303
            assert sql('SELECT count(*) FROM administrator_access_history;') == '3'
            history_page = active_client.request('/administrators')[1]
            assert 'Administrator access history' in history_page and ' re-enabled ' in history_page
            assert sql("SELECT count(*)=3 AND bool_and(action IN ('disabled','enabled')) FROM administrator_access_history;") == 't'
            viewer_email = 'read-only@example.test'; viewer_password = 'Read-Only-Password-123'
            active_csrf = integration.field(history_page)
            _, viewer_created, _ = active_client.request('/administrators/invites',
                {'csrf':active_csrf,'email':viewer_email,'role':'viewer'}, {'Origin':origin}, form=True)
            viewer_token = re.search(r'<code class="secret">([a-f0-9]{64})</code>', viewer_created).group(1)
            viewer = integration.Web(); viewer_accept_csrf = integration.field(viewer.request('/invite')[1])
            assert viewer.request('/invite', {'csrf':viewer_accept_csrf,'token':viewer_token,
                'password':viewer_password,'confirmPassword':viewer_password}, {'Origin':origin}, form=True)[0] == 303
            assert sql("SELECT role='viewer' FROM administrators WHERE email='"+viewer_email+"';") == 't'
            _, viewer_login, _ = viewer.request('/login')
            assert viewer.request('/login', {'email':viewer_email,'password':viewer_password,
                'csrf':integration.field(viewer_login)}, {'Origin':origin}, form=True)[0] == 303
            viewer_csrf = integration.field(viewer.request('/')[1])
            viewer_page = viewer.request('/administrators')[1]
            assert 'Viewer · read-only' in viewer_page and 'action="/administrators/invites"' not in viewer_page
            assert '/posture-policy' not in viewer.request('/')[1] and 'action="/enrollments"' not in viewer.request('/')[1]
            device_id = str(uuid.uuid4())
            sql("INSERT INTO devices(id,name,platform_version,token_hash,enrolled_at) VALUES ('"+device_id+"','Viewer Mac','macOS','"+integration.digest('viewer-device-token')+"',NOW());")
            device_page = viewer.request('/devices/'+device_id)[1]
            assert 'Viewer Mac' in device_page and '/name"' not in device_page and '/revoke"' not in device_page
            assert viewer.request('/devices/'+device_id+'/delete')[0] == 403
            assert viewer.request('/inventory.csv')[0] == 200 and viewer.request('/alerts/summary')[0] == 200
            forbidden = [
                ('/administrators/invites', {'csrf':viewer_csrf,'email':'blocked@example.test','role':'administrator'}),
                ('/administrators/'+owner_id+'/disable', {'csrf':viewer_csrf}),
                ('/administrators/'+owner_id+'/enable', {'csrf':viewer_csrf}),
                ('/administrators/invites/'+str(uuid.uuid4())+'/revoke', {'csrf':viewer_csrf}),
                ('/policy-history/restore', {'csrf':viewer_csrf,'sequence':'1'}),
                ('/posture-policy', {'csrf':viewer_csrf,'fileVault':'optional','firewall':'optional'}),
                ('/enrollments', {'csrf':viewer_csrf,'label':'Blocked token'}),
                ('/enrollments/'+str(uuid.uuid4())+'/revoke', {'csrf':viewer_csrf}),
                ('/devices/'+device_id+'/name', {'csrf':viewer_csrf,'name':'Changed'}),
                ('/devices/'+device_id+'/revoke', {'csrf':viewer_csrf}),
                ('/devices/'+device_id+'/delete', {'csrf':viewer_csrf,'confirmation':'delete'}),
            ]
            for route, form in forbidden:
                assert viewer.request(route, form, {'Origin':origin}, form=True)[0] == 403, route
            assert sql("SELECT count(*) FROM enrollment_tokens WHERE label='Blocked token';") == '0'
            assert sql("SELECT name='Viewer Mac' AND revoked_at IS NULL FROM devices WHERE id='"+device_id+"';") == 't'
            active_csrf = integration.field(active_client.request('/administrators')[1])
            viewer_id = sql("SELECT id FROM administrators WHERE email='"+viewer_email+"';")
            assert active_client.request('/administrators/'+viewer_id+'/role', {'csrf':'bad','role':'administrator'},
                                         {'Origin':origin}, form=True)[0] == 403
            assert active_client.request('/administrators/'+str(active_id)+'/role', {'csrf':active_csrf,'role':'viewer'},
                                         {'Origin':origin}, form=True)[0] == 400
            sql("CREATE FUNCTION reject_role_change_history() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.action='role_changed' THEN RAISE EXCEPTION 'injected'; END IF; RETURN NEW; END $$; CREATE TRIGGER reject_role_change_history BEFORE INSERT ON administrator_access_history FOR EACH ROW EXECUTE FUNCTION reject_role_change_history();")
            assert active_client.request('/administrators/'+viewer_id+'/role', {'csrf':active_csrf,'role':'administrator'},
                                         {'Origin':origin}, form=True)[0] == 500
            assert sql("SELECT role='viewer' FROM administrators WHERE id='"+viewer_id+"';") == 't'
            assert sql("SELECT count(*) FROM admin_sessions WHERE admin_id='"+viewer_id+"';") == '1'
            assert sql('SELECT count(*) FROM administrator_access_history;') == '3'
            sql('DROP TRIGGER reject_role_change_history ON administrator_access_history; DROP FUNCTION reject_role_change_history();')
            assert active_client.request('/administrators/'+viewer_id+'/role', {'csrf':active_csrf,'role':'administrator'},
                                         {'Origin':origin}, form=True)[0] == 303
            assert sql("SELECT role='administrator' FROM administrators WHERE id='"+viewer_id+"';") == 't'
            assert sql("SELECT count(*) FROM admin_sessions WHERE admin_id='"+viewer_id+"';") == '0'
            assert viewer.request('/administrators')[0] == 303
            _, viewer_login, _ = viewer.request('/login')
            assert viewer.request('/login', {'email':viewer_email,'password':viewer_password,
                'csrf':integration.field(viewer_login)}, {'Origin':origin}, form=True)[0] == 303
            active_csrf = integration.field(active_client.request('/administrators')[1])
            assert active_client.request('/administrators/'+viewer_id+'/role', {'csrf':active_csrf,'role':'viewer'},
                                         {'Origin':origin}, form=True)[0] == 303
            assert sql("SELECT role='viewer' FROM administrators WHERE id='"+viewer_id+"';") == 't'
            assert sql("SELECT count(*)=2 FROM administrator_access_history WHERE action='role_changed' AND old_role IS NOT NULL AND new_role IS NOT NULL;") == 't'
            assert sql("SELECT count(*) FROM admin_sessions WHERE admin_id='"+viewer_id+"';") == '0'
            assert viewer.request('/administrators')[0] == 303
            active_csrf = integration.field(active_client.request('/administrators')[1])
            assert active_client.request('/administrators/'+str(uuid.UUID(sql("SELECT id FROM administrators WHERE email='"+viewer_email+"';")))+'/disable',
                {'csrf':active_csrf}, {'Origin':origin}, form=True)[0] == 303
            assert sql("SELECT count(*)=1 FROM administrators WHERE role='administrator' AND disabled_at IS NULL;") == 't'
            assert sql("SELECT count(*)=0 FROM admin_sessions WHERE admin_id=(SELECT id FROM administrators WHERE email='"+viewer_email+"');") == 't'
            assert viewer.request('/administrators')[0] == 303
            print('PASS: viewer invitations persist read-only access; viewers can inspect fleet data but every administrator or device mutation route rejects them')
            print('PASS: roles can be changed in place; each role change invalidates sessions and is audited atomically with rollback on audit failure')
            print('PASS: sole active administrator can disable a viewer without violating the last-administrator safeguard')
            print('PASS: administrator disable/enable is CSRF protected, self-disable is blocked, and disable invalidates existing sessions and blocks login')
            print('PASS: concurrent mutual-disable attempts serialize to one success and leave one active administrator; re-enable requires a fresh login')
            print('PASS: account state, session invalidation, and immutable administrator-access audit entries roll back together on audit failure')
        if '--inventory-only' in sys.argv[2:]:
            anonymous = integration.Web()
            assert anonymous.request('/inventory.csv')[0] == 401
            web = integration.Web(); _, login, _ = web.request('/login')
            assert web.request('/login', dict(email=config['ADMIN_EMAIL'], password=config['ADMIN_PASSWORD'],
                                               csrf=integration.field(login)), {'Origin':origin}, form=True)[0] == 303
            device_ids = [str(uuid.uuid4()) for _ in range(101)]
            rows = ["('"+item+"','"+("=SUM(1,2)" if index == 0 else "Inventory "+str(index))+"','macOS','"+
                    integration.digest(item)+"',NOW())" for index,item in enumerate(device_ids)]
            sql("INSERT INTO devices (id,name,platform_version,token_hash,enrolled_at) VALUES "+','.join(rows)+";")
            status, body, headers = web.request('/inventory.csv')
            assert status == 200 and headers['Content-Type'].startswith('text/csv')
            assert 'attachment' in headers['Content-Disposition'] and 'no-store' in headers['Cache-Control']
            records = list(csv.DictReader(io.StringIO(body, newline='')))
            assert len(records) == 101 and {r['device_id'].lower() for r in records} == set(device_ids)
            dangerous = next(r for r in records if r['device_id'].lower() == device_ids[0])
            assert dangerous['name'] == "'=SUM(1,2)" and dangerous['filevault'] == 'Unknown'
            assert dangerous['file_policy'] == 'Awaiting first check-in' and 'token_hash' not in records[0]
            sql("INSERT INTO devices (id,name,platform_version,token_hash,enrolled_at) "
                "SELECT gen_random_uuid(), 'Limit fixture', 'macOS', md5(i::text), NOW() FROM generate_series(1, 9900) AS i;")
            status, body, _ = web.request('/inventory.csv')
            assert status == 413 and 'Inventory exceeds export limit' in body and 'device_id' not in body
            print('PASS: authenticated fleet CSV includes all pages, protects spreadsheet cells, and labels missing reports')
            print('PASS: fleet CSV rejects over-limit exports without returning a partial inventory')
        if '--policy-groups-only' in sys.argv[2:]:
            anonymous = integration.Web()
            policy_status, _, policy_headers = anonymous.request('/policies')
            assert policy_status == 303 and policy_headers.get('Location') == '/login'
            web = integration.Web(); _, login, _ = web.request('/login')
            assert web.request('/login', dict(email=config['ADMIN_EMAIL'], password=config['ADMIN_PASSWORD'],
                                               csrf=integration.field(login)), {'Origin':origin}, form=True)[0] == 303
            _, dashboard, _ = web.request('/')
            csrf = integration.field(dashboard)
            policy = {'name':'Security baseline','fileVault':'required','firewall':'optional',
                      'minimumMacOSVersion':'15.4','freshnessSeconds':'300'}
            assert web.request('/policy-groups',dict(policy,csrf='wrong'),{'Origin':origin},form=True)[0] == 403
            assert sql('SELECT count(*) FROM posture_policy_groups;') == '0'
            assert web.request('/policy-groups',dict(policy,csrf=csrf),{'Origin':origin},form=True)[0] == 303
            assert web.request('/policy-groups',dict(policy,name='security baseline',csrf=csrf),{'Origin':origin},form=True)[0] == 409
            assert web.request('/policy-groups',dict(policy,freshnessSeconds='89',csrf=csrf),{'Origin':origin},form=True)[0] == 400
            group_id = sql("SELECT id FROM posture_policy_groups WHERE name='Security baseline';")
            assert sql("SELECT action FROM policy_group_history ORDER BY sequence;") == 'created'
            changed = dict(policy,name='Encrypted Macs',firewall='required')
            assert web.request('/policy-groups/'+group_id,changed|{'csrf':csrf},{'Origin':origin},form=True)[0] == 303
            assert web.request('/policy-groups/'+group_id,changed|{'csrf':csrf},{'Origin':origin},form=True)[0] == 303
            assert sql("SELECT count(*) FROM policy_group_history WHERE action='updated';") == '1'

            device_id = str(uuid.uuid4())
            report = '{"protocolVersion":1,"observation":{"compliant":true,"reasons":[]},"repaired":false,"events":[],"posture":{"macOSVersion":"15.3","hardwareModel":"Mac15,3","fileVault":"disabled","firewall":"disabled"}}'
            sql("INSERT INTO devices(id,name,platform_version,token_hash,enrolled_at,last_seen,observed_at,latest_report) "
                "VALUES ('"+device_id+"','Group fixture','macOS','"+integration.digest(device_id)+"',NOW(),NOW(),NOW(),'"+report+"');")
            _,device_page,_ = web.request('/devices/'+device_id)
            assert 'Security baseline' not in device_page and 'Encrypted Macs' in device_page
            assert web.request('/devices/'+device_id+'/policy-group',{'csrf':'wrong','groupID':group_id},
                               {'Origin':origin},form=True)[0] == 403
            assert web.request('/devices/'+device_id+'/policy-group',{'csrf':csrf,'groupID':group_id},
                               {'Origin':origin},form=True)[0] == 303
            assert sql("SELECT policy_group_id='"+group_id+"' FROM devices WHERE id='"+device_id+"';") == 't'
            _,device_page,_ = web.request('/devices/'+device_id)
            assert 'Posture policy assignment' in device_page and 'Needs attention' in device_page
            assert 'Encrypted Macs' in device_page and 'macOS 15.4' in device_page
            _,alerts,_ = web.request('/alerts')
            assert 'Group fixture' in alerts and 'FileVault is disabled' in alerts and 'macOS is below the required version 15.4' in alerts
            if alert_receiver is not None:
                for _ in range(60):
                    with alert_lock: received = list(alert_events)
                    group_events = [json.loads(item[2]) for item in received]
                    if any(item['event'] == 'fleet.alerts.changed' and item['affectedDevices'] == 1 for item in group_events):
                        break
                    time.sleep(.1)
                else:
                    raise AssertionError('Assigning the group did not publish its new posture alert')
                assert all('Group fixture' not in item[2].decode() for item in received)
            _,inventory,_ = web.request('/inventory.csv')
            record = next(r for r in csv.DictReader(io.StringIO(inventory)) if r['device_id'].lower() == device_id)
            assert record['policy_group'] == "'Encrypted Macs" and record['posture_policy'] == 'Needs attention'
            assert web.request('/policy-groups/'+group_id+'/delete',{'csrf':csrf},{'Origin':origin},form=True)[0] == 409

            bulk_device_id = str(uuid.uuid4())
            sql("INSERT INTO devices(id,name,platform_version,token_hash,enrolled_at,last_seen,observed_at,latest_report) "
                "VALUES ('"+bulk_device_id+"','Bulk fixture','macOS','"+integration.digest(bulk_device_id)+"',NOW(),NOW(),NOW(),'"+report+"');")
            bulk_form = {'csrf':csrf,'groupID':group_id,'deviceIDs':[device_id,bulk_device_id]}
            assert web.request('/devices/policy-group/bulk',dict(bulk_form,csrf='wrong'),
                               {'Origin':origin},form=True)[0] == 403
            assert web.request('/devices/policy-group/bulk',dict(bulk_form,deviceIDs=[device_id,device_id]),
                               {'Origin':origin},form=True)[0] == 400
            sql("CREATE FUNCTION reject_bulk_policy_group_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected bulk audit failure'; END $$; "
                "CREATE TRIGGER reject_bulk_policy_group_audit BEFORE INSERT ON policy_group_history FOR EACH ROW "
                "WHEN (NEW.action = 'assigned') EXECUTE FUNCTION reject_bulk_policy_group_audit();")
            assert web.request('/devices/policy-group/bulk',bulk_form,{'Origin':origin},form=True)[0] == 500
            assert sql("SELECT policy_group_id IS NULL FROM devices WHERE id='"+bulk_device_id+"';") == 't'
            assert sql("SELECT count(*) FROM policy_group_history WHERE action='assigned';") == '1'
            sql('DROP TRIGGER reject_bulk_policy_group_audit ON policy_group_history; DROP FUNCTION reject_bulk_policy_group_audit();')
            assert web.request('/devices/policy-group/bulk',bulk_form,{'Origin':origin},form=True)[0] == 303
            assert sql("SELECT count(*) FROM devices WHERE id IN ('"+device_id+"','"+bulk_device_id+"') AND policy_group_id='"+group_id+"';") == '2'
            assert sql("SELECT count(*) FROM policy_group_history WHERE action='assigned';") == '2'
            assert web.request('/devices/policy-group/bulk',{'csrf':csrf,'groupID':group_id,'deviceIDs':[]},
                               {'Origin':origin},form=True)[0] == 400

            viewer_email = 'policy-viewer@example.test'; viewer_password = 'Policy-Viewer-Password-123'
            invite_status, invite_page, _ = web.request('/administrators/invites',
                {'csrf':csrf,'email':viewer_email,'role':'viewer'},{'Origin':origin},form=True)
            assert invite_status == 200
            invite_token = re.search(r'<code class="secret">([a-f0-9]{64})</code>',invite_page).group(1)
            viewer = integration.Web(); accept_csrf = integration.field(viewer.request('/invite')[1])
            assert viewer.request('/invite',{'csrf':accept_csrf,'token':invite_token,
                'password':viewer_password,'confirmPassword':viewer_password},
                {'Origin':origin},form=True)[0] == 303
            _, login, _ = viewer.request('/login')
            assert viewer.request('/login',dict(email=viewer_email,password=viewer_password,
                                                 csrf=integration.field(login)),{'Origin':origin},form=True)[0] == 303
            _,viewer_page,_ = viewer.request('/devices/'+device_id)
            assert 'Posture policy assignment' not in viewer_page
            assert viewer.request('/devices/'+device_id+'/policy-group',{'csrf':integration.field(viewer_page),'groupID':''},
                                  {'Origin':origin},form=True)[0] == 403
            assert viewer.request('/devices/policy-group/bulk',{'csrf':integration.field(viewer_page),
                'groupID':'','deviceIDs':[device_id]},{'Origin':origin},form=True)[0] == 403

            assert web.request('/devices/'+device_id+'/policy-group',{'csrf':csrf,'groupID':''},
                               {'Origin':origin},form=True)[0] == 303
            assert sql("SELECT policy_group_id IS NULL FROM devices WHERE id='"+device_id+"';") == 't'
            assert sql("SELECT count(*) FROM policy_group_history WHERE action='unassigned';") == '1'
            if alert_receiver is not None:
                for _ in range(60):
                    with alert_lock: received = list(alert_events)
                    group_events = [json.loads(item[2]) for item in received]
                    if any(item['event'] == 'fleet.alerts.changed' and item['affectedDevices'] == 1 for item in group_events):
                        break
                    time.sleep(.1)
                else:
                    raise AssertionError('Removing one assignment did not publish the updated alert count')
            _,device_page,_ = web.request('/devices/'+device_id)
            assert 'Fleet default' in device_page and 'No requirements' in device_page
            assert web.request('/devices/'+bulk_device_id+'/policy-group',{'csrf':csrf,'groupID':''},
                               {'Origin':origin},form=True)[0] == 303
            assert sql("SELECT count(*) FROM policy_group_history WHERE action='unassigned';") == '2'
            if alert_receiver is not None:
                for _ in range(60):
                    with alert_lock: received = list(alert_events)
                    group_events = [json.loads(item[2]) for item in received]
                    if any(item['event'] == 'fleet.alerts.changed' and item['affectedDevices'] == 0 for item in group_events):
                        break
                    time.sleep(.1)
                else:
                    raise AssertionError('Removing the final assignment did not publish alert resolution')
            assert web.request('/policy-groups/'+group_id+'/delete',{'csrf':csrf},{'Origin':origin},form=True)[0] == 303
            history_status,history,_ = web.request('/policy-group-history')
            assert history_status == 200 and 'Created · Security baseline' in history, (history_status, history)
            assert 'Assigned · Encrypted Macs for device Group fixture' in history
            assert 'Unassigned · Encrypted Macs for device Group fixture' in history
            assert 'Assigned · Encrypted Macs for device Bulk fixture' in history
            assert 'Unassigned · Encrypted Macs for device Bulk fixture' in history
            assert 'Deleted · Encrypted Macs' in history
            assert sql('SELECT count(*) FROM policy_group_history;') == '7'
            print('PASS: policy groups validate, audit changes, and apply to device status, alerts, and inventory')
            print('PASS: single and bulk assignment enforce admin/CSRF checks, audit only changes, prevent deleting assigned groups, and fall back to fleet defaults')
            if alert_receiver is not None:
                print('PASS: group assignment and unassignment publish privacy-preserving webhook alert and resolution events')
        if '--policy-history-only' in sys.argv[2:]:
            anonymous = integration.Web()
            assert anonymous.request('/policy-history')[0] == 401
            def sign_in():
                client=integration.Web(); _,login,_=client.request('/login')
                assert client.request('/login',dict(email=config['ADMIN_EMAIL'],password=config['ADMIN_PASSWORD'],
                                      csrf=integration.field(login)),{'Origin':origin},form=True)[0]==303
                _,page,_=client.request('/')
                return client,integration.field(page)
            web, csrf=sign_in()
            first={'csrf':csrf,'fileVault':'required','firewall':'optional','minimumMacOSVersion':'15.4','freshnessSeconds':'300'}
            assert web.request('/posture-policy',dict(first,csrf='wrong'),{'Origin':origin},form=True)[0]==403
            assert sql('SELECT count(*) FROM policy_history;')=='0'
            assert web.request('/posture-policy',first,{'Origin':origin},form=True)[0]==303
            assert web.request('/posture-policy',first,{'Origin':origin},form=True)[0]==303
            assert sql('SELECT count(*) FROM policy_history;')=='1'
            assert sql("SELECT NOT before_filevault AND after_filevault AND before_minimum IS NULL AND after_minimum='15.4' AND before_freshness=90 AND after_freshness=300 AND administrator_id=(SELECT id FROM administrators LIMIT 1) FROM policy_history;")=='t'
            status,page,_=web.request('/policy-history')
            assert status==200 and 'Before: FileVault optional' in page and 'After: FileVault required' in page
            sql("CREATE FUNCTION reject_policy_history() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected'; END $$; CREATE TRIGGER reject_policy_history BEFORE INSERT ON policy_history FOR EACH ROW EXECUTE FUNCTION reject_policy_history();")
            failed=dict(first,firewall='required')
            assert web.request('/posture-policy',failed,{'Origin':origin},form=True)[0]==500
            assert sql('SELECT NOT require_firewall FROM posture_policy;')=='t'
            assert sql('SELECT count(*) FROM policy_history;')=='1'
            sql('DROP TRIGGER reject_policy_history ON policy_history; DROP FUNCTION reject_policy_history();')
            restore_csrf=integration.field(web.request('/')[1])
            assert anonymous.request('/policy-history/restore',{'csrf':restore_csrf,'sequence':'1'},{'Origin':origin},form=True)[0]==401
            assert web.request('/policy-history/restore',{'csrf':'wrong','sequence':'1'},{'Origin':origin},form=True)[0]==403
            assert web.request('/policy-history/restore',{'csrf':restore_csrf,'sequence':'0'},{'Origin':origin},form=True)[0]==400
            assert web.request('/policy-history/restore',{'csrf':restore_csrf,'sequence':'999'},{'Origin':origin},form=True)[0]==404
            assert sql("SELECT require_filevault AND minimum_macos_version='15.4' AND freshness_seconds=300 FROM posture_policy;")=='t'
            assert sql('SELECT count(*) FROM policy_history;')=='1'
            assert web.request('/policy-history/restore',{'csrf':restore_csrf,'sequence':'1'},{'Origin':origin},form=True)[0]==303
            assert sql("SELECT NOT require_filevault AND minimum_macos_version IS NULL AND freshness_seconds=90 AND NOT require_firewall FROM posture_policy;")=='t'
            assert sql('SELECT count(*) FROM policy_history;')=='2'
            assert sql("SELECT before_filevault AND NOT after_filevault AND before_minimum='15.4' AND after_minimum IS NULL AND before_freshness=300 AND after_freshness=90 AND administrator_id=(SELECT id FROM administrators LIMIT 1) AND restores_sequence=1 FROM policy_history ORDER BY sequence DESC LIMIT 1;")=='t'
            assert web.request('/policy-history/restore',{'csrf':restore_csrf,'sequence':'1'},{'Origin':origin},form=True)[0]==303
            assert sql('SELECT count(*) FROM policy_history;')=='2', 'Restoring already-current values should not add history'
            other, other_csrf=sign_in()
            form_a=dict(first,firewall='required')
            form_b=dict(first,fileVault='optional',csrf=other_csrf)
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                futures=[pool.submit(client.request,'/posture-policy',form,{'Origin':origin},True)
                         for client,form in ((web,form_a),(other,form_b))]
                assert [f.result()[0] for f in futures]==[303,303]
            assert sql('SELECT count(*) FROM policy_history;')=='4'
            assert sql("SELECT a.after_filevault=b.before_filevault AND a.after_firewall=b.before_firewall AND a.after_minimum IS NOT DISTINCT FROM b.before_minimum AND a.after_freshness=b.before_freshness FROM policy_history a JOIN policy_history b ON b.sequence=(SELECT min(sequence) FROM policy_history WHERE sequence>a.sequence) WHERE a.sequence>=3 ORDER BY a.sequence;").splitlines()==['t','t']
            assert sql("SELECT after_filevault=require_filevault AND after_firewall=require_firewall AND after_minimum IS NOT DISTINCT FROM minimum_macos_version AND after_freshness=freshness_seconds FROM policy_history CROSS JOIN posture_policy ORDER BY sequence DESC LIMIT 1;")=='t'
            sql("INSERT INTO policy_history(administrator_id,before_filevault,before_firewall,before_minimum,before_freshness,after_filevault,after_firewall,after_minimum,after_freshness) SELECT (SELECT id FROM administrators LIMIT 1),false,false,NULL,90,true,false,NULL,90 FROM generate_series(1,496);")
            current=sql('SELECT require_filevault FROM posture_policy;')=='t'
            assert web.request('/posture-policy',dict(first,fileVault='optional' if current else 'required'),{'Origin':origin},form=True)[0]==303
            assert sql('SELECT count(*) FROM policy_history;')=='500'
            print('PASS: policy history restore enforces authentication, CSRF, valid retained IDs, new audit entries, and no-op behavior')
            print('PASS: policy history omits no-ops, rolls back failed writes, serializes concurrent updates, and retains 500 changes')
        if not any(arg in sys.argv[2:] for arg in ('--password-only', '--app-only', '--inventory-only', '--policy-history-only', '--policy-groups-only', '--device-rename-only', '--administrator-invites-only', '--administrator-access-only', '--alert-webhook-only')):
            integration.main()
        if '--app-only' in sys.argv[2:]:
            web=integration.Web(); _,login,_=web.request('/login'); csrf=integration.field(login)
            code,_,_=web.request('/login',dict(email=config['ADMIN_EMAIL'],password=config['ADMIN_PASSWORD'],csrf=csrf),
                                 {'Origin':origin},form=True)
            assert code==303
            _,page,_=web.request('/'); csrf=integration.field(page)
            name='App retry '+uuid.uuid4().hex
            code,page,_=web.request('/enrollments',dict(label=name,csrf=csrf),{'Origin':origin},form=True)
            assert code==200
            token=re.search(r'id="enrollment-token">([a-f0-9]{64})</code>',page).group(1)
            with tempfile.TemporaryDirectory(prefix='app-enrollment-test-',dir=integration.development_directory()) as directory:
                directory=Path(directory); signal=directory/'resume'; input_file=directory/'input.json'
                with integration.EnrollmentLossProxy(resume_signal=signal) as proxy:
                    input_file.write_text(json.dumps(dict(serverURL=proxy.origin,token=token,name=name,retrySignal=str(signal))))
                    os.chmod(input_file,0o600)
                    subprocess.run([str(root/'scripts/app-smoke-test.sh')],
                        env=dict(os.environ,MACSTATE_SMOKE_FLEET_INPUT=str(input_file)),check=True)
                    with proxy.lock:
                        records=list(proxy.records)
                        assert not proxy.errors and any(item[2] for item in records) and any(not item[2] for item in records)
                    assert len({item[0] for item in records})==1
                    assert len({item[1]['deviceID'] for item in records})==1
                    assert integration.sql("SELECT count(*) FROM devices WHERE name='"+name+"' AND latest_report IS NOT NULL;")=='1'
            print('PASS: app exposes and resumes a committed enrollment after its response is lost')
        if not any(arg in sys.argv[2:] for arg in ('--inventory-only', '--policy-history-only', '--policy-groups-only', '--device-rename-only', '--administrator-invites-only', '--administrator-access-only', '--alert-webhook-only', '--password-only', '--app-only')):
            password_spec = importlib.util.spec_from_file_location('macstate_password_tests', root / 'scripts/server-password-tests.py')
            password_tests = importlib.util.module_from_spec(password_spec)
            password_spec.loader.exec_module(password_tests)
            password_tests.run(integration)
        print('PASS: integration completed against isolated temporary server and database')
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try: proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                proc.kill(); proc.wait()
        if created:
            subprocess.run(compose + ['dropdb', '-U', 'macstate', '--if-exists', '--force', database], check=True)
        if alert_receiver is not None:
            alert_receiver.shutdown(); alert_receiver.server_close()
        if alert_secret_path is not None:
            try: os.unlink(alert_secret_path)
            except FileNotFoundError: pass
