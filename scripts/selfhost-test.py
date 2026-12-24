#!/usr/bin/env python3
"""Exercise the self-host Compose stack with a disposable volume and test TLS."""
import base64
import datetime
import argparse
import hashlib
import http.cookiejar
import hmac
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import csv

root=Path(__file__).resolve().parent.parent
sys.path.insert(0,str(root/'scripts'))
from dev_paths import development_directory

def totp_code(secret_text, at):
    padded=secret_text+'='*((8-len(secret_text)%8)%8)
    key=base64.b32decode(padded,casefold=False)
    counter=int(at//30)
    digest=hmac.new(key,counter.to_bytes(8,'big'),hashlib.sha1).digest()
    offset=digest[-1]&15
    value=int.from_bytes(digest[offset:offset+4],'big')&0x7fffffff
    return f'{value%1_000_000:06d}'

spec=importlib.util.spec_from_file_location('selfhost_init',root/'scripts/selfhost-init.py')
init=importlib.util.module_from_spec(spec); spec.loader.exec_module(init)
compose_spec=importlib.util.spec_from_file_location('selfhost_compose',root/'scripts/selfhost-compose.py')
compose_module=importlib.util.module_from_spec(compose_spec); compose_spec.loader.exec_module(compose_module)
upgrade_spec=importlib.util.spec_from_file_location('selfhost_upgrade',root/'scripts/selfhost-upgrade.py')
upgrade_module=importlib.util.module_from_spec(upgrade_spec); upgrade_spec.loader.exec_module(upgrade_module)
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('agent',nargs='?',type=Path,help='Optional signed macOS agent for the TLS refusal check')
parser.add_argument('--image',default='macstate-server:selfhost-test')
parser.add_argument('--skip-agent-tls-check',action='store_true',
                    help='Skip only the macOS-agent certificate rejection check')
args=parser.parse_args()
agent=None
if args.agent:
    agent=args.agent.resolve(strict=True)
    subprocess.run(['/usr/bin/codesign','--verify','--strict',str(agent)],check=True,capture_output=True)
elif not args.skip_agent_tls_check:
    parser.error('provide a signed Mac agent or use --skip-agent-tls-check')
with socket.socket() as sock:
    sock.bind(('127.0.0.1',0)); port=sock.getsockname()[1]
origin=f'https://localhost:{port}'
with tempfile.TemporaryDirectory(prefix='selfhost-test-',dir=development_directory()) as folder:
    path=Path(folder); certificate=path/'cert.pem'; key=path/'key.pem'; openssl_config=path/'openssl.cnf'
    openssl_config.write_text('[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=localhost\n[ext]\nsubjectAltName=DNS:localhost\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,digitalSignature,keyEncipherment,keyCertSign\nextendedKeyUsage=serverAuth\n')
    subprocess.run(['/usr/bin/openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','90',
                    '-config',str(openssl_config),'-keyout',str(key),'-out',str(certificate)],
                   check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    directory=init.initialize(path/'deployment',origin,'test@macstate.invalid',certificate,key,port,'127.0.0.1',args.image)
    project=re.search(r"^MACSTATE_PROJECT_NAME='([^']+)'$",(directory/'config.env').read_text(),re.MULTILINE).group(1)
    compose=[sys.executable,str(root/'scripts/selfhost-compose.py'),'--config',str(directory/'config.env'),'--']
    # Deliberately conflicting shell variables must not override config.env.
    hostile=dict(os.environ,MACSTATE_BIND_ADDRESS='0.0.0.0',MACSTATE_PROJECT_NAME='wrong-project',
                 MACSTATE_DEPLOY_DIR='/nonexistent',COMPOSE_PROJECT_NAME='wrong-project')
    label='label=com.docker.compose.project='+project
    for command in (['docker','volume','ls','-q','--filter',label],
                    ['docker','network','ls','-q','--filter',label],
                    ['docker','ps','-aq','--filter',label]):
        if subprocess.check_output(command,text=True).strip():
            raise RuntimeError('Unexpected pre-existing test project resources; refusing to run')
    created=False
    extra_containers=[]
    def run(args):
        try:
            return subprocess.run(compose+args,check=True,capture_output=True,text=True,timeout=180,env=hostile)
        except subprocess.CalledProcessError as error:
            detail=error.stderr or error.stdout or ''
            for secret_path in [directory/'admin-password', *sorted((directory/'secrets').glob('*'))]:
                try: secret_value=secret_path.read_text()
                except (OSError, UnicodeDecodeError): continue
                if secret_value: detail=detail.replace(secret_value, '<redacted>')
            print('Self-host Compose command failed: ' + ' '.join(args), file=sys.stderr)
            if detail: print(detail[-4000:], file=sys.stderr)
            raise
    def wait():
        context=ssl.create_default_context(cafile=str(directory/'tls.crt'))
        for _ in range(120):
            try:
                with urllib.request.urlopen(origin+'/health',context=context,timeout=2) as response:
                    if response.read()==b'macstate-control-plane': return context
            except (OSError,urllib.error.URLError): time.sleep(.25)
        raise RuntimeError('Self-host HTTPS stack did not become healthy')
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,*args,**kwargs): return None
    class Web:
        def __init__(self,context):
            self.cookies=http.cookiejar.CookieJar()
            self.opener=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.cookies),
                urllib.request.HTTPSHandler(context=context),NoRedirect())
        def request(self,route,body=None,headers=None,form=False):
            headers=dict(headers or {})
            if body is not None:
                headers['Content-Type']='application/x-www-form-urlencoded' if form else 'application/json'
                body=(urllib.parse.urlencode(body) if form else json.dumps(body)).encode()
            request=urllib.request.Request(origin+route,data=body,headers=headers)
            try:
                with self.opener.open(request,timeout=15) as response: return response.status,response.read().decode(),response.headers
            except urllib.error.HTTPError as error: return error.code,error.read().decode(),error.headers
    try:
        generated=json.loads(run(['config','--format','json']).stdout)
        assert generated['name']==project, 'Generated configuration did not select its own Compose project'
        run(['config','--quiet']); created=True
        config_path=directory/'config.env'; original_config=config_path.read_bytes()
        try:
            wrong_origin=f'https://wrong.invalid:{port}'.encode()
            assert origin.encode() in original_config
            config_path.write_bytes(original_config.replace(origin.encode(),wrong_origin))
            blocked=subprocess.run(compose+['up','-d'],capture_output=True,text=True,timeout=60,env=hostile)
            assert blocked.returncode!=0 and 'does not match the HTTPS origin' in blocked.stderr
            assert not subprocess.check_output(['docker','ps','-aq','--filter',label],text=True).strip(), \
                'A hostname mismatch started containers'
        finally:
            config_path.write_bytes(original_config)
        print('PASS: mismatched certificate hostname was rejected before any containers started')
        webhook_url='https://receiver.example.test/macstate'
        webhook_secret='selfhost-integration-secret-'+'x'*40
        compose_module.update_webhook_config(config_path,webhook_url,webhook_secret)
        compose_module.validate_secrets(directory,origin,webhook_url)
        configured=json.loads(run(['config','--format','json']).stdout)
        control_environment=configured['services']['control']['environment']
        assert control_environment['ALERT_WEBHOOK_URL']==webhook_url
        assert control_environment['ALERT_WEBHOOK_SECRET_FILE']=='/run/secrets/alert_webhook_secret'
        assert control_environment['ADMIN_MFA_ENCRYPTION_KEY_FILE']=='/run/secrets/mfa_encryption_key'
        assert 'ALERT_WEBHOOK_SECRET' not in control_environment
        control_secret_sources={secret['source'] for secret in configured['services']['control']['secrets']}
        assert {'alert_webhook_secret','mfa_encryption_key'} <= control_secret_sources
        assert configured['secrets']['mfa_encryption_key']['file']==str(directory/'mfa-encryption-key')
        compose_module.update_webhook_config(config_path)
        run(['config','--quiet'])
        print('PASS: private webhook settings validate, reach only the control service, and can be removed cleanly')
        run(['up','-d'])
        context=wait()
        mfa_schema=run(['exec','-T','database','psql','-U','macstate','-d','macstate','-tA','-c',"""
            SELECT
              (SELECT count(*) = 4 FROM information_schema.columns WHERE table_schema='public'
                 AND table_name='administrators' AND column_name IN
                   ('mfa_secret_ciphertext','mfa_pending_secret_ciphertext','mfa_enabled_at','mfa_last_counter'))
              AND (SELECT count(*) = 1 FROM information_schema.tables WHERE table_schema='public'
                 AND table_name='administrator_login_challenges')
              AND (SELECT count(*) = 1 FROM information_schema.tables WHERE table_schema='public'
                 AND table_name='administrator_mfa_recovery_codes')
              AND (SELECT count(*) = 1 FROM information_schema.columns WHERE table_schema='public'
                 AND table_name='administrator_login_challenges' AND column_name='csrf_hash')
              AND (SELECT count(*) = 1 FROM administrator_mfa_key_state WHERE singleton=1);
            """]).stdout.strip()
        assert mfa_schema=='t', 'Administrator MFA persistence schema is incomplete'
        primary_id=run(['ps','-q','control']).stdout.strip()
        primary_info=json.loads(subprocess.check_output(['docker','inspect',primary_id],text=True))[0]
        private_network=next(name for name in primary_info['NetworkSettings']['Networks'] if name.endswith('_private'))
        wrong_mfa_key=path/'wrong-mfa-encryption-key'
        wrong_mfa_key.write_bytes(base64.b64encode(secrets.token_bytes(32))); os.chmod(wrong_mfa_key,0o600)
        mismatch=['docker','run','--rm','--network',private_network,'--user',f'{os.getuid()}:{os.getgid()}',
            '--read-only','--tmpfs','/tmp:rw,nosuid,nodev,noexec,size=16m,mode=1777','--cap-drop','ALL',
            '--security-opt','no-new-privileges','--mount',
            f'type=bind,src={directory/"database-url"},dst=/run/secrets/database_url,readonly','--mount',
            f'type=bind,src={directory/"admin-password"},dst=/run/secrets/admin_password,readonly','--mount',
            f'type=bind,src={wrong_mfa_key},dst=/run/secrets/mfa_encryption_key,readonly',
            '--env','DATABASE_URL_FILE=/run/secrets/database_url','--env','ADMIN_EMAIL=test@macstate.invalid',
            '--env','ADMIN_PASSWORD_FILE=/run/secrets/admin_password','--env',
            'ADMIN_MFA_ENCRYPTION_KEY_FILE=/run/secrets/mfa_encryption_key','--env','PUBLIC_ORIGIN='+origin,
            '--env','BIND_HOST=0.0.0.0','--env','PORT=8080','--env','VAPOR_ENV=production',args.image]
        mismatch_result=subprocess.run(mismatch,capture_output=True,text=True,timeout=30)
        mismatch_output=mismatch_result.stdout+mismatch_result.stderr
        assert mismatch_result.returncode!=0 and 'does not match the configured key' in mismatch_output, \
            'Server accepted an MFA encryption key that differed from the database key verifier'
        assert wrong_mfa_key.read_text() not in mismatch_output
        deployment_status=subprocess.run([sys.executable,str(root/'scripts/selfhost-status.py'),
            '--config',str(directory/'config.env'),'--ca-file',str(directory/'tls.crt')],
            capture_output=True,text=True,timeout=30)
        assert deployment_status.returncode==0 and 'Overall: ready' in deployment_status.stdout, \
            'Self-host status failed: '+deployment_status.stdout+' '+deployment_status.stderr
        print('PASS: operator status combines live container, HTTPS, certificate, and webhook checks')
        try:
            urllib.request.urlopen(origin+'/health',timeout=3)
            raise AssertionError('System trust unexpectedly accepted the temporary certificate')
        except urllib.error.URLError as error: assert isinstance(error.reason,ssl.SSLCertVerificationError)
        ids={name:run(['ps','-q',name]).stdout.strip() for name in ('database','control','proxy')}
        assert all(ids.values())
        version_policy_columns=run(['exec','-T','database','psql','-U','macstate','-d','macstate','-tA','-c',"""
            SELECT (SELECT count(*) FROM information_schema.columns WHERE table_schema='public'
                AND table_name IN ('posture_policy','posture_policy_groups') AND column_name='minimum_agent_version')=2
              AND (SELECT count(*) FROM information_schema.columns WHERE table_schema='public'
                AND table_name='policy_history' AND column_name IN ('before_agent_version','after_agent_version'))=2;
            """]).stdout.strip()
        assert version_policy_columns=='t', 'Minimum-agent policy migrations did not create all fields'
        print('PASS: minimum-agent policy and history migrations are present in Postgres')
        for name in ('database','control'):
            ports=json.loads(subprocess.check_output(['docker','inspect','--format','{{json .NetworkSettings.Ports}}',ids[name]],text=True))
            assert not any((ports or {}).values()), name+' unexpectedly published a host port'
        proxy_ports=json.loads(subprocess.check_output(['docker','inspect','--format','{{json .NetworkSettings.Ports}}',ids['proxy']],text=True))
        assert proxy_ports['8443/tcp']==[{'HostIp':'127.0.0.1','HostPort':str(port)}]
        control=json.loads(subprocess.check_output(['docker','inspect',ids['control']],text=True))[0]
        assert control['Config']['User']==f'{os.getuid()}:{os.getgid()}' and control['HostConfig']['ReadonlyRootfs']
        env=control['Config']['Env']; assert not any(x.startswith(('DATABASE_URL=','ADMIN_PASSWORD=')) for x in env)
        assert 'DATABASE_URL_FILE=/run/secrets/database_url' in env and 'ADMIN_PASSWORD_FILE=/run/secrets/admin_password' in env
        marker='test-conflicting-secret-'+secrets.token_hex(8)
        conflict=subprocess.run(compose+['run','--rm','--no-deps','-e','ADMIN_PASSWORD='+marker,'control'],
                                text=True,capture_output=True,timeout=30,env=hostile)
        conflict_output=conflict.stdout+conflict.stderr
        assert conflict.returncode!=0 and 'Specify only one source' in conflict_output and marker not in conflict_output and 'Fatal error' not in conflict_output, \
            'Ambiguous secret configuration was not rejected safely'
        web=Web(context); api=Web(context); headers={'Origin':origin}
        code,page,_=web.request('/login'); assert code==200
        csrf=re.search(r'name="csrf" value="([a-f0-9]+)"',page).group(1)
        code,_,_=web.request('/login',dict(email='test@macstate.invalid',password=(directory/'admin-password').read_text(),csrf=csrf),headers,True)
        assert code==303 and any(c.name=='macstate_session' and c.secure for c in web.cookies)
        code,page,_=web.request('/')
        assert code==200 and 'Minimum MacState agent version' in page
        csrf=re.search(r'name="csrf" value="([a-f0-9]+)"',page).group(1)
        code,_,_=web.request('/posture-policy',dict(csrf=csrf,fileVault='optional',firewall='optional',
            minimumMacOSVersion='',minimumAgentVersion='0.1.0',freshnessSeconds='90'),headers,True)
        assert code==303
        stored_minimum=run(['exec','-T','database','psql','-U','macstate','-d','macstate','-tA','-c',
            'SELECT minimum_agent_version FROM posture_policy;']).stdout.strip()
        assert stored_minimum=='0.1.0', 'Fleet minimum-agent policy was not saved'
        code,page,_=web.request('/policy-history')
        assert code==200 and 'Minimum agent 0.1.0' in page, 'Policy history omitted minimum-agent change'
        code,page,_=web.request('/policies')
        assert code==200 and 'name="minimumAgentVersion"' in page
        csrf=re.search(r'name="csrf" value="([a-f0-9]+)"',page).group(1)
        code,_,_=web.request('/policy-groups',dict(csrf=csrf,name='Newer agent cohort',fileVault='optional',
            firewall='optional',minimumMacOSVersion='',minimumAgentVersion='0.3.0',freshnessSeconds='90'),headers,True)
        assert code==303
        group_minimum=run(['exec','-T','database','psql','-U','macstate','-d','macstate','-tA','-c',
            "SELECT minimum_agent_version FROM posture_policy_groups WHERE name='Newer agent cohort';"]).stdout.strip()
        assert group_minimum=='0.3.0', 'Policy-group minimum-agent policy was not saved'
        print('PASS: dashboard saves fleet and group agent minimums and audits fleet-policy changes')
        code,page,_=web.request('/administrators'); assert code==200
        csrf=re.search(r'name="csrf" value="([a-f0-9]+)"',page).group(1)
        code,page,_=web.request('/administrators/mfa-policy',dict(csrf=csrf,required='true'),headers,True)
        assert code==409 and 'Enable MFA for all active administrators before requiring it' in page
        code,page,_=web.request('/account'); assert code==200
        csrf=re.search(r'name="csrf" value="([a-f0-9]+)"',page).group(1)
        password=(directory/'admin-password').read_text()
        code,page,_=web.request('/account/mfa/setup',dict(csrf=csrf,currentPassword=password),headers,True)
        assert code==200 and 'Confirm and enable MFA' in page
        base32_secret=re.search(r'<p class="secret"><code>([A-Z2-7]+=*)</code>',page).group(1)
        csrf=re.search(r'name="csrf" value="([a-f0-9]+)"',page).group(1)
        code,page,_=web.request('/account/mfa/confirm',dict(csrf=csrf,code=totp_code(base32_secret,time.time())),headers,True)
        assert code==200 and 'Save your recovery codes' in page
        recovery_codes=re.findall(r'<li><code>([A-F0-9]{4}(?:-[A-F0-9]{4}){5})</code></li>',page)
        assert len(recovery_codes)==10 and len(set(recovery_codes))==10
        print('PASS: administrator MFA setup encrypts the seed and displays ten unique recovery codes once')
        old_expired,old_consumed,recent_consumed,old_active=[str(uuid.uuid4()) for _ in range(4)]
        run(['exec','-T','database','psql','-U','macstate','-d','macstate','-c',f"""
            INSERT INTO administrator_invites (id,email,role,token_hash,created_by,created_at,expires_at,consumed_at)
            SELECT '{old_expired}','old-expired@macstate.invalid','viewer',repeat('c',64),id,
                now()-interval '366 days',now()-interval '365 days',NULL FROM administrators WHERE email='test@macstate.invalid';
            INSERT INTO administrator_invites (id,email,role,token_hash,created_by,created_at,expires_at,consumed_at)
            SELECT '{old_consumed}','old-consumed@macstate.invalid','viewer',repeat('d',64),id,
                now()-interval '366 days',now()-interval '365 days',now()-interval '365 days' FROM administrators WHERE email='test@macstate.invalid';
            INSERT INTO administrator_invites (id,email,role,token_hash,created_by,created_at,expires_at,consumed_at)
            SELECT '{recent_consumed}','recent-consumed@macstate.invalid','viewer',repeat('e',64),id,
                now()-interval '2 days',now()-interval '1 day',now()-interval '1 day' FROM administrators WHERE email='test@macstate.invalid';
            INSERT INTO administrator_invites (id,email,role,token_hash,created_by,created_at,expires_at)
            SELECT '{old_active}','old-active@macstate.invalid','viewer',repeat('f',64),id,
                now()-interval '366 days',now()+interval '1 day' FROM administrators WHERE email='test@macstate.invalid';
            """])
        code,page,_=web.request('/administrators'); assert code==200
        csrf=re.search(r'name="csrf" value="([a-f0-9]+)"',page).group(1)
        code,_,_=web.request('/administrators/invites',dict(csrf=csrf,email='retention-trigger@macstate.invalid',role='viewer'),headers,True)
        assert code==200
        invite_retention=run(['exec','-T','database','psql','-U','macstate','-d','macstate','-tA','-c',f"""
            SELECT NOT EXISTS (SELECT 1 FROM administrator_invites WHERE id IN ('{old_expired}','{old_consumed}'))
              AND EXISTS (SELECT 1 FROM administrator_invites WHERE id='{recent_consumed}')
              AND EXISTS (SELECT 1 FROM administrator_invites WHERE id='{old_active}' AND expires_at>now());
            """]).stdout.strip()
        assert invite_retention=='t', 'Invite pruning must remove only terminal rows older than 365 days'
        trigger_id=run(['exec','-T','database','psql','-U','macstate','-d','macstate','-tA','-c',
            "SELECT id FROM administrator_invites WHERE email='retention-trigger@macstate.invalid';"]).stdout.strip()
        assert re.fullmatch(r'[a-f0-9-]{36}',trigger_id)
        code,_,_=web.request('/administrators/invites/'+trigger_id+'/revoke',dict(csrf=csrf),headers,True); assert code==303
        print('PASS: invite pruning removes terminal records older than 365 days while retaining recent and active invites')
        code,page,_=web.request('/administrators'); assert code==200
        csrf=re.search(r'name="csrf" value="([a-f0-9]+)"',page).group(1)
        code,invite_page,_=web.request('/administrators/invites',dict(csrf=csrf,
            email='pending-admin@macstate.invalid',role='administrator'),headers,True)
        assert code==200
        revoke_id=run(['exec','-T','database','psql','-U','macstate','-d','macstate','-tA','-c',
            "SELECT id FROM administrator_invites WHERE email='pending-admin@macstate.invalid' AND revoked_at IS NULL;"]).stdout.strip()
        assert re.fullmatch(r'[a-f0-9-]{36}',revoke_id)
        code,page,_=web.request('/administrators/mfa-policy',dict(csrf=csrf,required='true'),headers,True)
        assert code==409 and 'active administrator invites' in page
        code,_,_=web.request('/administrators/invites/'+revoke_id+'/revoke',dict(csrf=csrf),headers,True)
        assert code==303
        code,page,response_headers=web.request('/administrators/mfa-policy',dict(csrf=csrf,required='true'),headers,True)
        assert code==303 and response_headers.get('Location')=='/login'
        assert not any(cookie.name=='macstate_session' and cookie.value for cookie in web.cookies)
        policy_state=run(['exec','-T','database','psql','-U','macstate','-d','macstate','-tA','-c',
            "SELECT required AND (SELECT count(*)=0 FROM admin_sessions) FROM administrator_mfa_policy;"]).stdout.strip()
        assert policy_state=='t', 'Required MFA was not persisted or existing administrator sessions were retained'
        code,page,_=web.request('/login'); csrf=re.search(r'name="csrf" value="([a-f0-9]+)"',page).group(1)
        code,page,_=web.request('/login',dict(email='test@macstate.invalid',password=password,csrf=csrf),headers,True)
        assert code==200 and 'action="/login/mfa"' in page
        csrf=re.search(r'name="csrf" value="([a-f0-9]+)"',page).group(1)
        policy_login_code=recovery_codes[-1]
        code,_,_=web.request('/login/mfa',dict(csrf=csrf,code=policy_login_code),headers,True)
        assert code==303
        code,page,_=web.request('/account'); csrf=re.search(r'name="csrf" value="([a-f0-9]+)"',page).group(1)
        code,_,_=web.request('/account/mfa/disable',dict(csrf=csrf,currentPassword=password,
            code=policy_login_code),headers,True)
        assert code==409
        code,_,_=web.request('/administrators/invites',dict(csrf=csrf,
            email='blocked-admin@macstate.invalid',role='administrator'),headers,True)
        assert code==409
        code,viewer_invite,_=web.request('/administrators/invites',dict(csrf=csrf,
            email='viewer@macstate.invalid',role='viewer'),headers,True)
        assert code==200
        viewer_token=re.search(r'<code class="secret">([a-f0-9]{64})</code>',viewer_invite).group(1)
        viewer=Web(context)
        code,page,_=viewer.request('/invite'); invite_csrf=re.search(r'name="csrf" value="([a-f0-9]+)"',page).group(1)
        code,_,_=viewer.request('/invite',dict(csrf=invite_csrf,token=viewer_token,
            password='Integration!Viewer!Password!2026',confirmPassword='Integration!Viewer!Password!2026'),headers,True)
        assert code==303
        viewer_id=run(['exec','-T','database','psql','-U','macstate','-d','macstate','-tA','-c',
            "SELECT id FROM administrators WHERE email='viewer@macstate.invalid';"]).stdout.strip()
        code,page,_=web.request('/administrators'); csrf=re.search(r'name="csrf" value="([a-f0-9]+)"',page).group(1)
        code,_,_=web.request('/administrators/'+viewer_id+'/role',dict(csrf=csrf,role='administrator'),headers,True)
        assert code==409
        code,_,_=web.request('/administrators/mfa-policy',dict(csrf=csrf,required='false'),headers,True)
        assert code==303
        print('PASS: required administrator MFA enforces setup, rejects pending admin invites, invalidates old sessions, and blocks bypasses')
        code,page,_=web.request('/account'); assert code==200
        csrf=re.search(r'name="csrf" value="([a-f0-9]+)"',page).group(1)
        code,_,_=web.request('/logout',dict(csrf=csrf),headers,True); assert code==303
        code,page,_=web.request('/login'); csrf=re.search(r'name="csrf" value="([a-f0-9]+)"',page).group(1)
        code,page,_=web.request('/login',dict(email='test@macstate.invalid',password=password,csrf=csrf),headers,True)
        assert code==200 and 'action="/login/mfa"' in page
        challenge_csrf=re.search(r'name="csrf" value="([a-f0-9]+)"',page).group(1)
        used_codes={totp_code(base32_secret,time.time()+offset) for offset in (-30,0,30)}
        invalid_code=next(str(value).zfill(6) for value in range(1_000_000) if str(value).zfill(6) not in used_codes)
        for attempt in range(5):
            code,page,_=web.request('/login/mfa',dict(csrf=challenge_csrf,code=invalid_code),headers,True)
            assert code==401
        assert not any(cookie.name=='macstate_session' and cookie.value for cookie in web.cookies)
        code,page,_=web.request('/login'); csrf=re.search(r'name="csrf" value="([a-f0-9]+)"',page).group(1)
        code,page,_=web.request('/login',dict(email='test@macstate.invalid',password=password,csrf=csrf),headers,True)
        assert code==200 and 'action="/login/mfa"' in page
        challenge_csrf=re.search(r'name="csrf" value="([a-f0-9]+)"',page).group(1)
        future_code=totp_code(base32_secret,time.time()+30)
        code,_,_=web.request('/login/mfa',dict(csrf=challenge_csrf,code=future_code),headers,True)
        assert code==303 and any(cookie.name=='macstate_session' and cookie.value for cookie in web.cookies)
        print('PASS: password sign-in requires MFA, caps challenge attempts, and rejects replayed TOTP counters')
        code,page,_=web.request('/account'); csrf=re.search(r'name="csrf" value="([a-f0-9]+)"',page).group(1)
        code,_,_=web.request('/logout',dict(csrf=csrf),headers,True); assert code==303
        code,page,_=web.request('/login'); csrf=re.search(r'name="csrf" value="([a-f0-9]+)"',page).group(1)
        code,page,_=web.request('/login',dict(email='test@macstate.invalid',password=password,csrf=csrf),headers,True)
        challenge_csrf=re.search(r'name="csrf" value="([a-f0-9]+)"',page).group(1)
        code,_,_=web.request('/login/mfa',dict(csrf=challenge_csrf,code=future_code),headers,True)
        assert code==401
        code,_,_=web.request('/login/mfa',dict(csrf=challenge_csrf,code=recovery_codes[0]),headers,True)
        assert code==303
        code,page,_=web.request('/account'); csrf=re.search(r'name="csrf" value="([a-f0-9]+)"',page).group(1)
        code,_,_=web.request('/logout',dict(csrf=csrf),headers,True); assert code==303
        code,page,_=web.request('/login'); csrf=re.search(r'name="csrf" value="([a-f0-9]+)"',page).group(1)
        code,page,_=web.request('/login',dict(email='test@macstate.invalid',password=password,csrf=csrf),headers,True)
        challenge_csrf=re.search(r'name="csrf" value="([a-f0-9]+)"',page).group(1)
        code,_,_=web.request('/login/mfa',dict(csrf=challenge_csrf,code=recovery_codes[0]),headers,True)
        assert code==401
        code,_,_=web.request('/login/mfa',dict(csrf=challenge_csrf,code=recovery_codes[1]),headers,True)
        assert code==303
        code,page,_=web.request('/account'); csrf=re.search(r'name="csrf" value="([a-f0-9]+)"',page).group(1)
        pending=Web(context)
        code,page,_=pending.request('/login'); pending_csrf=re.search(r'name="csrf" value="([a-f0-9]+)"',page).group(1)
        code,page,_=pending.request('/login',dict(email='test@macstate.invalid',password=password,csrf=pending_csrf),headers,True)
        assert code==200 and 'action="/login/mfa"' in page
        pending_csrf=re.search(r'name="csrf" value="([a-f0-9]+)"',page).group(1)
        replacement_password='Integration!MFA!NewPassword!2026'
        code,_,_=web.request('/account/password',dict(csrf=csrf,currentPassword=password,
            newPassword=replacement_password,confirmPassword=replacement_password),headers,True)
        assert code==303
        (directory/'admin-password').write_text(replacement_password)
        os.chmod(directory/'admin-password',0o600)
        password=replacement_password
        code,_,_=pending.request('/login/mfa',dict(csrf=pending_csrf,code=recovery_codes[2]),headers,True)
        assert code==303 and not any(cookie.name=='macstate_session' and cookie.value for cookie in pending.cookies)
        code,page,_=web.request('/login'); csrf=re.search(r'name="csrf" value="([a-f0-9]+)"',page).group(1)
        code,page,_=web.request('/login',dict(email='test@macstate.invalid',password=password,csrf=csrf),headers,True)
        csrf=re.search(r'name="csrf" value="([a-f0-9]+)"',page).group(1)
        code,_,_=web.request('/login/mfa',dict(csrf=csrf,code=recovery_codes[2]),headers,True)
        assert code==303
        code,page,_=web.request('/account'); csrf=re.search(r'name="csrf" value="([a-f0-9]+)"',page).group(1)
        code,_,_=web.request('/account/mfa/disable',dict(csrf=csrf,currentPassword=password,code=recovery_codes[3]),headers,True)
        assert code==303 and not any(cookie.name=='macstate_session' and cookie.value for cookie in web.cookies)
        code,page,_=web.request('/login'); csrf=re.search(r'name="csrf" value="([a-f0-9]+)"',page).group(1)
        code,_,_=web.request('/login',dict(email='test@macstate.invalid',password=password,csrf=csrf),headers,True)
        assert code==303
        code,audit_page,_=web.request('/administrators'); assert code==200
        assert 'enabled MFA' in audit_page and 'disabled MFA' in audit_page and 'used a recovery code' in audit_page
        assert 'required MFA for all administrators' in audit_page and 'made administrator MFA optional' in audit_page
        assert all(recovery not in audit_page for recovery in recovery_codes)
        audit_check=run(['exec','-T','database','psql','-U','macstate','-d','macstate','-tA','-c',"""
            SELECT (count(*) FILTER (WHERE action='mfa_enabled'))=1
              AND (count(*) FILTER (WHERE action='mfa_disabled'))=1
              AND (count(*) FILTER (WHERE action='recovery_code_used'))=5
              AND (count(*) FILTER (WHERE action='mfa_policy_required'))=1
              AND (count(*) FILTER (WHERE action='mfa_policy_optional'))=1
              AND (count(*) FILTER (WHERE action NOT IN ('mfa_enabled','mfa_disabled','recovery_code_used',
                'mfa_policy_required','mfa_policy_optional')))=0
            FROM administrator_access_history;
            """]).stdout.strip()
        assert audit_check=='t', 'MFA security actions were not recorded as expected'
        print('PASS: administrator history records MFA changes and recovery use without exposing submitted codes')
        run(['exec','-T','database','psql','-U','macstate','-d','macstate','-c',"""
            INSERT INTO administrator_access_history (target_admin_id, actor_admin_id, action, changed_at)
            SELECT id, id, 'enabled', now() - interval '366 days'
            FROM administrators WHERE email='test@macstate.invalid';
            INSERT INTO administrator_access_history (target_admin_id, actor_admin_id, action)
            SELECT a.id, a.id, 'enabled'
            FROM administrators a CROSS JOIN generate_series(1,10005)
            WHERE a.email='test@macstate.invalid';
            """])
        code,_,_=web.request('/administrators'); assert code==200
        retention_check=run(['exec','-T','database','psql','-U','macstate','-d','macstate','-tA','-c',"""
            SELECT count(*)=10000 AND NOT EXISTS (
              SELECT 1 FROM administrator_access_history WHERE changed_at < now() - interval '365 days'
            ) FROM administrator_access_history;
            """]).stdout.strip()
        assert retention_check=='t', 'Administrator audit history did not enforce its age and row limits'
        print('PASS: administrator history expires events after 365 days and retains at most 10,000 records')
        print('PASS: recovery codes are one-use; password changes invalidate pending challenges; MFA can be disabled with a factor')
        expired_unused=str(uuid.uuid4()); expired_consumed=str(uuid.uuid4())
        run(['exec','-T','database','psql','-U','macstate','-d','macstate','-c',f"""
            INSERT INTO enrollment_tokens (id, label, token_hash, expires_at)
            VALUES ('{expired_unused}', 'expired unused', repeat('a', 64), now() - interval '1 day');
            INSERT INTO enrollment_tokens (id, label, token_hash, expires_at, consumed_at)
            VALUES ('{expired_consumed}', 'expired consumed', repeat('b', 64), now() - interval '1 day', now());
            """])
        code,page,_=web.request('/'); assert code==200; csrf=re.search(r'name="csrf" value="([a-f0-9]+)"',page).group(1)
        code,page,_=web.request('/enrollments',dict(csrf=csrf,label='Self-host test'),headers,True); assert code==200
        token_retention=run(['exec','-T','database','psql','-U','macstate','-d','macstate','-tA','-c',f"""
            SELECT (SELECT count(*) FROM enrollment_tokens WHERE id='{expired_unused}')=0
               AND (SELECT count(*) FROM enrollment_tokens WHERE id='{expired_consumed}' AND consumed_at IS NOT NULL)=1
               AND to_regclass('public.enrollment_tokens_expired_unconsumed_idx') IS NOT NULL;
            """]).stdout.strip()
        assert token_retention=='t', 'Expired unused enrollment-token cleanup removed retry state or missed its index'
        print('PASS: expired unused enrollment tokens are pruned while consumed enrollment retry state is preserved')
        token=re.search(r'id="enrollment-token">([a-f0-9]{64})</code>',page).group(1)
        credential=secrets.token_hex(32); request=dict(token=token,name='Self-host test Mac',platformVersion='macOS',deviceToken=credential)
        code,body,_=api.request('/api/v1/enroll',request); assert code==200
        device=json.loads(body); assert device['deviceToken']==credential
        code,body,_=api.request('/api/v1/enroll',request); assert code==200 and json.loads(body)['deviceID']==device['deviceID']
        code,revoked_page,_=web.request('/enrollments',dict(csrf=csrf,label='Revoked test token'),headers,True); assert code==200
        revoked_token=re.search(r'id="enrollment-token">([a-f0-9]{64})</code>',revoked_page).group(1)
        revoked_hash=hashlib.sha256(revoked_token.encode()).hexdigest()
        revoked_id=run(['exec','-T','database','psql','-U','macstate','-d','macstate','-tA','-c',
                        "SELECT id FROM enrollment_tokens WHERE token_hash='"+revoked_hash+"';"]).stdout.strip()
        assert revoked_id
        code,_,_=web.request('/enrollments/'+revoked_id+'/revoke',dict(csrf=csrf),headers,True); assert code==303
        assert run(['exec','-T','database','psql','-U','macstate','-d','macstate','-tA','-c',
                    "SELECT count(*) FROM enrollment_tokens WHERE id='"+revoked_id+"';"]).stdout.strip()=='0'
        print('PASS: revoking an unused enrollment token removes its stored token hash')
        retired_token_page=web.request('/enrollments',dict(csrf=csrf,label='Retired device'),headers,True)
        assert retired_token_page[0]==200
        retired_token=re.search(r'id="enrollment-token">([a-f0-9]{64})</code>',retired_token_page[1]).group(1)
        retired_credential=secrets.token_hex(32)
        code,retired_body,_=api.request('/api/v1/enroll',dict(token=retired_token,name='Retired test Mac',
            platformVersion='macOS',deviceToken=retired_credential)); assert code==200
        retired=json.loads(retired_body); retired_id=str(uuid.UUID(retired['deviceID']))
        code,_,_=web.request('/devices/'+retired_id+'/revoke',dict(csrf=csrf),headers,True); assert code==303
        retired_retry_state=run(['exec','-T','database','psql','-U','macstate','-d','macstate','-tA','-c',
            "SELECT count(*) FROM enrollment_tokens WHERE device_id='"+retired_id+"';"]).stdout.strip()
        assert retired_retry_state=='0', 'Revoked device retained enrollment token data'
        code,_,_=api.request('/api/v1/policy',headers={'Authorization':'Bearer '+retired_credential}); assert code==401
        code,confirmation,_=web.request('/devices/'+retired_id+'/delete'); assert code==200 and 'enrollment retry record' in confirmation
        code,_,_=web.request('/devices/'+retired_id+'/delete',dict(csrf=csrf,confirmation='delete'),headers,True); assert code==303
        assert run(['exec','-T','database','psql','-U','macstate','-d','macstate','-tA','-c',
                    "SELECT count(*) FROM devices WHERE id='"+retired_id+"';"]).stdout.strip()=='0'
        print('PASS: revoking a device removes its enrollment retry state; confirmed deletion removes the device record')
        run(['exec','-T','database','psql','-U','macstate','-d','macstate','-c',
             'UPDATE posture_policy SET require_filevault=true, require_firewall=true;'])
        batch=dict(batchID=str(uuid.uuid4()),observedAt=datetime.datetime.now(datetime.timezone.utc).isoformat().replace('+00:00','Z'),
            policy=dict(identifier='managed-file-v1',revision=1),
            report=dict(protocolVersion=1,agentVersion='0.1.0',observation=dict(compliant=True,reasons=[]),repaired=False,events=[],
                posture=dict(macOSVersion='15.4',hardwareModel='MacBookPro18,2',fileVault='unknown',firewall='unknown',
                    probeDiagnostics=dict(hardwareModel='reported',fileVault='timedOut',firewall='outputTooLarge'))))
        auth={'Authorization':'Bearer '+credential}
        for _ in range(2):
            code,body,_=api.request('/api/v1/check-ins',batch,auth); assert code==200 and json.loads(body)['batchID'].lower()==batch['batchID'].lower()
        code,summary_body,_=web.request('/alerts/summary'); assert code==200
        original_fingerprint=json.loads(summary_body)['fingerprint']
        changed_batch=dict(batch)
        changed_batch['batchID']=str(uuid.uuid4())
        changed_batch['observedAt']=datetime.datetime.now(datetime.timezone.utc).isoformat().replace('+00:00','Z')
        changed_batch['report']=dict(batch['report'])
        changed_batch['report']['posture']=dict(batch['report']['posture'])
        changed_batch['report']['posture']['probeDiagnostics']=dict(batch['report']['posture']['probeDiagnostics'])
        changed_batch['report']['posture']['probeDiagnostics']['fileVault']='commandFailed'
        changed_batch['report']['agentVersion']='0.2.0'
        code,_,_=api.request('/api/v1/check-ins',changed_batch,auth); assert code==200
        version_history=run(['exec','-T','database','psql','-U','macstate','-d','macstate','-tA','-c',
            "SELECT latest_report::jsonb->'postureChanges' @> '[{\"field\":\"MacState agent version\",\"previous\":\"0.1.0\",\"current\":\"0.2.0\"}]' FROM devices WHERE id='"+device['deviceID']+"';"]).stdout.strip()
        assert version_history=='t', 'A reported MacState agent upgrade was not retained in device history'
        print('PASS: device history records a reported MacState agent upgrade across check-ins')
        code,summary_body,_=web.request('/alerts/summary'); assert code==200
        updated_fingerprint=json.loads(summary_body)['fingerprint']
        assert updated_fingerprint!=original_fingerprint, 'A changed probe failure did not change the fleet alert fingerprint'
        # Exercise the real backup command while the certificate file is bad:
        # recovery must not depend on HTTPS being healthy. The running proxy
        # retains its existing mounted certificate inode in this fixture.
        saved_certificate=(directory/'tls.crt').read_bytes()
        try:
            invalid_certificate=path/'invalid-cert'; invalid_certificate.write_text('invalid'); os.chmod(invalid_certificate,0o600)
            os.replace(invalid_certificate,directory/'tls.crt')
            backup_directory=directory/'backups'; backup_directory.mkdir(mode=0o700)
            old_archive=backup_directory/'macstate-20000101T000000Z-00000001.dump'
            old_archive.write_bytes(b'old fixture'); os.chmod(old_archive,0o600)
            verified=subprocess.run([sys.executable,str(root/'scripts/selfhost-backup.py'),'--config',str(directory/'config.env'),
                                     '--retention-count','1'],
                                    check=True,capture_output=True,text=True,timeout=240,env=hostile)
        finally:
            restored_certificate=path/'restored-cert'; restored_certificate.write_bytes(saved_certificate); os.chmod(restored_certificate,0o600)
            os.replace(restored_certificate,directory/'tls.crt')
        match=re.search(r'^Restore-verified database backup: (.+)$',verified.stdout,re.MULTILINE)
        assert match, 'Backup command did not report a verified archive'
        archive=Path(match.group(1)); assert archive.is_file() and archive.stat().st_mode & 0o777 == 0o600
        assert not old_archive.exists() and len(list(backup_directory.glob('macstate-*.dump')))==1, \
            'Retention did not keep exactly the newly restore-verified archive'
        try:
            rehearsal=subprocess.run([sys.executable,str(root/'scripts/selfhost-restore-rehearsal.py'),
                                      '--config',str(directory/'config.env'),'--archive',str(archive)],
                                     check=True,capture_output=True,text=True,timeout=240,env=hostile)
        except subprocess.CalledProcessError as error:
            detail=(error.stderr or error.stdout or '').strip()
            raise RuntimeError('Isolated restore rehearsal failed: '+detail[-4000:]) from error
        recovery_match=re.search(r'^Restore rehearsal succeeded in database: (macstate_recovery_[a-z0-9_]+)$',
                                 rehearsal.stdout,re.MULTILINE)
        assert recovery_match, 'Restore rehearsal did not report its isolated database'
        rehearsal_db=recovery_match.group(1)
        assert run(['exec','-T','database','psql','-U','macstate','-d',rehearsal_db,'-tA','-c',
                    "SELECT (SELECT count(*)=1 FROM posture_policy) AND (SELECT count(*)>=1 FROM administrators) AND (SELECT count(*)=1 FROM administrator_mfa_policy WHERE required=false) AND (SELECT count(*)=1 FROM devices WHERE id='"+str(uuid.UUID(device['deviceID']))+"');"]).stdout.strip()=='t'
        assert run(['exec','-T','database','psql','-U','macstate','-d','postgres','-tA','-c',
                    "SELECT count(*) FROM pg_database WHERE datname='macstate';"]).stdout.strip()=='1'
        run(['exec','-T','database','dropdb','-U','macstate','--if-exists','--force',rehearsal_db])
        assert run(['exec','-T','database','psql','-U','macstate','-d','postgres','-tA','-c',
                    "SELECT count(*) FROM pg_database WHERE left(datname,16)='macstate_verify_';"]).stdout.strip()=='0'
        # Independently restore the published archive and inspect an enrolled device.
        restore_db='macstate_restore_'+uuid.uuid4().hex
        run(['exec','-T','database','createdb','-U','macstate',restore_db])
        try:
            with archive.open('rb') as source:
                subprocess.run(compose+['exec','-T','database','pg_restore','-U','macstate','-d',restore_db,
                                        '--exit-on-error','--no-owner','--no-privileges'],stdin=source,check=True,timeout=120,env=hostile)
            query="SELECT count(*) FROM devices WHERE id='"+str(uuid.UUID(device['deviceID']))+"';"
            assert run(['exec','-T','database','psql','-U','macstate','-d',restore_db,'-tA','-c',query]).stdout.strip()=='1'
        finally:
            run(['exec','-T','database','dropdb','-U','macstate','--if-exists','--force',restore_db])
        if agent:
            # A real agent must refuse this test-only certificate, without consuming its token.
            code,page,_=web.request('/enrollments',dict(csrf=csrf,label='Untrusted certificate'),headers,True); assert code==200
            untrusted=re.search(r'id="enrollment-token">([a-f0-9]{64})</code>',page).group(1)
            agent_dir=path/'untrusted-agent'; payload=dict(serverURL=origin,token=untrusted,name='Untrusted Mac',cliPath='/usr/bin/false')
            result=subprocess.run([str(agent),'enroll','--directory',str(agent_dir)],input=json.dumps(payload),text=True,capture_output=True,timeout=45)
            assert result.returncode!=0 and ('-1202' in result.stderr or 'certificate' in result.stderr.lower())
            assert not (agent_dir/'credential.json').exists()
            sql="SELECT count(*) FROM enrollment_tokens WHERE token_hash='"+__import__('hashlib').sha256(untrusted.encode()).hexdigest()+"' AND consumed_at IS NULL;"
            assert run(['exec','-T','database','psql','-U','macstate','-d','macstate','-tA','-c',sql]).stdout.strip()=='1'
        # Start a second independent server process on the private network.
        # One client alternates requests between both processes with the same
        # network identity; PostgreSQL must enforce one shared login bucket.
        primary_info=json.loads(subprocess.check_output(['docker','inspect',ids['control']],text=True))[0]
        network_names=list(primary_info['NetworkSettings']['Networks'])
        private_network=next(name for name in network_names if name.endswith('_private'))
        secondary='macstate-rate-secondary-'+uuid.uuid4().hex[:10]
        extra_containers.append(secondary)
        database_secret=directory/'database-url'; password_secret=directory/'admin-password'
        webhook_secret=directory/'alert-webhook-secret'
        mfa_secret=directory/'mfa-encryption-key'
        secondary_command=['docker','run','--detach','--name',secondary,'--network',private_network,
            '--network-alias','control-secondary','--user',f'{os.getuid()}:{os.getgid()}',
            '--read-only','--tmpfs','/tmp:rw,nosuid,nodev,noexec,size=16m,mode=1777',
            '--cap-drop','ALL','--security-opt','no-new-privileges','--pids-limit','256',
            '--mount',f'type=bind,src={database_secret},dst=/run/secrets/database_url,readonly',
            '--mount',f'type=bind,src={password_secret},dst=/run/secrets/admin_password,readonly',
            '--mount',f'type=bind,src={webhook_secret},dst=/run/secrets/alert_webhook_secret,readonly',
            '--mount',f'type=bind,src={mfa_secret},dst=/run/secrets/mfa_encryption_key,readonly',
            '--env','DATABASE_URL_FILE=/run/secrets/database_url',
            '--env','ADMIN_EMAIL=test@macstate.invalid',
            '--env','ADMIN_PASSWORD_FILE=/run/secrets/admin_password',
            '--env','ALERT_WEBHOOK_SECRET_FILE=/run/secrets/alert_webhook_secret',
            '--env','ADMIN_MFA_ENCRYPTION_KEY_FILE=/run/secrets/mfa_encryption_key',
            '--env','PUBLIC_ORIGIN='+origin,'--env','BIND_HOST=0.0.0.0','--env','PORT=8080',
            '--env','VAPOR_ENV=production',args.image]
        subprocess.run(secondary_command,check=True,capture_output=True,text=True,timeout=45)
        client_code="""
import http.client, sys, time
for host in ('control','control-secondary'):
    last_error=None
    for _ in range(60):
        try:
            connection=http.client.HTTPConnection(host,8080,timeout=2)
            connection.request('GET','/health')
            response=connection.getresponse(); response.read(); connection.close()
            if response.status==200: break
            last_error=f'{host} returned {response.status}'
        except Exception as error:
            last_error=str(error)
        time.sleep(0.5)
    else:
        raise AssertionError(f'{host} did not become ready: {last_error}')
statuses=[]
for index in range(31):
    host='control' if index % 2 == 0 else 'control-secondary'
    connection=http.client.HTTPConnection(host,8080,timeout=5)
    connection.request('POST','/login','csrf=x&email=x&password=x',{
        'Content-Type':'application/x-www-form-urlencoded','Origin':'https://wrong.invalid'})
    response=connection.getresponse(); statuses.append(response.status); response.read(); connection.close()
assert statuses[:30]==[403]*30 and statuses[30]==429, statuses
"""
        client_result=subprocess.run(['docker','run','--rm','--network',private_network,'python:3.12-alpine',
                        'python3','-c',client_code],capture_output=True,text=True,timeout=90)
        assert client_result.returncode==0, 'Cross-process rate-limit check failed: '+client_result.stderr[-2000:]
        assert run(['exec','-T','database','psql','-U','macstate','-d','macstate','-tA','-c',
            "SELECT count(*) FROM request_rate_limits WHERE identity_hash !~ '^[0-9a-f]{64}$';"]).stdout.strip()=='0'
        print('PASS: PostgreSQL shares one hashed login limit across two independent server processes')
        # The three successful enrollment API requests above (including the
        # retry after the lost response) used this same proxy bucket. Rotating
        # untrusted forwarding headers must not evade the remaining quota.
        invalid=dict(token='0'*64,name='Invalid test',platformVersion='macOS')
        for index in range(27):
            forged={'X-Real-IP':f'203.0.113.{index+1}','X-Forwarded-For':f'203.0.113.{index+1}'}
            assert api.request('/api/v1/enroll',invalid,forged)[0]==401
        assert api.request('/api/v1/enroll',invalid,{'X-Real-IP':'203.0.113.99'})[0]==429
        # A mistaken renewal must be rejected before recreating the proxy.
        # All files here belong to this disposable project.
        wrong_config=path/'wrong.cnf'
        wrong_config.write_text('[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=localhost\n[ext]\nsubjectAltName=DNS:wrong.invalid\n')
        wrong_cert=path/'wrong.crt'; wrong_key=path/'wrong.key'
        subprocess.run(['/usr/bin/openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','90',
                        '-config',str(wrong_config),'-keyout',str(wrong_key),'-out',str(wrong_cert)],
                       check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        old_cert=(directory/'tls.crt').read_bytes(); old_key=(directory/'tls.key').read_bytes()
        try:
            os.chmod(wrong_cert,0o600); os.chmod(wrong_key,0o600)
            os.replace(wrong_cert,directory/'tls.crt'); os.replace(wrong_key,directory/'tls.key')
            blocked=subprocess.run(compose+['up','-d','--no-deps','--force-recreate','proxy'],
                                   capture_output=True,text=True,timeout=60,env=hostile)
            assert blocked.returncode!=0 and 'does not match the HTTPS origin' in blocked.stderr
            assert run(['ps','-q','proxy']).stdout.strip()==ids['proxy'], 'Invalid renewal replaced the running proxy'
            with urllib.request.urlopen(origin+'/health',context=context,timeout=3) as response:
                assert response.read()==b'macstate-control-plane'
        finally:
            for name,data in [('tls.crt',old_cert),('tls.key',old_key)]:
                restored=path/('restore-'+name); restored.write_bytes(data); os.chmod(restored,0o600)
                os.replace(restored,directory/name)
        print('PASS: mismatched renewal was rejected without recreating the running proxy')
        # Replace the mounted files by rename, then recreate the proxy to
        # pick up the new file inodes, as the renewal instructions require.
        next_cert=path/'next.crt'; next_key=path/'next.key'
        subprocess.run(['/usr/bin/openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','90',
                        '-config',str(openssl_config),'-keyout',str(next_key),'-out',str(next_cert)],
                       check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        os.chmod(next_cert,0o600); os.chmod(next_key,0o600)
        os.replace(next_cert,directory/'tls.crt'); os.replace(next_key,directory/'tls.key')
        run(['up','-d','--no-deps','--force-recreate','proxy'])
        new_context=wait()
        try:
            urllib.request.urlopen(origin+'/health',context=context,timeout=3)
            raise AssertionError('Proxy still served the previous TLS certificate')
        except urllib.error.URLError as error: assert isinstance(error.reason,ssl.SSLCertVerificationError)
        with urllib.request.urlopen(origin+'/health',context=new_context,timeout=3) as response:
            assert response.read()==b'macstate-control-plane'
        # Exercise the documented upgrade sequence against this disposable deployment.
        # The image tag is this test's unique tag and its database volume is disposable.
        backup=upgrade_module.upgrade(directory/'config.env',ca_file=str(directory/'tls.crt'))
        assert backup.is_file()
        context=wait(); restored=Web(context)
        # Also verify a plain service restart preserves the device record.
        run(['down']); run(['up','-d']); context=wait(); restored=Web(context)
        code,page,_=restored.request('/login'); csrf=re.search(r'name="csrf" value="([a-f0-9]+)"',page).group(1)
        code,_,_=restored.request('/login',dict(email='test@macstate.invalid',password=(directory/'admin-password').read_text(),csrf=csrf),headers,True); assert code==303
        code,page,_=restored.request('/devices/'+device['deviceID'])
        assert code==200 and 'Self-host test Mac' in page
        assert 'FileVault: command failed' in page
        assert 'Firewall: output exceeded 1 KiB limit' in page
        assert 'FileVault status is unknown (command failed)' in page
        assert 'Firewall status is unknown (output exceeded 1 KiB limit)' in page
        code,alerts,_=restored.request('/alerts?category=security')
        assert code==200 and 'FileVault status is unknown (command failed)' in alerts
        assert 'Confirm the macOS status command is available' in alerts
        # Exercise all timeline consumers at the CSV export's 10,000-device
        # limit. A single SQL set insert keeps this integration test fast and
        # the disposable database is removed by this script's finally block.
        baseline_devices=int(run(['exec','-T','database','psql','-U','macstate','-d','macstate','-tA','-c',
                                  'SELECT count(*) FROM devices;']).stdout.strip())
        scale_count=10_000-baseline_devices
        assert scale_count>0
        run(['exec','-T','database','psql','-U','macstate','-d','macstate','-v','ON_ERROR_STOP=1','-c',
             "INSERT INTO devices (id,name,platform_version,token_hash,enrolled_at) "
             "SELECT md5('fleet-scale-'||n)::uuid,'Fleet scale '||lpad(n::text,5,'0'),'15.0',"
             "md5('fleet-token-'||n)||md5('fleet-token-suffix-'||n),"
             "'2020-01-01 00:00:00+00'::timestamptz+(n/100)*interval '1 second' "
             f'FROM generate_series(0,{scale_count-1}) AS scale(n);'])
        index_def=run(['exec','-T','database','psql','-U','macstate','-d','macstate','-tA','-c',
                       "SELECT indexdef FROM pg_indexes WHERE schemaname='public' AND indexname='devices_enrollment_timeline_idx';"]).stdout.strip()
        assert 'enrolled_at' in index_def and 'id' in index_def, index_def
        expected_devices=int(run(['exec','-T','database','psql','-U','macstate','-d','macstate','-tA','-c',
                                  'SELECT count(*) FROM devices;']).stdout.strip())
        assert expected_devices==baseline_devices+scale_count==10_000
        last_page=(expected_devices+99)//100
        started=time.monotonic()
        code,last_dashboard,_=restored.request('/?page='+str(last_page))
        dashboard_seconds=time.monotonic()-started
        assert code==200 and 'Fleet scale 00000' in last_dashboard, 'Last dashboard page skipped the oldest device'
        started=time.monotonic()
        code,inventory,_=restored.request('/inventory.csv')
        inventory_seconds=time.monotonic()-started
        inventory_rows=list(csv.reader(io.StringIO(inventory)))
        inventory_ids=[row[0] for row in inventory_rows[1:]]
        assert code==200 and len(inventory_rows)==expected_devices+1 and len(set(inventory_ids))==expected_devices, \
            'Keyset inventory export skipped or duplicated a device'
        started=time.monotonic()
        code,last_alerts,_=restored.request('/alerts?page='+str(last_page))
        alerts_seconds=time.monotonic()-started
        assert code==200 and 'Fleet scale 00000' in last_alerts, 'Last alert page skipped the oldest device'
        print(f'PASS: 10,000-device dashboard, alert, and CSV traversal preserved the oldest device; '
              f'last dashboard {dashboard_seconds:.2f}s, CSV {inventory_seconds:.2f}s, alerts {alerts_seconds:.2f}s')
        print('PASS: private self-host stack enforces HTTPS, preserves its database across restart, and supports retryable enrollment')
        print('PASS: restore-verified backup worked with broken TLS; isolated rehearsal verified an enrolled device and left active DB config unchanged')
        print('PASS: proxy recreation picked up a renewed certificate and key')
        print('PASS: one-command upgrade made a restore-verified backup, rebuilt the image, and retained enrolled device data')
        print('PASS: forged forwarding headers cannot bypass the shared enrollment rate limit')
        if agent:
            print('PASS: untrusted TLS is rejected by the real Mac agent without consuming its token')
    finally:
        cleanup_failures=[]
        for name in extra_containers:
            try: subprocess.run(['docker','rm','--force',name],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True)
            except (OSError,subprocess.SubprocessError): cleanup_failures.append(name)
        if created:
            cleanup=subprocess.run(compose+['down','-v','--remove-orphans'],capture_output=True,text=True,timeout=180,env=hostile)
            if cleanup.returncode: print('Manual cleanup required for temporary Compose project '+project,file=sys.stderr)
            if cleanup.returncode and sys.exc_info()[0] is None: raise RuntimeError('Temporary Compose cleanup failed')
        if cleanup_failures:
            print('Manual cleanup required for temporary containers: '+', '.join(cleanup_failures),file=sys.stderr)
            if sys.exc_info()[0] is None: raise RuntimeError('Temporary rate-limit test container cleanup failed')
