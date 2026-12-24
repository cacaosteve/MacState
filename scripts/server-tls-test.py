#!/usr/bin/env python3
"""Test HTTPS termination on loopback with disposable containers and database.

The self-signed test certificate is trusted only by this process. No system
trust, production account, existing database, or public port is changed.
"""
import datetime
import hashlib
import http.client
import http.cookiejar
import ipaddress
import itertools
import json
import os
from pathlib import Path
import plistlib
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

root = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(root / 'scripts'))
from dev_paths import development_directory
agent=root/'.stage/bin/macstatesync'
if not agent.is_file() or not os.access(agent,os.X_OK):
    raise SystemExit('Build signed lab helpers first with ./scripts/build.sh in a disposable checkout')
subprocess.run(['/usr/bin/codesign','--verify','--strict',str(agent)],check=True,capture_output=True)
config = json.loads((root / '.local/runtime.json').read_text())
compose = ['docker','compose','--env-file',str(root/'.local/postgres.env'),'-f',str(root/'Server/compose.yaml'),'exec','-T','postgres']
run_id = uuid.uuid4().hex
network='macstate-tls-'+run_id; server='macstate-tls-server-'+run_id; proxy='macstate-tls-proxy-'+run_id
backup_db='macstate_test_'+run_id
with socket.socket() as sock:
    sock.bind(('127.0.0.1',0)); port=sock.getsockname()[1]
origin=f'https://localhost:{port}'
url=urllib.parse.urlsplit(config['DATABASE_URL']); auth=url.netloc.rsplit('@',1)[0]
database_url=urllib.parse.urlunsplit((url.scheme,auth+'@host.docker.internal:'+str(url.port),'/'+backup_db,url.query,''))
test_config=dict(DATABASE_URL=database_url,PUBLIC_ORIGIN=origin,BIND_HOST='0.0.0.0',PORT='8080',
                 ADMIN_EMAIL='test@macstate.invalid',ADMIN_PASSWORD=secrets.token_urlsafe(24))
if any(any(c in value for c in '\r\n\0') for value in test_config.values()): raise RuntimeError('Invalid test configuration')
created_db=created_network=server_started=proxy_started=False
clients=[]
try:
    subprocess.run(compose+['createdb','-U','macstate',backup_db],check=True); created_db=True
    subprocess.run(['docker','network','create',network],check=True,stdout=subprocess.DEVNULL); created_network=True
    ipam=json.loads(subprocess.check_output(['docker','network','inspect','--format','{{json .IPAM.Config}}',network],text=True))
    ipv4=next(item for item in ipam if ':' not in item['Subnet'])
    gateway=ipaddress.ip_address(ipv4['Gateway'])
    server_ip,proxy_ip=map(str,itertools.islice((ip for ip in ipaddress.ip_network(ipv4['Subnet']).hosts() if ip != gateway),2))
    test_config['TRUSTED_PROXY_IP']=proxy_ip
    with tempfile.TemporaryDirectory(prefix='tls-test-',dir=development_directory()) as directory:
        path=Path(directory)
        env_file=path/'server.env'; env_file.write_text(''.join(f'{k}={v}\n' for k,v in test_config.items())); os.chmod(env_file,0o600)
        openssl_config=path/'openssl.cnf'
        openssl_config.write_text('[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=localhost\n[ext]\nsubjectAltName=DNS:localhost\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,digitalSignature,keyEncipherment,keyCertSign\nextendedKeyUsage=serverAuth\n')
        certificate=path/'tls.crt'; key=path/'tls.key'
        subprocess.run(['/usr/bin/openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1',
                        '-config',str(openssl_config),'-keyout',str(key),'-out',str(certificate)],
                       check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        os.chmod(key,0o600)
        nginx_config=path/'nginx.conf'; nginx_config.write_bytes((root/'Server/nginx-test.conf').read_bytes())
        subprocess.run(['docker','run','--detach','--rm','--name',server,'--network',network,'--ip',server_ip,'--network-alias','control',
                        '--read-only','--tmpfs','/tmp:rw,nosuid,nodev,noexec,size=16m','--cap-drop','ALL',
                        '--security-opt','no-new-privileges','--memory','768m','--cpus','2',
                        '--env-file',str(env_file),'macstate-server:local-validation'],check=True,stdout=subprocess.DEVNULL)
        server_started=True
        ports=json.loads(subprocess.check_output(['docker','inspect','--format','{{json .NetworkSettings.Ports}}',server],text=True))
        assert not any(ports.values()), 'Backend unexpectedly published a host port'
        subprocess.run(['docker','run','--detach','--name',proxy,'--network',network,'--ip',proxy_ip,'--network-alias','proxy',
                        '--read-only','--tmpfs','/tmp:rw,nosuid,nodev,noexec,size=16m,mode=1777',
                        '--user',f'{os.getuid()}:{os.getgid()}','--cap-drop','ALL','--security-opt','no-new-privileges',
                        '-p',f'127.0.0.1:{port}:8443','--mount',f'type=bind,src={path},dst=/run/macstate,readonly',
                        '--entrypoint','nginx','nginx:alpine','-c','/run/macstate/nginx.conf','-g','daemon off;'],
                       check=True,stdout=subprocess.DEVNULL)
        proxy_started=True
        trusted=ssl.create_default_context(cafile=str(certificate))
        for _ in range(120):
            state=subprocess.run(['docker','inspect','--format','{{.State.Running}}',proxy],capture_output=True,text=True)
            if state.returncode != 0 or state.stdout.strip() != 'true':
                logs=subprocess.run(['docker','logs',proxy],capture_output=True,text=True).stderr
                raise RuntimeError('HTTPS proxy exited during startup: '+logs[-1500:])
            try:
                with urllib.request.urlopen(origin+'/health',context=trusted,timeout=2) as response:
                    if response.read()==b'macstate-control-plane': break
            except (OSError,urllib.error.URLError): time.sleep(.25)
        else: raise RuntimeError('HTTPS test proxy did not become healthy')
        try:
            urllib.request.urlopen(origin+'/health',timeout=3)
            raise AssertionError('System trust unexpectedly accepted the temporary certificate')
        except urllib.error.URLError as error:
            assert isinstance(error.reason,ssl.SSLCertVerificationError)
        try:
            urllib.request.urlopen(f'https://127.0.0.1:{port}/health',context=trusted,timeout=3)
            raise AssertionError('Certificate hostname mismatch was accepted')
        except urllib.error.URLError as error:
            assert isinstance(error.reason,ssl.SSLCertVerificationError)
        conn=http.client.HTTPSConnection('localhost',port,context=trusted,timeout=5)
        conn.connect(); assert conn.sock.version() in ('TLSv1.2','TLSv1.3'); conn.close()
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self,*args,**kwargs): return None
        class Web:
            def __init__(self):
                self.cookies=http.cookiejar.CookieJar()
                self.opener=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.cookies),
                                                        urllib.request.HTTPSHandler(context=trusted),NoRedirect())
            def request(self,route,body=None,headers=None,form=False):
                headers=dict(headers or {})
                if body is not None:
                    headers['Content-Type']='application/x-www-form-urlencoded' if form else 'application/json'
                    body=(urllib.parse.urlencode(body) if form else json.dumps(body)).encode()
                req=urllib.request.Request(origin+route,data=body,headers=headers)
                try:
                    with self.opener.open(req,timeout=20) as response: return response.status,response.read().decode(),response.headers
                except urllib.error.HTTPError as error: return error.code,error.read().decode(),error.headers
        web=Web(); unauth=Web(); origin_header={'Origin':origin}
        code,login,headers=web.request('/login'); assert code==200
        csrf=re.search(r'name="csrf" value="([a-f0-9]+)"',login).group(1)
        assert any(cookie.secure for cookie in web.cookies), 'HTTPS login CSRF cookie was not Secure'
        assert 'no-store' in headers.get('Cache-Control','')
        code,_,_=web.request('/login',dict(email=test_config['ADMIN_EMAIL'],password=test_config['ADMIN_PASSWORD'],csrf=csrf),origin_header,form=True)
        assert code==303 and any(cookie.name=='macstate_session' and cookie.secure for cookie in web.cookies)
        code,page,_=web.request('/'); assert code==200
        csrf=re.search(r'name="csrf" value="([a-f0-9]+)"',page).group(1)
        assert web.request('/enrollments',dict(csrf=csrf,label='HTTPS test'),{'Origin':'https://wrong.invalid'},form=True)[0]==403
        def sql(statement):
            return subprocess.run(compose+['psql','-U','macstate','-d',backup_db,'-tA','-v','ON_ERROR_STOP=1'],
                                  input=statement,text=True,capture_output=True,check=True).stdout.strip()
        code,page,_=web.request('/enrollments',dict(csrf=csrf,label='Untrusted agent TLS'),origin_header,form=True); assert code==200
        untrusted_token=re.search(r'id="enrollment-token">([a-f0-9]{64})</code>',page).group(1)
        agent_dir=path/'untrusted-agent'
        agent_input=dict(serverURL=origin,token=untrusted_token,name='Untrusted test Mac',cliPath='/usr/bin/false')
        result=subprocess.run([str(agent),'enroll','--directory',str(agent_dir)],
                              input=json.dumps(agent_input),text=True,capture_output=True,timeout=40,
                              env={'PATH':'/usr/bin:/bin:/usr/sbin:/sbin','HOME':str(Path.home())})
        assert result.returncode != 0 and ('-1202' in result.stderr or 'certificate' in result.stderr.lower()), \
            'The real agent did not report an untrusted certificate'
        assert not (agent_dir/'credential.json').exists(), 'Agent saved a credential after TLS rejection'
        token_hash=hashlib.sha256(untrusted_token.encode()).hexdigest()
        assert sql("SELECT count(*) FROM enrollment_tokens WHERE token_hash='"+token_hash+"' AND consumed_at IS NULL;")=='1'
        code,page,_=web.request('/enrollments',dict(csrf=csrf,label='HTTPS test'),origin_header,form=True); assert code==200
        enrollment=re.search(r'id="enrollment-token">([a-f0-9]{64})</code>',page).group(1)
        code,body,_=unauth.request('/api/v1/enroll',dict(token=enrollment,name='TLS test Mac',platformVersion='macOS')); assert code==200
        device=json.loads(body); headers={'Authorization':'Bearer '+device['deviceToken']}
        batch=dict(batchID=str(uuid.uuid4()),observedAt=datetime.datetime.now(datetime.timezone.utc).isoformat().replace('+00:00','Z'),
                   policy=dict(identifier='managed-file-v1',revision=1),
                   report=dict(protocolVersion=1,observation=dict(compliant=True,reasons=[]),repaired=False,events=[]))
        assert unauth.request('/api/v1/check-ins',batch)[0]==401
        for _ in range(2):
            code,body,_=unauth.request('/api/v1/check-ins',batch,headers); assert code==200 and json.loads(body)['batchID'].lower()==batch['batchID'].lower()
        assert sql("SELECT count(*) FROM check_in_receipts WHERE device_id='"+str(uuid.UUID(device['deviceID']))+"' AND batch_id='"+str(uuid.UUID(batch['batchID']))+"';")=='1'
        assert web.request('/logout',dict(csrf=csrf),origin_header,form=True)[0]==303
        assert web.request('/')[0]==303
        client_code = r"""
import http.client, socket, ssl, sys
origin=sys.argv[1]
context=ssl.create_default_context(cafile='/run/macstate/tls.crt')
statuses=[]
for i in range(31):
    conn=http.client.HTTPSConnection('localhost',8443,context=context,timeout=5)
    conn.sock=context.wrap_socket(socket.create_connection(('proxy',8443),5),server_hostname='localhost')
    conn.request('POST','/login',body='csrf=x&email=x&password=x',headers={
        'Content-Type':'application/x-www-form-urlencoded','Origin':origin,
        'X-Real-IP':f'203.0.113.{i+1}'})
    response=conn.getresponse(); statuses.append(response.status); response.read(); conn.close()
assert statuses[:30]==[403]*30 and statuses[30]==429, statuses
"""
        for number in range(2):
            name=f'macstate-tls-client-{run_id}-{number}'
            subprocess.run(['docker','run','--detach','--name',name,'--network',network,
                            '--read-only','--user',f'{os.getuid()}:{os.getgid()}',
                            '--cap-drop','ALL','--security-opt','no-new-privileges',
                            '--mount',f'type=bind,src={path},dst=/run/macstate,readonly',
                            '--entrypoint','/bin/sleep','python:3.12-alpine','180'],
                           check=True,stdout=subprocess.DEVNULL)
            clients.append(name)
        for name in clients:
            subprocess.run(['docker','exec',name,'python3','-c',client_code,origin],check=True)
        print('PASS: separate proxied clients have independent rate limits; forged client headers cannot bypass them')
        print('PASS: isolated HTTPS proxy verified certificate and hostname, Secure cookies, origin checks, enrollment and deduplicated check-in')
        print('PASS: real Mac agent rejected the untrusted certificate without consuming its enrollment token')
finally:
    already_failed=sys.exc_info()[0] is not None; failures=[]
    def cleanup(label,command):
        try: subprocess.run(command,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True)
        except (OSError,subprocess.SubprocessError): failures.append(label)
    for name in clients: cleanup('container '+name,['docker','rm','--force',name])
    if proxy_started: cleanup('container '+proxy,['docker','rm','--force',proxy])
    if server_started:
        exists=subprocess.run(['docker','inspect',server],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode==0
        if exists: cleanup('container '+server,['docker','stop','--time','10',server])
    if created_network: cleanup('network '+network,['docker','network','rm',network])
    if created_db: cleanup('database '+backup_db,compose+['dropdb','-U','macstate','--if-exists','--force',backup_db])
    if failures:
        print('Manual cleanup required for: '+', '.join(failures),file=sys.stderr)
        if not already_failed: raise RuntimeError('HTTPS test cleanup failed')
