#!/usr/bin/env python3
"""Run Compose for one private MacState deployment with isolated settings."""
import argparse
import base64
import binascii
import importlib.util
import os
from pathlib import Path
import re
import stat
import sys
import urllib.parse

root=Path(__file__).resolve().parent.parent
spec=importlib.util.spec_from_file_location('macstate_selfhost_init',root/'scripts/selfhost-init.py')
init=importlib.util.module_from_spec(spec); spec.loader.exec_module(init)
KEYS={'MACSTATE_PROJECT_NAME','MACSTATE_DEPLOY_DIR','MACSTATE_UID','MACSTATE_GID','MACSTATE_SERVER_IMAGE',
      'MACSTATE_ADMIN_EMAIL','MACSTATE_PUBLIC_ORIGIN','MACSTATE_BIND_ADDRESS','MACSTATE_PORT'}
OPTIONAL_KEYS={'MACSTATE_TLS_MODE'}
WEBHOOK_KEYS={'MACSTATE_ALERT_WEBHOOK_URL'}
COMMANDS={'up','down','ps','logs','stop','start','restart','exec','run','config','images','pull'}

def load_config(path):
    path=Path(path).absolute()
    init.require_private(path.parent,directory=True); init.require_private(path)
    secret_path=path.parent/'alert-webhook-secret'
    if not secret_path.exists():
        try: init.write_private(path.parent,'alert-webhook-secret',b'')
        except FileExistsError: pass
    init.require_private(secret_path)
    mfa_key_path=path.parent/'mfa-encryption-key'
    if not mfa_key_path.exists():
        try: init.write_private(path.parent,'mfa-encryption-key',base64.b64encode(os.urandom(32)))
        except FileExistsError: pass
    init.require_private(mfa_key_path)
    data=path.read_bytes()
    if len(data)>16384: raise ValueError('Configuration file is too large')
    values={}
    for line in data.decode('utf-8').splitlines():
        match=re.fullmatch(r"([A-Z_]+)='([^'\\]*)'",line)
        if not match or match.group(1) in values or match.group(1) not in KEYS | OPTIONAL_KEYS | WEBHOOK_KEYS:
            raise ValueError('Configuration file has invalid or duplicate settings')
        values[match.group(1)]=match.group(2)
    if not KEYS.issubset(values) or set(values)-KEYS not in (set(),WEBHOOK_KEYS,OPTIONAL_KEYS,OPTIONAL_KEYS|WEBHOOK_KEYS):
        raise ValueError('Configuration file is incomplete or has unknown settings')
    values.setdefault('MACSTATE_TLS_MODE','manual')
    if values['MACSTATE_TLS_MODE'] not in {'manual','automatic'}:
        raise ValueError('TLS mode must be manual or automatic')
    if Path(values['MACSTATE_DEPLOY_DIR']).absolute()!=path.parent:
        raise ValueError('Configuration must stay in its own deployment directory')
    if values['MACSTATE_UID']!=str(os.getuid()) or values['MACSTATE_GID']!=str(os.getgid()) or os.getuid()==0:
        raise ValueError('Run as the non-root account that created this deployment')
    if not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,62}',values['MACSTATE_PROJECT_NAME']):
        raise ValueError('Invalid Compose project name')
    try:
        port=int(values['MACSTATE_PORT']); init.ipaddress.IPv4Address(values['MACSTATE_BIND_ADDRESS'])
        if not 1<=port<=65535: raise ValueError
        if init.validate_origin(values['MACSTATE_PUBLIC_ORIGIN'],port)!=values['MACSTATE_PUBLIC_ORIGIN']: raise ValueError
    except ValueError:
        raise ValueError('Invalid listen address, port, or HTTPS origin') from None
    if not re.fullmatch(r'[^\s@]{1,200}@[^\s@]{1,53}',values['MACSTATE_ADMIN_EMAIL']): raise ValueError('Invalid administrator email')
    if not re.fullmatch(r'[A-Za-z0-9._/:@-]+',values['MACSTATE_SERVER_IMAGE']): raise ValueError('Invalid server image name')
    if WEBHOOK_KEYS.issubset(values): validate_webhook_url(values['MACSTATE_ALERT_WEBHOOK_URL'])
    if values['MACSTATE_TLS_MODE']=='automatic':
        init.automatic_tls_requirements(values['MACSTATE_PUBLIC_ORIGIN'],values['MACSTATE_ADMIN_EMAIL'],
                                        int(values['MACSTATE_PORT']),values['MACSTATE_BIND_ADDRESS'])
    return path,values

def validate_webhook_url(url):
    try:
        parsed=urllib.parse.urlsplit(url)
        if (not url or len(url.encode())>2048 or parsed.scheme.lower()!='https' or not parsed.hostname or
            parsed.username is not None or parsed.password is not None or parsed.fragment or
            any(ord(character)<0x21 or ord(character)==0x7f for character in url)):
            raise ValueError
        _=parsed.port
        init.quoted(url)
    except (ValueError,UnicodeError):
        raise ValueError('Webhook URL must use HTTPS and contain no credentials or fragment') from None

def validate_webhook(url, secret):
    validate_webhook_url(url)
    try:
        if not 32<=len(secret.encode())<=4096 or '\0' in secret: raise ValueError
        init.quoted(secret)
    except (ValueError,UnicodeError):
        raise ValueError('Webhook settings require an HTTPS URL and a 32–4096 byte secret') from None

def read_webhook_secret(directory):
    path=Path(directory)/'alert-webhook-secret'
    descriptor=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    try:
        info=os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or info.st_uid!=os.getuid() or info.st_mode&0o077 or info.st_size>4096:
            raise ValueError('Webhook secret file must be private and no larger than 4096 bytes')
        chunks=[]; remaining=4097
        while remaining:
            chunk=os.read(descriptor,min(4096,remaining))
            if not chunk: break
            chunks.append(chunk); remaining-=len(chunk)
        data=b''.join(chunks)
        if len(data)>4096: raise ValueError('Webhook secret file must be private and no larger than 4096 bytes')
        return data
    finally: os.close(descriptor)

def atomic_private_replace(directory, name, payload):
    directory=Path(directory).absolute()
    init.require_private(directory,directory=True)
    directory_fd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
    temporary='.'+name+'.'+os.urandom(12).hex()
    try:
        try:
            before=os.stat(name,dir_fd=directory_fd,follow_symlinks=False)
            init.require_private(directory/name)
        except FileNotFoundError:
            before=None
        descriptor=os.open(temporary,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,
                           0o600,dir_fd=directory_fd)
        try:
            with os.fdopen(descriptor,'wb',closefd=False) as stream:
                stream.write(payload); stream.flush(); os.fsync(stream.fileno())
        finally: os.close(descriptor)
        init.require_private(directory/temporary)
        try: current=os.stat(name,dir_fd=directory_fd,follow_symlinks=False)
        except FileNotFoundError: current=None
        if before is None:
            if current is not None: raise ValueError('Private file changed while being updated')
        elif current is None or (current.st_dev,current.st_ino)!=(before.st_dev,before.st_ino):
            raise ValueError('Private file changed while being updated')
        os.replace(temporary,name,src_dir_fd=directory_fd,dst_dir_fd=directory_fd)
        os.fsync(directory_fd)
    finally:
        try: os.unlink(temporary,dir_fd=directory_fd)
        except FileNotFoundError: pass
        os.close(directory_fd)

def update_webhook_config(config, url=None, secret=None):
    path,values=load_config(config)
    if url is None and secret is not None: raise ValueError('Webhook URL and secret must be set or removed together')
    if url is not None:
        if secret is None: raise ValueError('Webhook URL and secret must be set or removed together')
        validate_webhook(url,secret)
    directory=path.parent
    lines=path.read_text(encoding='utf-8').splitlines()
    retained=[line for line in lines if line.split('=',1)[0] not in WEBHOOK_KEYS]
    if url is not None: retained.append('MACSTATE_ALERT_WEBHOOK_URL='+init.quoted(url))
    payload=('\n'.join(retained)+'\n').encode()
    if url is not None:
        atomic_private_replace(directory,'alert-webhook-secret',secret.encode())
        atomic_private_replace(directory,path.name,payload)
    else:
        atomic_private_replace(directory,path.name,payload)
        atomic_private_replace(directory,'alert-webhook-secret',b'')

def environment(source):
    # Shell variables otherwise override --env-file and can redirect a
    # command to another project or expose the proxy on another interface.
    return {key:value for key,value in source.items() if not key.startswith(('MACSTATE_','COMPOSE_'))}

def validate_database_secrets(directory):
    for name in ['database-password','database-url']:
        init.require_private(directory/name)
    def read_secret(path, limit):
        with path.open('rb') as source: data=source.read(limit+1)
        if not data or len(data)>limit: raise ValueError('Invalid database secret file')
        return data.decode('utf-8')
    password=read_secret(directory/'database-password',1024)
    url=urllib.parse.urlsplit(read_secret(directory/'database-url',8192))
    try:
        if (url.scheme!='postgres' or url.hostname!='database' or url.port!=5432 or
            url.username!='macstate' or urllib.parse.unquote(url.password or '')!=password or
            url.path!='/macstate' or url.query!='sslmode=disable' or url.fragment): raise ValueError
    except ValueError:
        raise ValueError('Database secret files do not describe the same local database') from None

def read_mfa_encryption_key(directory):
    path=Path(directory)/'mfa-encryption-key'
    descriptor=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    try:
        info=os.fstat(descriptor)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or info.st_uid!=os.getuid() or
            info.st_mode&0o077 or not 1<=info.st_size<=128):
            raise ValueError('MFA encryption key file must be private and at most 128 bytes')
        init.require_private(path)
        chunks=[]; remaining=129
        while remaining:
            chunk=os.read(descriptor,min(128,remaining))
            if not chunk: break
            chunks.append(chunk); remaining-=len(chunk)
        data=b''.join(chunks)
        if not 1<=len(data)<=128:
            raise ValueError('MFA encryption key file must be private and at most 128 bytes')
        return data
    finally: os.close(descriptor)

def validate_secrets(directory, origin, webhook_url=None, tls_mode='manual', admin_email=None):
    validate_database_secrets(directory)
    for name in ['admin-password','alert-webhook-secret','mfa-encryption-key']:
        init.require_private(directory/name)
    key=read_mfa_encryption_key(directory)
    try:
        decoded=base64.b64decode(key,validate=True)
        if len(decoded)!=32 or base64.b64encode(decoded)!=key: raise ValueError
    except (ValueError,binascii.Error):
        raise ValueError('MFA encryption key must be canonical base64 for exactly 32 bytes') from None
    webhook_secret=read_webhook_secret(directory)
    if webhook_url:
        try: decoded_secret=webhook_secret.decode('utf-8')
        except UnicodeError: raise ValueError('Webhook settings require an HTTPS URL and a 32–4096 byte secret') from None
        validate_webhook(webhook_url,decoded_secret)
    elif webhook_secret:
        raise ValueError('Remove the unused webhook secret with selfhost-webhook.py disable')
    if tls_mode=='automatic':
        init.require_private(directory/'Caddyfile')
        init.require_private(directory/'caddy-data',directory=True)
        if not admin_email: raise ValueError('Automatic TLS needs the configured administrator email')
        expected=init.render_caddyfile(origin,admin_email)
        if (directory/'Caddyfile').read_bytes()!=expected:
            raise ValueError('Caddy configuration does not match the protected deployment settings')
    else:
        for name in ['tls.crt','tls.key']: init.require_private(directory/name)
        certificate=init.pem(directory/'tls.crt')
        init.validate_tls(certificate,init.pem(directory/'tls.key'))
        init.validate_certificate_hostname(certificate,origin)

def compose_files(values):
    common=root/'Server/compose.selfhost.yaml'
    overlay=root/('Server/compose.selfhost-automatic.yaml' if values['MACSTATE_TLS_MODE']=='automatic'
                  else 'Server/compose.selfhost-manual.yaml')
    return [str(common),str(overlay)]

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config',required=True,help='Path to the deployment config.env')
    parser.add_argument('command',nargs=argparse.REMAINDER)
    args=parser.parse_args(); command=args.command
    if command and command[0]=='--': command=command[1:]
    if not command or command[0] not in COMMANDS: raise ValueError('Choose a supported Compose command, such as up, ps, logs, or stop')
    path,values=load_config(args.config)
    if command[0] in {'up','start','restart'}:
        validate_secrets(path.parent,values['MACSTATE_PUBLIC_ORIGIN'],values.get('MACSTATE_ALERT_WEBHOOK_URL'),
                         values['MACSTATE_TLS_MODE'],values['MACSTATE_ADMIN_EMAIL'])
    docker=['docker','compose','--project-name',values['MACSTATE_PROJECT_NAME'],'--env-file',str(path)]
    for compose_file in compose_files(values): docker += ['-f',compose_file]
    docker += command
    os.execvpe('docker',docker,environment(os.environ))

if __name__=='__main__':
    try: main()
    except (OSError,ValueError,RuntimeError,UnicodeError) as error:
        print('Compose launch failed:',str(error),file=sys.stderr); sys.exit(1)
