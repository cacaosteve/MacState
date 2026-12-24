#!/usr/bin/env python3
"""Report self-hosted MacState service, HTTPS, certificate, and webhook status."""
import argparse
import datetime as dt
import importlib.util
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request

root=Path(__file__).resolve().parent.parent
CERTIFICATE_RENEWAL_WARNING_DAYS=30
spec=importlib.util.spec_from_file_location('macstate_selfhost_compose',root/'scripts/selfhost-compose.py')
compose=importlib.util.module_from_spec(spec); spec.loader.exec_module(compose)
backup_spec=importlib.util.spec_from_file_location('macstate_selfhost_backup_schedule',root/'scripts/selfhost-backup-schedule.py')
backup_schedule=importlib.util.module_from_spec(backup_spec); backup_spec.loader.exec_module(backup_schedule)

def scheduled_backup_status(directory, *, runner=subprocess.run, now=None):
    if sys.platform!='darwin' and not sys.platform.startswith('linux'):
        return {'available':False,'configured':None,'healthy':None,
                'detail':'Scheduled backup status is available only on macOS and Linux hosts.'}
    target=(backup_schedule.agent_path() if sys.platform=='darwin'
            else backup_schedule.systemd_timer_path())
    try:
        loaded,detail,backup_ok=backup_schedule.status(path=target,backup_directory=directory,
                                                       run=runner,now=now)
        configured=os.path.lexists(target)
        return {'available':True,'configured':configured,'healthy':bool(loaded and backup_ok),
                'detail':detail}
    except (OSError,ValueError,subprocess.SubprocessError):
        return {'available':True,'configured':os.path.lexists(target),'healthy':False,
                'detail':'Could not safely read scheduled backup status.'}

def parse_compose_status(output):
    value=output.strip()
    if not value: return []
    try: decoded=json.loads(value)
    except json.JSONDecodeError:
        decoded=[json.loads(line) for line in value.splitlines() if line.strip()]
    if isinstance(decoded,dict): decoded=[decoded]
    if not isinstance(decoded,list) or not all(isinstance(item,dict) for item in decoded):
        raise ValueError('Unexpected Compose status output')
    services=[]
    for item in decoded:
        service=item.get('Service') or item.get('service')
        state=item.get('State') or item.get('state')
        health=item.get('Health') or item.get('health') or ''
        if service and state:
            services.append({'service':str(service),'state':str(state).lower(),
                             'health':str(health).lower()})
    return sorted(services,key=lambda item:item['service'])

def certificate_expiry(path, *, run=subprocess.run):
    result=run(['openssl','x509','-in',str(path),'-noout','-enddate'],check=True,
               capture_output=True,text=True,timeout=15)
    value=result.stdout.strip()
    if not value.startswith('notAfter='): raise ValueError('Certificate expiry is unavailable')
    return dt.datetime.strptime(value.removeprefix('notAfter='),'%b %d %H:%M:%S %Y %Z').replace(tzinfo=dt.timezone.utc)

def presented_certificate_expiry(origin, *, timeout=5):
    parsed=urllib.parse.urlsplit(origin)
    host=parsed.hostname
    if not host: raise ValueError('HTTPS origin has no hostname')
    port=parsed.port or 443
    context=ssl.create_default_context()
    with socket.create_connection((host,port),timeout=timeout) as raw:
        with context.wrap_socket(raw,server_hostname=host) as connection:
            value=connection.getpeercert().get('notAfter')
    if not value: raise ValueError('Presented TLS certificate expiry is unavailable')
    return dt.datetime.fromtimestamp(ssl.cert_time_to_seconds(value),dt.timezone.utc)

def probe_health(origin, *, ca_file=None, timeout=5):
    context=ssl.create_default_context(cafile=str(ca_file) if ca_file else None)
    try:
        with urllib.request.urlopen(origin+'/health',context=context,timeout=timeout) as response:
            return response.status==200 and response.read(128)==b'macstate-control-plane', 'healthy'
    except urllib.error.HTTPError as error:
        return False, 'HTTP '+str(error.code)
    except ssl.SSLCertVerificationError:
        return False, 'TLS trust or hostname verification failed'
    except (urllib.error.URLError,TimeoutError,OSError):
        return False, 'endpoint is unreachable or returned invalid TLS'

def collect(config, *, runner=subprocess.run, health=probe_health, now=None, ca_file=None,
            peer_certificate=presented_certificate_expiry, backup_check=scheduled_backup_status):
    path,values=compose.load_config(config)
    command=[sys.executable,str(root/'scripts/selfhost-compose.py'),'--config',str(path),
             '--','ps','--format','json']
    try:
        result=runner(command,check=True,capture_output=True,text=True,timeout=15)
        services=parse_compose_status(result.stdout)
        compose_error=None
    except (OSError,subprocess.SubprocessError,ValueError,json.JSONDecodeError):
        services=[]; compose_error='could not read Compose service state'
    reachable,health_detail=health(values['MACSTATE_PUBLIC_ORIGIN'],ca_file=ca_file)
    automatic_tls=values['MACSTATE_TLS_MODE']=='automatic'
    warning_days=7 if automatic_tls else CERTIFICATE_RENEWAL_WARNING_DAYS
    try:
        expires=(peer_certificate(values['MACSTATE_PUBLIC_ORIGIN']) if automatic_tls else
                 certificate_expiry(path.parent/'tls.crt',run=runner))
        current=now or dt.datetime.now(dt.timezone.utc)
        remaining=(expires-current).days
        renewal_due=expires-current <= dt.timedelta(days=warning_days)
        certificate={'expires':expires.isoformat().replace('+00:00','Z'),'daysRemaining':remaining,
                     'valid':remaining>=0,'renewalDue':renewal_due,
                     'renewalWarningDays':warning_days,'renewalMode':'automatic' if automatic_tls else 'manual'}
    except (OSError,subprocess.SubprocessError,ValueError):
        certificate={'expires':None,'daysRemaining':None,'valid':False,'renewalDue':True,
                     'renewalWarningDays':warning_days,'renewalMode':'automatic' if automatic_tls else 'manual'}
    webhook_url=values.get('MACSTATE_ALERT_WEBHOOK_URL')
    if webhook_url:
        try:
            compose.validate_webhook(webhook_url,compose.read_webhook_secret(path.parent).decode('utf-8'))
            webhook={'enabled':True,'valid':True}
        except (OSError,UnicodeError,ValueError): webhook={'enabled':True,'valid':False}
    else:
        webhook={'enabled':False,'valid':True}
    backup=backup_check(path.parent,runner=runner,now=now)
    required={'database','control','proxy'}
    by_name={item['service']:item for item in services}
    containers_ok=(required.issubset(by_name) and all(by_name[name]['state']=='running' for name in required)
                   and by_name['database']['health']=='healthy')
    return {'project':values['MACSTATE_PROJECT_NAME'],'services':services,
            'composeError':compose_error,'httpsHealthy':reachable,'healthDetail':health_detail,
            'certificate':certificate,'webhook':webhook,'backup':backup,
            'ok':compose_error is None and containers_ok and reachable and certificate['valid']
                 and not certificate['renewalDue'] and webhook['valid']}

def render(report):
    lines=['MacState deployment: '+report['project']]
    if report['composeError']:
        lines.append('Containers: '+report['composeError'])
    else:
        lines.append('Containers:')
        found={item['service'] for item in report['services']}
        for name in ('database','control','proxy'):
            item=next((value for value in report['services'] if value['service']==name),None)
            if item is None: lines.append('  '+name+': not created')
            else:
                detail=' ('+item['health']+')' if item['health'] else ''
                lines.append('  '+name+': '+item['state']+detail)
        for item in report['services']:
            if item['service'] not in {'database','control','proxy'}:
                lines.append('  '+item['service']+': '+item['state'])
    lines.append('HTTPS health: '+('healthy' if report['httpsHealthy'] else report['healthDetail']))
    cert=report['certificate']
    if cert['renewalMode']=='automatic':
        if cert['expires'] is None: lines.append('TLS certificate: unable to inspect the live Caddy certificate')
        elif not cert['valid']: lines.append('TLS certificate: expired ('+cert['expires']+')')
        elif cert['renewalDue']:
            lines.append('TLS certificate: Caddy renewal needs attention; expires in '+str(cert['daysRemaining'])+' days')
        else: lines.append('TLS certificate: Caddy manages renewal; expires in '+str(cert['daysRemaining'])+' days')
    elif cert['expires'] is None: lines.append('TLS certificate: unable to read expiry')
    elif not cert['valid']: lines.append('TLS certificate: expired ('+cert['expires']+')')
    elif cert['renewalDue']:
        lines.append('TLS certificate: renewal due; expires in '+str(cert['daysRemaining'])+' days ('+cert['expires']+')')
    else: lines.append('TLS certificate: expires in '+str(cert['daysRemaining'])+' days ('+cert['expires']+')')
    hook=report['webhook']
    lines.append('Alert webhook: '+('enabled; private secret valid' if hook['enabled'] and hook['valid'] else
                                   'enabled; secret invalid' if hook['enabled'] else 'disabled'))
    backup=report['backup']
    if not backup['available']:
        lines.append('Scheduled backup: status unavailable on this host (macOS LaunchAgent or Linux systemd user timer required)')
    elif not backup['configured']:
        lines.append('Scheduled backup: not installed ('+backup['detail'].replace('\n','; ')+')')
    else:
        lines.append('Scheduled backup: '+('healthy' if backup['healthy'] else 'attention needed')+
                     ' ('+backup['detail'].replace('\n','; ')+')')
    lines.append('Overall: '+('ready' if report['ok'] else 'attention needed'))
    return '\n'.join(lines)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config',required=True,help='Path to the private deployment config.env')
    parser.add_argument('--ca-file',help='Optional PEM CA file for a private or test HTTPS certificate')
    parser.add_argument('--json',action='store_true',help='Print machine-readable status')
    args=parser.parse_args()
    report=collect(args.config,ca_file=args.ca_file)
    print(json.dumps(report,indent=2,sort_keys=True) if args.json else render(report))
    return 0 if report['ok'] else 1

if __name__=='__main__':
    try: sys.exit(main())
    except (OSError,RuntimeError,ValueError,UnicodeError) as error:
        print('Status check failed:',str(error),file=sys.stderr); sys.exit(2)
