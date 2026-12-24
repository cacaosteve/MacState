#!/usr/bin/env python3
"""Switch a compatible manual-TLS deployment to Caddy-managed public TLS."""
import argparse
import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import time

ROOT=Path(__file__).resolve().parent.parent
spec=importlib.util.spec_from_file_location('macstate_selfhost_compose',ROOT/'scripts/selfhost-compose.py')
compose=importlib.util.module_from_spec(spec); spec.loader.exec_module(compose)
init=compose.init

class TLSMigrationFailure(RuntimeError): pass

def activate(config, *, runner=subprocess.run, health=None, sleep=time.sleep, attempts=120, interval=2):
    path,values=compose.load_config(config)
    if values['MACSTATE_TLS_MODE']=='automatic':
        raise ValueError('This deployment already uses automatic TLS')
    init.automatic_tls_requirements(values['MACSTATE_PUBLIC_ORIGIN'],values['MACSTATE_ADMIN_EMAIL'],
                                    int(values['MACSTATE_PORT']),values['MACSTATE_BIND_ADDRESS'])
    compose.validate_secrets(path.parent,values['MACSTATE_PUBLIC_ORIGIN'],
                             values.get('MACSTATE_ALERT_WEBHOOK_URL'),'manual',values['MACSTATE_ADMIN_EMAIL'])
    directory=path.parent
    caddy_data=directory/'caddy-data'
    created_data=False
    if caddy_data.exists() or caddy_data.is_symlink():
        init.require_private(caddy_data,directory=True)
    else:
        os.mkdir(caddy_data,0o700)
        init.require_private(caddy_data,directory=True)
        created_data=True
    caddyfile=directory/'Caddyfile'
    expected=init.render_caddyfile(values['MACSTATE_PUBLIC_ORIGIN'],values['MACSTATE_ADMIN_EMAIL'])
    if caddyfile.exists() or caddyfile.is_symlink():
        init.require_private(caddyfile)
        if caddyfile.read_bytes()!=expected:
            if created_data:
                try: caddy_data.rmdir()
                except OSError: pass
            raise ValueError('Existing Caddyfile does not match the deployment settings')
    else:
        compose.atomic_private_replace(directory,'Caddyfile',expected)
    original=path.read_bytes()
    retained=[line for line in original.decode('utf-8').splitlines()
              if line.split('=',1)[0]!='MACSTATE_TLS_MODE']
    migrated=('\n'.join(retained)+"\nMACSTATE_TLS_MODE='automatic'\n").encode()
    compose.atomic_private_replace(directory,path.name,migrated)
    command=[sys.executable,str(ROOT/'scripts/selfhost-compose.py'),'--config',str(path),
             '--','up','-d','--force-recreate','proxy']
    safe_env=compose.environment(os.environ)
    def launch():
        return runner(command,check=True,capture_output=True,text=True,timeout=180,env=safe_env)
    probe=health or compose_status_health
    try:
        launch()
        last='certificate issuance or HTTPS readiness has not completed'
        for index in range(attempts):
            ready,last=probe(values['MACSTATE_PUBLIC_ORIGIN'])
            if ready: return
            if index+1<attempts: sleep(interval)
    except (OSError,subprocess.SubprocessError,ValueError) as error:
        last='automatic proxy startup failed'
    compose.atomic_private_replace(directory,path.name,original)
    try:
        runner(command,check=True,capture_output=True,text=True,timeout=180,env=safe_env)
        restored,detail=probe(values['MACSTATE_PUBLIC_ORIGIN'])
        if not restored: raise RuntimeError(detail)
    except (OSError,subprocess.SubprocessError,RuntimeError,ValueError) as rollback_error:
        raise TLSMigrationFailure('Automatic TLS did not become ready; the original manual configuration was restored, but its proxy recovery failed. Inspect Compose logs before retrying.') from rollback_error
    raise TLSMigrationFailure('Automatic TLS did not become ready ('+last+'); the original manual configuration and proxy were restored.')

def compose_status_health(origin):
    status_spec=importlib.util.spec_from_file_location('macstate_selfhost_status',ROOT/'scripts/selfhost-status.py')
    status=importlib.util.module_from_spec(status_spec); status_spec.loader.exec_module(status)
    return status.probe_health(origin)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config',required=True,help='Path to the private deployment config.env')
    parser.add_argument('--attempts',type=int,default=120,help='HTTPS readiness attempts (default: 120)')
    parser.add_argument('--interval',type=float,default=2,help='Seconds between readiness attempts (default: 2)')
    args=parser.parse_args()
    if not 1<=args.attempts<=600 or not 0<=args.interval<=30:
        raise ValueError('Readiness attempts must be 1–600 and interval must be 0–30 seconds')
    activate(args.config,attempts=args.attempts,interval=args.interval)
    print('Automatic TLS is active. Caddy manages renewal; verify with scripts/selfhost-status.py.')

if __name__=='__main__':
    try: main()
    except (OSError,ValueError,RuntimeError,UnicodeError,subprocess.SubprocessError) as error:
        print('Automatic TLS activation failed:',str(error),file=sys.stderr); sys.exit(1)
