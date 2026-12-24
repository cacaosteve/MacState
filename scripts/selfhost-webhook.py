#!/usr/bin/env python3
"""Configure or remove a self-hosted MacState alert webhook safely."""
import argparse
import getpass
import importlib.util
from pathlib import Path
import subprocess
import sys

root=Path(__file__).resolve().parent.parent
spec=importlib.util.spec_from_file_location('macstate_selfhost_compose',root/'scripts/selfhost-compose.py')
compose=importlib.util.module_from_spec(spec); spec.loader.exec_module(compose)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config',required=True,help='Path to the private deployment config.env')
    parser.add_argument('action',choices=['configure','disable'])
    args=parser.parse_args()
    path,_=compose.load_config(args.config)
    if args.action=='configure':
        url=input('Webhook HTTPS URL: ').strip()
        secret=getpass.getpass('Webhook secret (32–4096 bytes): ')
        confirmation=getpass.getpass('Confirm webhook secret: ')
        if secret!=confirmation: raise ValueError('Webhook secret entries did not match')
        compose.update_webhook_config(path,url,secret)
        print('Webhook settings saved in the private deployment config.')
    else:
        compose.update_webhook_config(path)
        print('Webhook settings removed from the private deployment config.')
    print('Restarting the control service…')
    try:
        subprocess.run([sys.executable,str(root/'scripts/selfhost-compose.py'),'--config',str(path),
                        '--','up','-d','control'],check=True)
    except subprocess.SubprocessError:
        raise RuntimeError('Settings were saved, but the control service did not restart; rerun the command to retry') from None
    print('Control service restarted. Use Send test event on Fleet alerts to verify delivery.')

if __name__=='__main__':
    try: main()
    except (OSError,ValueError,RuntimeError,UnicodeError,subprocess.SubprocessError) as error:
        print('Webhook configuration failed:',str(error),file=sys.stderr); sys.exit(1)
