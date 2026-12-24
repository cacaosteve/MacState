#!/usr/bin/env python3
"""Compare installed XPC status latency with a disposable user-domain service."""
import argparse
import concurrent.futures
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import subprocess
import tempfile
import time
import uuid
from dev_paths import development_directory

root = Path(__file__).resolve().parent.parent
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--rounds', type=int, default=4, choices=range(1, 11))
rounds = parser.parse_args().rounds
cli = root / '.stage/bin/macstate'
daemon = root / '.stage/bin/macstated'
for executable in (cli, daemon):
    if not executable.is_file(): raise SystemExit('Build signed lab helpers first with scripts/build.sh')

def pin(binary):
    result = subprocess.run(['/usr/bin/codesign', '-dvvvv', str(binary)], capture_output=True, text=True, check=True)
    match = re.search(r'^CDHash=([a-f0-9]{40})$', result.stderr, re.M)
    if not match: raise RuntimeError('Could not determine helper signature')
    return 'cdhash H"' + match.group(1) + '"'

def probe(command):
    start = time.monotonic()
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=17)
        elapsed = time.monotonic() - start
        if result.returncode == 0:
            report = json.loads(result.stdout)
            return f'OK {elapsed:.2f}s compliant={report.get("observation", {}).get("compliant")}'
        return f'exit {result.returncode} {elapsed:.2f}s {result.stderr.strip()}'
    except subprocess.TimeoutExpired:
        return f'process exceeded 17s after {time.monotonic() - start:.2f}s'

with tempfile.TemporaryDirectory(prefix='xpc-compare-', dir=development_directory()) as directory:
    path = Path(directory); state = path / 'state'; state.mkdir(mode=0o700)
    local_daemon = path / 'macstated'; shutil.copy2(daemon, local_daemon)
    label = f'dev.macstate.compare.{os.getuid()}.{uuid.uuid4().hex[:12]}'
    domain = f'gui/{os.getuid()}'
    config = path / 'config.json'
    config.write_text(json.dumps(dict(serviceName=label, stateDirectory=str(state), allowedUID=os.getuid(),
                                      clientRequirement=pin(cli), serverRequirement=pin(local_daemon), intervalSeconds=10)))
    job = path / 'job.plist'
    job.write_bytes(plistlib.dumps(dict(Label=label, ProgramArguments=[str(local_daemon), '--config', str(config)],
                                        MachServices={label:True}, RunAtLoad=True, KeepAlive=True, ThrottleInterval=10)))
    try:
        subprocess.run(['/bin/launchctl', 'bootstrap', domain, str(job)], check=True)
        lab = [str(cli), '--lab-config', str(config), 'status']
        ready = probe(lab)
        print('Temporary lab startup:', ready, flush=True)
        if not ready.startswith('OK '):
            raise RuntimeError('Temporary comparison service did not become ready')
        installed = ['/Library/Application Support/MacState/bin/macstate', 'status']
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            for index in range(rounds):
                lab_result = pool.submit(probe, lab)
                installed_result = pool.submit(probe, installed)
                print(f'{index+1}: installed: {installed_result.result()} | lab: {lab_result.result()}', flush=True)
    finally:
        subprocess.run(['/bin/launchctl', 'bootout', domain + '/' + label], capture_output=True)
