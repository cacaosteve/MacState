#!/usr/bin/env python3
"""Produce install artifacts. No system changes; Python 3 is a build dependency."""
import argparse, json, os, pathlib, plistlib, re, subprocess, time
from launchd_jobs import policy_service_job
p = argparse.ArgumentParser()
p.add_argument('--lab', action='store_true')
p.add_argument('--lab-directory', help='Use an isolated local directory for lab artifacts and daemon')
p.add_argument('--lab-service-name', help='Use a fresh launchd Mach service name for this lab run')
a = p.parse_args()
if a.lab_directory and not a.lab: p.error('--lab-directory requires --lab')
if a.lab_service_name and not a.lab: p.error('--lab-service-name requires --lab')
root = pathlib.Path(__file__).resolve().parent.parent
stage = root / '.stage'
def pin(binary):
    result = subprocess.run(['/usr/bin/codesign', '-dvvvv', str(binary)], check=True,
                            capture_output=True, text=True)
    match = re.search(r'^CDHash=([0-9a-f]{40})$', result.stderr, re.M)
    if not match: raise SystemExit('No valid code directory hash found')
    return 'cdhash H"' + match[1] + '"'
if a.lab:
    name = a.lab_service_name or f'dev.macstate.lab.{os.getuid()}.{time.time_ns()}.{os.getpid()}'
    pattern = rf'dev\.macstate\.lab\.{os.getuid()}\.[0-9]+\.[0-9]+'
    if not re.fullmatch(pattern, name):
        p.error('--lab-service-name must contain this UID, a timestamp, and a PID')
    destination = pathlib.Path(a.lab_directory).expanduser() if a.lab_directory else stage / 'lab'
    if not destination.is_absolute(): p.error('--lab-directory must be an absolute path')
    state = destination / 'state'
    state.mkdir(parents=True, exist_ok=True, mode=0o700)
    daemon = destination / 'macstated' if a.lab_directory else stage / 'bin/macstated'
    client = destination / 'macstate' if a.lab_directory else stage / 'bin/macstate'
    config = destination / 'config.json'
else:
    name = 'dev.macstate.agent'
    destination = stage / 'system'
    state = pathlib.Path('/Library/Application Support/MacState/state')
    daemon = pathlib.Path('/Library/PrivilegedHelperTools/dev.macstate.macstated')
    config = pathlib.Path('/Library/Application Support/MacState/config.json')
destination.mkdir(parents=True, exist_ok=True)
configuration = dict(serviceName=name, stateDirectory=str(state), allowedUID=os.getuid(),
                     clientRequirement=pin(client if a.lab else stage / 'bin/macstate'),
                     serverRequirement=pin(stage / 'bin/macstated'), intervalSeconds=10)
(destination / 'config.json').write_text(json.dumps(configuration, indent=2) + '\n')
job = policy_service_job(name, str(daemon), str(config), system=not a.lab)
(destination / (name + '.plist')).write_bytes(plistlib.dumps(job))
print('Prepared ' + str(destination))
