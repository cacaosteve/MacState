#!/usr/bin/env python3
"""Produce install artifacts. No system changes; Python 3 is a build dependency."""
import argparse, json, os, pathlib, plistlib, re, subprocess
p = argparse.ArgumentParser()
p.add_argument('--lab', action='store_true')
a = p.parse_args()
root = pathlib.Path(__file__).resolve().parent.parent
stage = root / '.stage'
def pin(binary):
    result = subprocess.run(['/usr/bin/codesign', '-dvvvv', str(binary)], check=True,
                            capture_output=True, text=True)
    match = re.search(r'^CDHash=([0-9a-f]{40})$', result.stderr, re.M)
    if not match: raise SystemExit('No valid code directory hash found')
    return 'cdhash H"' + match[1] + '"'
if a.lab:
    name = 'dev.macstate.lab.' + str(os.getuid())
    destination = stage / 'lab'
    state = destination / 'state'
    state.mkdir(parents=True, exist_ok=True, mode=0o700)
    daemon = stage / 'bin/macstated'
    config = destination / 'config.json'
else:
    name = 'dev.macstate.agent'
    destination = stage / 'system'
    state = pathlib.Path('/Library/Application Support/MacState/state')
    daemon = pathlib.Path('/Library/PrivilegedHelperTools/dev.macstate.macstated')
    config = pathlib.Path('/Library/Application Support/MacState/config.json')
destination.mkdir(parents=True, exist_ok=True)
configuration = dict(serviceName=name, stateDirectory=str(state), allowedUID=os.getuid(),
                     clientRequirement=pin(stage / 'bin/macstate'),
                     serverRequirement=pin(stage / 'bin/macstated'), intervalSeconds=10)
(destination / 'config.json').write_text(json.dumps(configuration, indent=2) + '\n')
job = dict(Label=name, ProgramArguments=[str(daemon), '--config', str(config)],
           MachServices={name: True}, RunAtLoad=True, KeepAlive=True,
           ThrottleInterval=10, ProcessType='Background')
if not a.lab: job['UserName'] = 'root'; job['GroupName'] = 'wheel'
(destination / (name + '.plist')).write_bytes(plistlib.dumps(job))
print('Prepared ' + str(destination))
