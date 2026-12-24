#!/usr/bin/python3
"""Validate the fixed configuration and launchd job before privileged installation."""
import json
from pathlib import Path
import plistlib
import re
import sys


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('Duplicate configuration key')
        result[key] = value
    return result


def verify(stage):
    stage = Path(stage)
    with (stage / 'config.json').open('rb') as source:
        config_bytes = source.read(16385)
    with (stage / 'job.plist').open('rb') as source:
        job_bytes = source.read(16385)
    if len(config_bytes) > 16384 or len(job_bytes) > 16384:
        raise ValueError('Prepared artifacts are too large')
    config = json.loads(config_bytes, object_pairs_hook=unique_object)
    job = plistlib.loads(job_bytes)
    keys = {'serviceName', 'stateDirectory', 'allowedUID', 'intervalSeconds', 'clientRequirement', 'serverRequirement'}
    if not isinstance(config, dict) or set(config) != keys:
        raise ValueError('Unexpected configuration fields')
    if config['serviceName'] != 'dev.macstate.agent' or config['stateDirectory'] != '/Library/Application Support/MacState/state':
        raise ValueError('Unexpected policy target')
    if type(config['allowedUID']) is not int or not 0 <= config['allowedUID'] <= 0xffffffff:
        raise ValueError('Invalid operator UID')
    if type(config['intervalSeconds']) is not int or not 2 <= config['intervalSeconds'] <= 3600:
        raise ValueError('Invalid reconciliation interval')
    for key in ['clientRequirement', 'serverRequirement']:
        if not isinstance(config[key], str) or not re.fullmatch(r'cdhash H"[0-9a-fA-F]{40}"', config[key]):
            raise ValueError('Invalid code signature pin')
    expected = dict(Label='dev.macstate.agent',
                    ProgramArguments=['/Library/PrivilegedHelperTools/dev.macstate.macstated', '--config',
                                      '/Library/Application Support/MacState/config.json'],
                    MachServices={'dev.macstate.agent': True}, RunAtLoad=True, KeepAlive=True,
                    ThrottleInterval=10, UserName='root', GroupName='wheel')
    if job != expected or type(job.get('RunAtLoad')) is not bool or type(job.get('KeepAlive')) is not bool \
            or type(job.get('ThrottleInterval')) is not int or type(job.get('MachServices', {}).get('dev.macstate.agent')) is not bool:
        raise ValueError('Unexpected launchd job')


if __name__ == '__main__':
    try:
        if len(sys.argv) != 2: raise ValueError('Expected a staged directory')
        verify(sys.argv[1])
    except (OSError, ValueError, TypeError, KeyError, plistlib.InvalidFileException) as error:
        print('Prepared install is invalid: ' + str(error), file=sys.stderr)
        sys.exit(1)
