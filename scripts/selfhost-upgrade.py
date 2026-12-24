#!/usr/bin/env python3
"""Back up, build, and readiness-check a self-hosted MacState server upgrade."""

import argparse
import importlib.util
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parent.parent


def load_script(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


compose = load_script('macstate_selfhost_compose', 'selfhost-compose.py')
status = load_script('macstate_selfhost_status', 'selfhost-status.py')


class UpgradeFailure(RuntimeError):
    def __init__(self, message, backup=None):
        super().__init__(message)
        self.backup = backup


def verified_archive_path(stdout):
    match = re.search(r'^Restore-verified database backup: (.+)$', stdout or '', re.MULTILINE)
    if not match:
        raise UpgradeFailure('Backup command completed without a verified archive path; the deployment was not changed')
    archive = Path(match.group(1))
    try:
        info = archive.lstat()
    except OSError as error:
        raise UpgradeFailure('Pre-upgrade backup was reported but is missing; the deployment was not changed') from error
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.getuid()
            or info.st_mode & 0o077):
        raise UpgradeFailure('Pre-upgrade archive is not a private regular file; the deployment was not changed')
    return archive


def upgrade(config, *, ca_file=None, pull_image=False, runner=subprocess.run, health=status.probe_health,
            sleep=time.sleep, attempts=60, interval=2):
    path, values = compose.load_config(config)
    origin = values['MACSTATE_PUBLIC_ORIGIN']
    ready, detail = health(origin, ca_file=ca_file)
    if not ready:
        raise UpgradeFailure(f'Current deployment is not ready ({detail}); fix it before upgrading')

    backup_command = [sys.executable, str(ROOT / 'scripts/selfhost-backup.py'), '--config', str(path),
                      '--retention-count', '14']
    try:
        backup_result = runner(backup_command, check=True, capture_output=True, text=True, timeout=6 * 60 * 60)
        archive = verified_archive_path(backup_result.stdout)
    except UpgradeFailure:
        raise
    except (OSError, subprocess.SubprocessError) as error:
        raise UpgradeFailure('Restore-verified pre-upgrade backup failed; the deployment was not changed') from error

    try:
        if pull_image:
            runner(['docker', 'pull', values['MACSTATE_SERVER_IMAGE']], check=True, timeout=60 * 60)
        else:
            runner(['docker', 'build', '-f', str(ROOT / 'Server/Dockerfile'), '-t', values['MACSTATE_SERVER_IMAGE'], str(ROOT)],
                   check=True, timeout=60 * 60)
    except (OSError, subprocess.SubprocessError) as error:
        operation = 'pull' if pull_image else 'build'
        raise UpgradeFailure(f'Image {operation} failed; the existing deployment was not restarted', archive) from error

    command = [sys.executable, str(ROOT / 'scripts/selfhost-compose.py'), '--config', str(path), '--', 'up', '-d']
    try:
        runner(command, check=True, timeout=180)
    except (OSError, subprocess.SubprocessError) as error:
        raise UpgradeFailure('Compose could not start the upgraded image; inspect service logs before recovery', archive) from error

    last_detail = 'endpoint did not respond'
    for attempt in range(attempts):
        ready, last_detail = health(origin, ca_file=ca_file)
        if ready:
            return archive
        if attempt + 1 < attempts:
            sleep(interval)
    raise UpgradeFailure(f'Upgrade did not become ready ({last_detail}). The pre-upgrade database backup is {archive}; '
                         'no automatic database rollback was attempted.', archive)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', required=True, help='Path to the private deployment config.env')
    parser.add_argument('--ca-file', help='Optional PEM CA file for a private or test HTTPS certificate')
    parser.add_argument('--pull-image', action='store_true',
                        help='Pull the image already selected in config.env instead of building from this checkout')
    args = parser.parse_args()
    try:
        archive = upgrade(args.config, ca_file=args.ca_file, pull_image=args.pull_image)
    except UpgradeFailure as error:
        print('Self-host upgrade failed:', str(error), file=sys.stderr)
        if error.backup:
            print('Restore-verified backup retained:', error.backup, file=sys.stderr)
        return 1
    print('Self-host upgrade is ready.')
    print('Pre-upgrade backup:', archive)
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, ValueError, RuntimeError, UnicodeError, subprocess.SubprocessError) as error:
        print('Self-host upgrade failed:', str(error), file=sys.stderr)
        sys.exit(1)
