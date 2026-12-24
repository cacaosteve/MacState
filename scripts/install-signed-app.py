#!/usr/bin/env python3
"""Install a signed MacState endpoint app as the current user, retaining a rollback copy."""
import argparse
import ctypes
import os
from pathlib import Path
import plistlib
import re
import shutil
import stat
import subprocess
import tempfile

DESTINATION = Path('/Applications/MacState Endpoint Security.app')
DEFAULT_BUNDLE_ID = 'com.nexatrode.macstate'
HELPER_ID = 'dev.macstate.macstatesync'
AT_FDCWD = -2
RENAME_SWAP = 0x2
RENAME_EXCL = 0x4


def command(args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


def directory(path):
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
        raise ValueError(f'Expected a real directory: {path}')


def identity(path):
    result = command(['/usr/bin/codesign', '-dv', '--verbose=4', str(path)], capture_output=True, text=True)
    text = result.stderr
    identifier = re.search(r'^Identifier=(.+)$', text, re.MULTILINE)
    team = re.search(r'^TeamIdentifier=([A-Z0-9]{10})$', text, re.MULTILINE)
    if not identifier or not team:
        raise ValueError('App and helpers must have a valid team signature; ad hoc signing is not sufficient')
    return identifier.group(1), team.group(1)


def entitlements(path):
    result = command(['/usr/bin/codesign', '-d', '--entitlements', ':-', str(path)], capture_output=True)
    value = plistlib.loads(result.stdout)
    if not isinstance(value, dict): raise ValueError('Invalid code-signing entitlements')
    return value


def verify_bundle(bundle, expected_id):
    directory(bundle)
    command(['/usr/bin/codesign', '--verify', '--deep', '--strict', str(bundle)], capture_output=True)
    info = bundle / 'Contents/Info.plist'
    if info.is_symlink() or not info.is_file(): raise ValueError('App Info.plist is unsafe')
    with info.open('rb') as source: metadata = plistlib.load(source)
    if not isinstance(metadata, dict): raise ValueError('App Info.plist is invalid')
    host_id, team = identity(bundle)
    if host_id != expected_id or metadata.get('CFBundleIdentifier') != expected_id or metadata.get('MacStateTeam') != team:
        raise ValueError('App bundle identifier does not match the expected identifier')
    group = team + '.' + expected_id
    host_entitlements = entitlements(bundle)
    host_groups = host_entitlements.get('com.apple.security.application-groups')
    if host_entitlements.get('com.apple.developer.system-extension.install') is not True or \
       not isinstance(host_groups, list) or group not in host_groups:
        raise ValueError('App is missing its system-extension or application-group entitlement')
    helper = bundle / 'Contents/Helpers/macstatesync'
    if helper.is_symlink() or not helper.is_file(): raise ValueError('Fleet helper is unsafe or missing')
    command(['/usr/bin/codesign', '--verify', '--strict', str(helper)], capture_output=True)
    if identity(helper) != (HELPER_ID, team): raise ValueError('Fleet helper identity or team does not match')
    ext_id = expected_id + '.endpoint'
    extension = bundle / 'Contents/Library/SystemExtensions' / (ext_id + '.systemextension')
    directory(extension)
    extension_info = extension / 'Contents/Info.plist'
    if extension_info.is_symlink() or not extension_info.is_file(): raise ValueError('System extension Info.plist is unsafe')
    with extension_info.open('rb') as source: ext_metadata = plistlib.load(source)
    if not isinstance(ext_metadata, dict): raise ValueError('System extension Info.plist is invalid')
    if ext_metadata.get('CFBundleIdentifier') != ext_id or ext_metadata.get('MacStateTeam') != team:
        raise ValueError('System extension bundle identifier or team does not match')
    command(['/usr/bin/codesign', '--verify', '--deep', '--strict', str(extension)], capture_output=True)
    if identity(extension) != (ext_id, team): raise ValueError('System extension identity or team does not match')
    extension_entitlements = entitlements(extension)
    extension_groups = extension_entitlements.get('com.apple.security.application-groups')
    if extension_entitlements.get('com.apple.developer.endpoint-security.client') is not True or \
       not isinstance(extension_groups, list) or group not in extension_groups:
        raise ValueError('System extension is missing its Endpoint Security or application-group entitlement')
    return host_id, team


def rename(source, target, flags):
    lib = ctypes.CDLL(None, use_errno=True)
    function = lib.renameatx_np
    function.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    function.restype = ctypes.c_int
    if function(AT_FDCWD, os.fsencode(source), AT_FDCWD, os.fsencode(target), flags):
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))


def safe_read_job(path, uid):
    try:
        parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        return None
    try:
        parent_info = os.fstat(parent)
        if parent_info.st_uid != uid or parent_info.st_mode & 0o022:
            raise ValueError('Fleet registration directory is unsafe')
        try: fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
        except FileNotFoundError: return None
    finally:
        os.close(parent)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != uid or info.st_nlink != 1 or info.st_mode & 0o022 or info.st_size > 16384:
            raise ValueError('Fleet registration is unsafe; reconnect manually')
        data = b''
        while len(data) <= 16384:
            chunk = os.read(fd, 16385 - len(data))
            if not chunk: break
            data += chunk
        if len(data) > 16384: raise ValueError('Fleet registration is too large')
        job = plistlib.loads(data)
        if not isinstance(job, dict): raise ValueError('Fleet registration is invalid')
        return job
    finally:
        os.close(fd)


def fleet_restart_target(destination, uid, home, run=subprocess.run, system_paths=None):
    # Never take over a system-domain job or an unrelated user job.
    if system_paths is None:
        system_paths = [Path('/Library/Application Support/MacState/fleet-system.json'),
                        Path('/Library/LaunchDaemons/dev.macstate.fleet-sync.plist')]
    for path in system_paths:
        if os.path.lexists(path): return None, 'System reporting may be installed; update its helper separately.'
    if run(['/bin/launchctl', 'print', 'system/dev.macstate.fleet-sync'], capture_output=True).returncode == 0:
        return None, 'System reporting is installed; update its helper separately.'
    label = f'dev.macstate.installed-sync.{uid}'
    plist = home / 'Library/LaunchAgents' / (label + '.plist')
    try: job = safe_read_job(plist, uid)
    except (OSError, ValueError, plistlib.InvalidFileException):
        return None, 'Fleet registration could not be verified; reconnect manually.'
    if job is None: return None, 'No login-session fleet registration was found.'
    expected = [str(destination / 'Contents/Helpers/macstatesync'), 'run', '--directory',
                str(home / 'Library/Application Support/MacStateFleet')]
    if job.get('Label') != label or job.get('ProgramArguments') != expected:
        return None, 'Fleet registration does not match this app; reconnect manually.'
    target = f'gui/{uid}/{label}'
    result = run(['/bin/launchctl', 'print', target], capture_output=True, text=True)
    if result.returncode != 0: return None, 'The login-session fleet job is not loaded; reconnect manually.'
    path_match = re.search(r'^\s*path = (.+)$', result.stdout, re.MULTILINE)
    program_match = re.search(r'^\s*program = (.+)$', result.stdout, re.MULTILINE)
    arguments = re.search(r'^\s*arguments = \{\s*\n(.*?)^\s*\}', result.stdout, re.MULTILINE | re.DOTALL)
    actual = [line.strip() for line in arguments.group(1).splitlines()] if arguments else []
    if not path_match or not program_match or path_match.group(1) != str(plist) or program_match.group(1) != expected[0] or actual != expected:
        return None, 'Loaded fleet job does not match its registration; reconnect manually.'
    return target, None


def install(source, destination, expected_id, *, verify=verify_bundle, rename_file=rename,
            copy=shutil.copytree, restart_target=None, restart=None):
    directory(source)
    directory(destination.parent)
    if source.resolve() == destination.resolve(): raise ValueError('Choose a built app, not the installed copy')
    source_identity = verify(source, expected_id)
    existed = os.path.lexists(destination)
    old_stat = None
    if existed:
        directory(destination)
        old_stat = destination.lstat()
        if verify(destination, expected_id) != source_identity:
            raise ValueError('Installed app has a different signing team or bundle identifier')
    stage = Path(tempfile.mkdtemp(prefix='.MacState-app-update-', dir=destination.parent))
    os.chmod(stage, 0o700)
    candidate = stage / 'MacState.app'
    swapped = False
    preserve_stage = False
    try:
        copy(source, candidate, symlinks=True)
        if verify(candidate, expected_id) != source_identity: raise ValueError('Copied app identity changed')
        new_stat = candidate.lstat()
        if existed:
            current = destination.lstat()
            if (current.st_dev, current.st_ino) != (old_stat.st_dev, old_stat.st_ino):
                raise ValueError('Installed app changed during preparation')
            rename_file(candidate, destination, RENAME_SWAP)
            swapped = True
            saved = candidate.lstat()
            if (saved.st_dev, saved.st_ino) != (old_stat.st_dev, old_stat.st_ino):
                raise ValueError('Installed app changed during replacement')
        else:
            rename_file(candidate, destination, RENAME_EXCL)
            swapped = True
        current = destination.lstat()
        if (current.st_dev, current.st_ino) != (new_stat.st_dev, new_stat.st_ino):
            raise ValueError('Installed app changed immediately after replacement')
        if verify(destination, expected_id) != source_identity: raise ValueError('Installed app identity changed')
        if restart_target is not None and restart is not None:
            restart(restart_target)
        if existed:
            preserve_stage = True
            return candidate
        return None
    except BaseException:
        if swapped:
            try:
                current = destination.lstat()
                if (current.st_dev, current.st_ino) != (new_stat.st_dev, new_stat.st_ino):
                    raise ValueError('Installed app changed before rollback')
                if existed:
                    rename_file(candidate, destination, RENAME_SWAP)
                else:
                    rename_file(destination, candidate, RENAME_EXCL)
                if restart_target is not None and restart is not None: restart(restart_target)
            except Exception as rollback_error:
                preserve_stage = True
                raise RuntimeError(f'App update failed and rollback was incomplete; inspect {stage}') from rollback_error
        raise
    finally:
        if not preserve_stage: shutil.rmtree(stage)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', required=True, type=Path, help='Path to the signed app built by Xcode')
    parser.add_argument('--bundle-id', default=DEFAULT_BUNDLE_ID, help='Host bundle identifier for a reconfigured build')
    parser.add_argument('--no-restart', action='store_true', help='Do not restart a loaded fleet helper')
    args = parser.parse_args()
    if os.geteuid() == 0 or os.getuid() != os.geteuid(): raise ValueError('Run as the Mac user, not with sudo')
    if not re.fullmatch(r'[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+', args.bundle_id):
        raise ValueError('Invalid bundle identifier')
    target, note = (None, 'Fleet helper restart was skipped.') if args.no_restart else fleet_restart_target(DESTINATION, os.getuid(), Path.home())
    def restart(job):
        current, _ = fleet_restart_target(DESTINATION, os.getuid(), Path.home())
        if current != job: raise RuntimeError('Fleet job changed during app update')
        command(['/bin/launchctl', 'kickstart', '-k', job], capture_output=True)
    backup = install(args.source, DESTINATION, args.bundle_id, restart_target=target, restart=restart)
    print('Installed the verified signed app at ' + str(DESTINATION))
    if backup: print('Previous app retained at ' + str(backup))
    print('Fleet helper restart requested; confirm a new check-in.' if target else note)
    print('Quit and reopen any running MacState window. Extension activation and Full Disk Access are separate macOS approvals.')


if __name__ == '__main__':
    try: main()
    except (OSError, ValueError, RuntimeError, plistlib.InvalidFileException, subprocess.CalledProcessError) as error:
        print('App installation failed: ' + str(error), file=__import__('sys').stderr)
        raise SystemExit(1)
