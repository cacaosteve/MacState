#!/usr/bin/env python3
"""Reset the local MacState administrator password using the configured database."""
import getpass
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import warnings

from dev_paths import development_directory
from server_backup import current_server_url, require_matching_server, source_database


def safe_regular(path, max_size=None):
    path = Path(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1
                or info.st_mode & 0o077 or (max_size is not None and info.st_size > max_size)):
            raise RuntimeError('Recovery requires private, owner-controlled local files')
        listing = subprocess.run(['/bin/ls', '-lde', str(path)], capture_output=True, text=True, check=True)
        current = path.lstat()
        if len(listing.stdout.splitlines()) != 1 or (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino):
            raise RuntimeError('Recovery refuses access control lists or changed files')
        if max_size is None:
            return None
        data = bytearray()
        while len(data) <= max_size:
            part = os.read(fd, max_size + 1 - len(data))
            if not part: break
            data.extend(part)
        if len(data) > max_size: raise RuntimeError('Recovery configuration is too large')
        return bytes(data)
    finally:
        os.close(fd)


def prepare(root, directory, server_url_reader=current_server_url):
    runtime = json.loads(safe_regular(Path(root) / '.local/runtime.json', max_size=16_384))
    if not isinstance(runtime, dict):
        raise RuntimeError('The local recovery configuration is invalid')
    database_url = runtime.get('DATABASE_URL')
    if not isinstance(database_url, str):
        raise RuntimeError('The local database configuration is missing')
    try:
        require_matching_server(database_url, server_url_reader())
        compose_environment = {}
        for line in safe_regular(Path(root) / '.local/postgres.env', max_size=16_384).decode('utf-8').splitlines():
            if '=' in line and not line.lstrip().startswith('#'):
                key, value = line.split('=', 1)
                compose_environment[key] = value
        port = os.environ.get('MACSTATE_DB_PORT', compose_environment.get('MACSTATE_DB_PORT', '55432'))
        if not port.isascii() or not port.isdigit() or not 1 <= int(port) <= 65535:
            raise ValueError('Invalid database port')
        source_database(database_url, int(port))
    except (TypeError, ValueError, RuntimeError):
        raise RuntimeError('The running server must use the configured local MacState database') from None
    email = runtime.get('ADMIN_EMAIL')
    if not isinstance(email, str) or not 1 <= len(email.encode('utf-8')) <= 254:
        raise RuntimeError('The local administrator email is missing or invalid')
    executable = Path(directory) / 'MacStateServer'
    safe_regular(executable)
    if not os.access(executable, os.X_OK):
        raise RuntimeError('The local server executable is not runnable')
    return executable, database_url, email


def recover(prepared, password, confirmation, runner=subprocess.run):
    if password != confirmation or not 16 <= len(password.encode('utf-8')) <= 72:
        raise ValueError('Passwords must match and be 16–72 UTF-8 bytes')
    executable, database_url, email = prepared
    result = runner([str(executable), 'reset-admin-password'],
                    input=json.dumps({'email': email, 'newPassword': password}),
                    text=True, capture_output=True, timeout=60,
                    env={'DATABASE_URL': database_url, 'PATH': '/usr/bin:/bin:/usr/sbin:/sbin'})
    if result.returncode != 0:
        raise RuntimeError('Password recovery failed; check the local server and administrator account')


def main():
    root = Path(__file__).resolve().parent.parent
    prepared = prepare(root, development_directory())
    if not sys.stdin.isatty() or not sys.stderr.isatty():
        raise RuntimeError('Run this command in an interactive terminal so the password is not echoed')
    with warnings.catch_warnings():
        warnings.simplefilter('error', getpass.GetPassWarning)
        password = getpass.getpass('New administrator password: ')
        confirmation = getpass.getpass('Confirm new password: ')
    recover(prepared, password, confirmation)
    print('Administrator password updated. All administrator sessions were signed out.')


if __name__ == '__main__':
    try:
        main()
    except (RuntimeError, ValueError) as error:
        print('Password recovery failed:', str(error), file=sys.stderr)
        sys.exit(1)
    except (OSError, EOFError, getpass.GetPassWarning, subprocess.SubprocessError):
        print('Password recovery failed. Check the local configuration and try again.', file=sys.stderr)
        sys.exit(1)
