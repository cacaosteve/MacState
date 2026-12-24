#!/usr/bin/env python3
"""Create an owner-only PostgreSQL archive and verify it in a temporary database."""
import datetime
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import uuid
from urllib.parse import parse_qsl, unquote, urlsplit


def source_database(database_url, compose_port):
    # `pg_dump` runs inside the Compose container, so only use it when the
    # server's configured URL points to that container's loopback port.
    try:
        url = urlsplit(database_url)
        query = parse_qsl(url.query, keep_blank_values=True, strict_parsing=True)
        name = unquote(url.path[1:]) if url.path.startswith('/') else ''
        valid_query = (not query or (len(query) == 1 and query[0][0] == 'sslmode'
                       and query[0][1] in {'disable', 'prefer', 'require', 'verify-ca', 'verify-full'}))
        if (url.scheme not in {'postgres', 'postgresql'} or url.hostname not in {'127.0.0.1', 'localhost'}
                or url.port != compose_port or unquote(url.username or '') != 'macstate' or url.fragment
                or not valid_query or not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]{0,62}', name)):
            raise ValueError
        return name
    except (ValueError, TypeError):
        # Never include a potentially credential-bearing URL in an error.
        raise ValueError('Database URL must point to the configured local MacState Postgres container') from None


def running_server_url(launchd_output):
    values = re.findall(r'^\s*DATABASE_URL => (.*)$', launchd_output, re.MULTILINE)
    if len(values) != 1:
        raise RuntimeError('Could not identify the running server database configuration')
    return values[0]


def require_matching_server(configured, running):
    if not isinstance(configured, str) or configured != running:
        raise RuntimeError('The running server configuration differs from runtime.json; restart the server before backing up')


def current_server_url():
    job = f'gui/{os.getuid()}/dev.macstate.server.{os.getuid()}'
    result = subprocess.run(['/bin/launchctl', 'print', job], capture_output=True, text=True, timeout=10)
    if result.returncode != 0:
        raise RuntimeError('Start the local MacState server before backing up')
    return running_server_url(result.stdout)


def create_archive(directory, name, produce, verify):
    directory = Path(directory)
    if not name or name in ('.', '..') or Path(name).name != name or '\x00' in name:
        raise ValueError('Invalid backup name')
    directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(directory_fd)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise RuntimeError('Backup directory must be private and owned by this account')
        # Extended ACLs can grant access even when mode bits appear private.
        listing = subprocess.run(['/bin/ls', '-lde', str(directory)], capture_output=True, text=True, check=True)
        if len(listing.stdout.splitlines()) != 1:
            raise RuntimeError('Backup directory must not have an access control list')
        current = directory.lstat()
        if (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino):
            raise RuntimeError('Backup directory changed during validation')
        temporary = '.backup-' + uuid.uuid4().hex + '.partial'
        flags = os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
        archive = os.open(temporary, flags, 0o600, dir_fd=directory_fd)
        try:
            os.fchmod(archive, 0o600)
            produce(archive)
            os.fsync(archive)
            os.lseek(archive, 0, os.SEEK_SET)
            verify(archive)
            # Hard-link publication fails rather than overwriting an existing name.
            os.link(temporary, name, src_dir_fd=directory_fd, dst_dir_fd=directory_fd, follow_symlinks=False)
            os.unlink(temporary, dir_fd=directory_fd)
            os.fsync(directory_fd)
        finally:
            os.close(archive)
            try: os.unlink(temporary, dir_fd=directory_fd)
            except FileNotFoundError: pass
        return directory / name
    finally:
        os.close(directory_fd)


def backup(root, parent, server_url_reader=current_server_url):
    root = Path(root)
    parent = Path(parent)
    runtime = json.loads((root / '.local/runtime.json').read_text())
    require_matching_server(runtime.get('DATABASE_URL'), server_url_reader())
    environment = {}
    for line in (root / '.local/postgres.env').read_text().splitlines():
        if '=' in line and not line.lstrip().startswith('#'):
            key, value = line.split('=', 1)
            environment[key] = value
    port_text = os.environ.get('MACSTATE_DB_PORT', environment.get('MACSTATE_DB_PORT', '55432'))
    if not port_text.isascii() or not port_text.isdigit() or not 1 <= int(port_text) <= 65535:
        raise ValueError('Invalid local Postgres port')
    database = source_database(runtime.get('DATABASE_URL'), int(port_text))
    backups = parent / 'backups'
    try: backups.mkdir(mode=0o700)
    except FileExistsError: pass
    compose = ['docker', 'compose', '--env-file', str(root / '.local/postgres.env'),
               '-f', str(root / 'Server/compose.yaml'), 'exec', '-T', 'postgres']

    def run(arguments, **kwargs):
        return subprocess.run(compose + arguments, check=True, timeout=180, stderr=subprocess.PIPE, **kwargs)

    def produce(fd):
        run(['pg_dump', '-U', 'macstate', '-d', database, '--format=custom', '--no-owner', '--no-privileges'], stdout=fd)

    def verify(fd):
        temporary_database = 'macstate_verify_' + uuid.uuid4().hex
        run(['createdb', '-U', 'macstate', temporary_database], stdout=subprocess.DEVNULL)
        try:
            run(['pg_restore', '-U', 'macstate', '-d', temporary_database, '--exit-on-error',
                 '--no-owner', '--no-privileges'], stdin=fd, stdout=subprocess.DEVNULL)
        finally:
            run(['dropdb', '-U', 'macstate', '--if-exists', temporary_database], stdout=subprocess.DEVNULL)

    stamp = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    return create_archive(backups, f'macstate-{stamp}-{uuid.uuid4().hex[:8]}.dump', produce, verify)


def main():
    from dev_paths import development_directory
    root = Path(__file__).resolve().parent.parent
    destination = backup(root, development_directory())
    print('Verified database backup:', destination)
    print('Keep the local runtime configuration separately; see Server/README.md.')


if __name__ == '__main__':
    try: main()
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
        print('Backup failed:', str(error), file=sys.stderr)
        sys.exit(1)
