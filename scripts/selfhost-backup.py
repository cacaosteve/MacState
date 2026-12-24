#!/usr/bin/env python3
"""Back up a self-hosted Compose database and restore-test it before publication."""
import argparse
import contextlib
import datetime
import fcntl
import importlib.util
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import uuid

root = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('macstate_selfhost_compose', root/'scripts/selfhost-compose.py')
compose = importlib.util.module_from_spec(spec); spec.loader.exec_module(compose)
init = compose.init
BACKUP_NAME = re.compile(r'macstate-([0-9]{8}T[0-9]{6}Z)-[0-9a-f]{8}\.dump\Z')


def create_archive(directory, name, produce, verify):
    directory = Path(directory)
    if not name or name in ('.', '..') or Path(name).name != name or '\0' in name:
        raise ValueError('Invalid backup filename')
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError('Backup directory must be private and owned by this account')
        init.require_private(directory, directory=True)
        current = directory.lstat()
        if (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino):
            raise ValueError('Backup directory changed during validation')
        temporary = '.backup-' + uuid.uuid4().hex + '.partial'
        archive = os.open(temporary, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=fd)
        published = False
        try:
            os.fchmod(archive, 0o600)
            init.require_private(directory/temporary)
            saved = os.fstat(archive); current = (directory/temporary).lstat()
            if (saved.st_dev, saved.st_ino) != (current.st_dev, current.st_ino):
                raise ValueError('Temporary backup changed during validation')
            produce(archive)
            os.fsync(archive)
            os.lseek(archive, 0, os.SEEK_SET)
            verify(archive)
            current = os.stat(temporary, dir_fd=fd, follow_symlinks=False)
            saved = os.fstat(archive)
            if not stat.S_ISREG(current.st_mode) or current.st_nlink != 1 or \
               (current.st_dev, current.st_ino) != (saved.st_dev, saved.st_ino):
                raise ValueError('Temporary backup changed before publication')
            # Publishing must never replace an existing backup or symlink.
            os.link(temporary, name, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
            published = True
            os.unlink(temporary, dir_fd=fd)
            os.fsync(fd)
        except BaseException:
            if published:
                try:
                    current = os.stat(name, dir_fd=fd, follow_symlinks=False)
                    saved = os.fstat(archive)
                    if (current.st_dev, current.st_ino) != (saved.st_dev, saved.st_ino):
                        raise RuntimeError('Published backup changed during failed cleanup')
                    os.unlink(name, dir_fd=fd)
                    os.fsync(fd)
                except OSError as error:
                    raise RuntimeError('Could not remove an incompletely published backup; inspect ' + str(directory/name)) from error
            raise
        finally:
            try:
                current = os.stat(temporary, dir_fd=fd, follow_symlinks=False)
                saved = os.fstat(archive)
                if (current.st_dev, current.st_ino) == (saved.st_dev, saved.st_ino):
                    os.unlink(temporary, dir_fd=fd)
            except FileNotFoundError: pass
            finally: os.close(archive)
        return directory/name
    finally:
        os.close(fd)


def prune_backups(directory, retain):
    if not 1<=retain<=366: raise ValueError('Backup retention count must be between 1 and 366')
    directory=Path(directory).absolute()
    fd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        info=os.fstat(fd)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.getuid() or info.st_mode&0o077:
            raise ValueError('Backup directory must be private and owned by this account')
        init.require_private(directory,directory=True)
        candidates=[]
        for name in os.listdir(fd):
            match=BACKUP_NAME.fullmatch(name)
            if not match: continue
            current=os.stat(name,dir_fd=fd,follow_symlinks=False)
            if (not stat.S_ISREG(current.st_mode) or current.st_uid!=os.getuid() or
                current.st_nlink!=1 or current.st_mode&0o077):
                raise ValueError('A managed backup has unsafe type, owner, links, or permissions')
            init.require_private(directory/name)
            candidates.append((match.group(1),name,(current.st_dev,current.st_ino)))
        candidates.sort(reverse=True)
        removed=[]
        for _,name,identity in candidates[retain:]:
            current=os.stat(name,dir_fd=fd,follow_symlinks=False)
            if (current.st_dev,current.st_ino)!=identity or not stat.S_ISREG(current.st_mode) or current.st_nlink!=1:
                raise ValueError('A backup changed while retention was being applied')
            os.unlink(name,dir_fd=fd); removed.append(name)
        if removed: os.fsync(fd)
        return removed
    finally: os.close(fd)

@contextlib.contextmanager
def backup_operation_lock(directory):
    path=Path(directory)/'.selfhost-backup-operation.lock'
    descriptor=os.open(path,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        info=os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or info.st_uid!=os.getuid() or info.st_mode&0o077:
            raise ValueError('Backup operation lock must be a private regular file')
        init.require_private(path)
        fcntl.flock(descriptor,fcntl.LOCK_EX)
        yield
    finally: os.close(descriptor)

def backup(config, destination=None, *, retention_count=None, run=subprocess.run):
    config, values = compose.load_config(config)
    with backup_operation_lock(config.parent):
        return perform_backup(config,values,destination,retention_count=retention_count,run=run)

def perform_backup(config, values, destination=None, *, retention_count=None, run=subprocess.run):
    # TLS can be broken or expired during recovery; only database credentials
    # are required for a backup. This checks the configured Compose database.
    compose.validate_database_secrets(config.parent)
    destination = Path(destination).absolute() if destination else config.parent/'backups'
    try: destination.mkdir(mode=0o700)
    except FileExistsError: pass
    init.require_private(destination, directory=True)
    name = 'macstate-' + datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ') + '-' + uuid.uuid4().hex[:8] + '.dump'
    environment = compose.environment(os.environ)
    # Freeze the validated settings for all commands so an edited config.env
    # cannot redirect later steps to a different Compose project.
    with tempfile.TemporaryDirectory(prefix='.backup-config-', dir=config.parent) as temporary:
        frozen_dir = Path(temporary)
        init.require_private(frozen_dir, directory=True)
        data = ''.join(key + '=' + init.quoted(values[key]) + '\n' for key in sorted(values)).encode()
        init.write_private(frozen_dir, 'config.env', data)
        docker = ['docker', 'compose', '--project-name', values['MACSTATE_PROJECT_NAME'],
                  '--env-file', str(frozen_dir/'config.env'), '-f', str(root/'Server/compose.selfhost.yaml'),
                  'exec', '-T', 'database']
        def execute(arguments, **kwargs):
            return run(docker + arguments, check=True, timeout=180, env=environment,
                       stderr=subprocess.PIPE, **kwargs)
        def produce(fd):
            execute(['pg_dump', '-U', 'macstate', '-d', 'macstate', '--format=custom',
                     '--no-owner', '--no-privileges'], stdout=fd)
        def verify(fd):
            database = 'macstate_verify_' + uuid.uuid4().hex
            execute(['createdb', '-U', 'macstate', database], stdout=subprocess.DEVNULL)
            try:
                # Restrict ordinary database roles before loading copied data.
                # PostgreSQL superusers can still access this database.
                execute(['psql', '-U', 'macstate', '-d', 'postgres', '-v', 'ON_ERROR_STOP=1',
                         '-c', 'REVOKE ALL ON DATABASE "' + database + '" FROM PUBLIC'], stdout=subprocess.DEVNULL)
                execute(['pg_restore', '-U', 'macstate', '-d', database, '--exit-on-error',
                         '--no-owner', '--no-privileges'], stdin=fd, stdout=subprocess.DEVNULL)
            finally:
                try: execute(['dropdb', '-U', 'macstate', '--if-exists', '--force', database], stdout=subprocess.DEVNULL)
                except (OSError, subprocess.SubprocessError) as error:
                    raise RuntimeError('Could not remove temporary verification database ' + database + '; backup was not published') from error
        archive=create_archive(destination, name, produce, verify)
    if retention_count is not None: prune_backups(destination,retention_count)
    return archive


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', required=True, help='Path to the deployment config.env')
    parser.add_argument('--directory', help='Private backup directory; default is backups inside the deployment directory')
    parser.add_argument('--retention-count',type=int,help='Keep this many newest MacState archives (1–366) after a verified backup')
    args = parser.parse_args()
    archive = backup(args.config, args.directory,retention_count=args.retention_count)
    print('Restore-verified database backup:', archive)
    if args.retention_count is None:
        print('Protect and copy the archive and configuration separately; no automatic retention is configured.')
    else:
        print('Retention applied: keeping the newest',args.retention_count,'managed archives.')


if __name__ == '__main__':
    try: main()
    except (OSError, ValueError, RuntimeError, UnicodeError, subprocess.SubprocessError) as error:
        print('Self-host backup failed:', str(error), file=sys.stderr)
        sys.exit(1)
