#!/usr/bin/python3
"""Atomically persist a private MacState install transaction marker."""

import os
import secrets
import stat
import sys


def write_marker(directory, name):
    if name not in {'journal-version', 'manifest', 'committed'}:
        raise ValueError('unsupported install journal marker')
    directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    temporary = '.journal-' + secrets.token_hex(12)
    try:
        info = os.fstat(directory_fd)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError('unsafe install journal directory')
        payload = sys.stdin.buffer.read(4097)
        if not payload or len(payload) > 4096 or b'\0' in payload:
            raise ValueError('invalid install journal marker')
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                             0o600, dir_fd=directory_fd)
        try:
            view = memoryview(payload)
            while view:
                written = os.write(descriptor, view)
                if written <= 0:
                    raise OSError('short install journal write')
                view = view[written:]
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        os.replace(temporary, name, src_dir_fd=directory_fd, dst_dir_fd=directory_fd)
        os.fsync(directory_fd)
    finally:
        try:
            os.unlink(temporary, dir_fd=directory_fd)
        except FileNotFoundError:
            pass
        os.close(directory_fd)


if __name__ == '__main__':
    try:
        if len(sys.argv) != 4 or sys.argv[1] != 'write':
            raise ValueError('invalid install journal command')
        write_marker(sys.argv[2], sys.argv[3])
    except (OSError, ValueError) as error:
        print('Could not persist install journal:', str(error), file=sys.stderr)
        sys.exit(1)
