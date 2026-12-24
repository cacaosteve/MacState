"""Private per-user paths for launchd development processes and fixtures."""
import os
from pathlib import Path
import stat


def development_directory():
    path = Path.home() / 'Library' / 'Application Support' / 'MacStateDev'
    try:
        path.mkdir(mode=0o700)
    except FileExistsError:
        pass
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise RuntimeError(f'Refusing unsafe development directory: {path}')
    return path
