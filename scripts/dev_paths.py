"""Private per-user paths for launchd development processes and fixtures."""
import os
from pathlib import Path
import stat
import sys


def development_directory(home=None, platform=None):
    home = Path.home() if home is None else Path(home)
    platform = sys.platform if platform is None else platform
    if platform == 'darwin':
        path = home / 'Library' / 'Application Support' / 'MacStateDev'
    else:
        path = home / '.local' / 'share' / 'MacStateDev'
    try:
        path.mkdir(mode=0o700, parents=True)
    except FileExistsError:
        pass

    parent = path.parent
    while parent != home and parent.is_relative_to(home):
        parent_info = parent.lstat()
        if (not stat.S_ISDIR(parent_info.st_mode) or parent_info.st_uid != os.getuid() or
                parent_info.st_mode & 0o022):
            raise RuntimeError(f'Refusing unsafe development directory parent: {parent}')
        parent = parent.parent

    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise RuntimeError(f'Refusing unsafe development directory: {path}')
    return path
