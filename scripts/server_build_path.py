"""Shared build locations for the local Vapor server and migration tests."""
from pathlib import Path
import os


def scratch_path(environment=None):
    environment = os.environ if environment is None else environment
    configured = environment.get('MACSTATE_SERVER_SCRATCH_PATH')
    if configured is None or not configured.strip():
        return Path.home() / 'Library/Caches/MacStateServerBuild'
    path = Path(configured).expanduser()
    if not path.is_absolute():
        raise ValueError('MACSTATE_SERVER_SCRATCH_PATH must be absolute')
    return path


def executable_path(environment=None):
    return scratch_path(environment) / 'release' / 'MacStateServer'
