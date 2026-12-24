#!/usr/bin/env python3
"""Exercise signed app replacement only inside a disposable private directory."""
import argparse
import importlib.util
from pathlib import Path
import shutil
import tempfile

from dev_paths import development_directory

root = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('signed_app_installer', root / 'scripts/install-signed-app.py')
installer = importlib.util.module_from_spec(spec); spec.loader.exec_module(installer)

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--source', required=True, type=Path)
parser.add_argument('--bundle-id', default=installer.DEFAULT_BUNDLE_ID)
args = parser.parse_args()

with tempfile.TemporaryDirectory(prefix='signed-app-install-test-', dir=development_directory()) as temporary:
    destination = Path(temporary) / 'MacState.app'
    shutil.copytree(args.source, destination, symlinks=True)
    old_inode = destination.stat().st_ino
    identity = installer.verify_bundle(destination, args.bundle_id)
    calls = []
    backup = installer.install(args.source, destination, args.bundle_id,
                               restart_target='fixture', restart=calls.append)
    assert calls == ['fixture'] and backup.stat().st_ino == old_inode
    assert installer.verify_bundle(destination, args.bundle_id) == identity
    assert installer.verify_bundle(backup, args.bundle_id) == identity
    print('PASS: signed app copied and atomically replaced; previous signed bundle retained')
