#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ $EUID -eq 0 ]]; then
    echo 'Run this command as the normal Mac account that will use MacState; it requests administrator authorization only for installation.' >&2
    exit 1
fi
./scripts/build.sh
python3 scripts/prepare.py
sudo -- /usr/bin/env MACSTATE_PREPARED_INSTALL=1 ./scripts/install.sh
printf 'MacState install or upgrade completed. Check it with ./scripts/macstate.sh status.\n'
