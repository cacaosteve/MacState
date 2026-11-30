#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
launchctl bootout "gui/$UID/dev.macstate.server.$UID" 2>/dev/null || true
docker compose --env-file .local/postgres.env -f Server/compose.yaml stop
printf 'Stopped the local Vapor server and dedicated Postgres container. Database volume preserved.\n'
