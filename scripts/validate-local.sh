#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
self_host=0
if [[ $# -eq 1 && "$1" == "--self-host" ]]; then
  self_host=1
elif [[ $# -ne 0 ]]; then
  echo "Usage: $0 [--self-host]" >&2
  exit 2
fi

scratch="$(mktemp -d "${TMPDIR:-/tmp}/macstate-validation.XXXXXX")"
image=""
cleanup() {
  if [[ -n "$image" ]]; then
    docker image rm "$image" >/dev/null 2>&1 || true
  fi
  rm -rf "$scratch"
}
trap cleanup EXIT

run() {
  printf '+ '
  printf '%q ' "$@"
  printf '\n'
  "$@"
}

cd "$root"
run swift test
run swift test --package-path Server
run python3 -m unittest discover -s Tests -p '*_test.py'
run ./scripts/lab-test.sh
run ./scripts/app-smoke-test.sh
run xcodebuild -quiet -project MacState.xcodeproj -scheme MacState -configuration Debug \
  -destination 'generic/platform=macOS' -derivedDataPath "$scratch/standard" \
  CODE_SIGN_IDENTITY=- CODE_SIGNING_REQUIRED=NO build
run xcodebuild -quiet -project MacState.xcodeproj -scheme 'MacState Endpoint Security' \
  -configuration Release -destination 'generic/platform=macOS' \
  -derivedDataPath "$scratch/endpoint-security" CODE_SIGNING_ALLOWED=NO build

if [[ "$self_host" -eq 1 ]]; then
  image="macstate-server:local-validation-$$"
  run docker build -f Server/Dockerfile -t "$image" .
  run python3 scripts/selfhost-test.py --image "$image" --skip-agent-tls-check
fi

echo 'Local MacState validation passed.'
