import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'scripts/build-app-helpers.sh'


class AppHelperBuildPathTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.tools = self.root / 'tools'
        self.tools.mkdir()
        swift = self.tools / 'swift'
        swift.write_text("""#!/bin/bash
set -eu
scratch= product=
while (($#)); do
  case "$1" in
    --scratch-path) scratch="$2"; shift 2 ;;
    --product) product="$2"; shift 2 ;;
    *) shift ;;
  esac
done
mkdir -p "$scratch/release"
printf '%s\\n' "$product" > "$scratch/release/$product"
printf '%s|%s\\n' "$scratch" "$product" >> "$SWIFT_LOG"
""")
        swift.chmod(0o755)
        codesign = self.tools / 'codesign'
        codesign.write_text('#!/bin/sh\nexit 0\n')
        codesign.chmod(0o755)

    def run_build(self, scratch=None):
        source = self.root / 'source'
        source.mkdir(exist_ok=True)
        derived = self.root / 'derived'
        log = self.root / 'swift.log'
        home = self.root / 'home'
        home.mkdir(exist_ok=True)
        environment = dict(os.environ, SRCROOT=str(source), TARGET_BUILD_DIR=str(derived),
                           CONTENTS_FOLDER_PATH='MacState.app/Contents',
                           EXPANDED_CODE_SIGN_IDENTITY='-', HOME=str(home),
                           PATH=str(self.tools) + os.pathsep + os.defpath, SWIFT_LOG=str(log))
        if scratch is not None:
            environment['MACSTATE_XCODE_HELPER_SCRATCH_PATH'] = str(scratch)
        return subprocess.run(['bash', str(SCRIPT)], env=environment, capture_output=True, text=True), derived, log

    def test_helper_products_live_in_overridden_cache_and_are_embedded(self):
        scratch = self.root / 'private-cache' / 'MacStateHelpers'
        result, derived, log = self.run_build(scratch)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(log.read_text().splitlines(), [f'{scratch}|macstate', f'{scratch}|macstated', f'{scratch}|macstatesync'])
        for binary in ('macstate', 'macstated', 'macstatesync'):
            self.assertEqual((derived / 'MacState.app/Contents/Helpers' / binary).read_text(), binary + '\n')

    def test_default_helper_scratch_is_in_user_cache_not_source_checkout(self):
        result, _, log = self.run_build()
        expected = self.root / 'home/Library/Caches/MacStateXcodeHelpers'
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual({line.split('|')[0] for line in log.read_text().splitlines()}, {str(expected)})

    def test_relative_scratch_override_is_rejected(self):
        result, _, log = self.run_build(Path('relative/helpers'))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('must be absolute', result.stderr)
        self.assertFalse(log.exists())


if __name__ == '__main__':
    unittest.main()
