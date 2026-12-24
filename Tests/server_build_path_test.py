from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from server_build_path import executable_path, scratch_path


class ServerBuildPathTests(unittest.TestCase):
    def test_default_uses_private_user_cache_location(self):
        expected = Path.home() / 'Library/Caches/MacStateServerBuild'
        self.assertEqual(scratch_path({}), expected)
        self.assertEqual(executable_path({}), expected / 'release/MacStateServer')

    def test_absolute_override_is_used(self):
        override = str(Path.home() / 'tmp/macstate-server-build')
        self.assertEqual(scratch_path({'MACSTATE_SERVER_SCRATCH_PATH': override}), Path(override))

    def test_relative_override_is_rejected(self):
        with self.assertRaisesRegex(ValueError, 'must be absolute'):
            scratch_path({'MACSTATE_SERVER_SCRATCH_PATH': 'Server/.build'})


if __name__ == '__main__':
    unittest.main()
