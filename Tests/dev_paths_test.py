import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts' / 'dev_paths.py'


class DevelopmentDirectoryTests(unittest.TestCase):
    def setUp(self):
        self.assertTrue(SCRIPT.exists(), 'A private launchd staging directory must be available')
        spec = importlib.util.spec_from_file_location('dev_paths', SCRIPT)
        self.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.module)
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.home = Path(self.temp.name)
        (self.home / 'Library' / 'Application Support').mkdir(parents=True)
        self.home_patch = patch.object(Path, 'home', return_value=self.home)
        self.home_patch.start()
        self.addCleanup(self.home_patch.stop)

    def test_directory_created_private(self):
        path = self.module.development_directory()
        self.assertEqual(path.stat().st_mode & 0o777, 0o700)
        self.assertEqual(path.stat().st_uid, os.getuid())

    def test_refuses_existing_symlink(self):
        path = self.home / 'Library' / 'Application Support' / 'MacStateDev'
        path.symlink_to(self.home, target_is_directory=True)
        with self.assertRaises(RuntimeError):
            self.module.development_directory()

    def test_refuses_directory_accessible_to_other_users(self):
        path = self.home / 'Library' / 'Application Support' / 'MacStateDev'
        path.mkdir(mode=0o755)
        with self.assertRaises(RuntimeError):
            self.module.development_directory()


if __name__ == '__main__':
    unittest.main()
