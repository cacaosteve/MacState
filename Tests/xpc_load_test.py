import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest
from types import SimpleNamespace

MODULE_PATH = Path(__file__).resolve().parents[1] / 'scripts' / 'xpc-load-test.py'
SPEC = importlib.util.spec_from_file_location('xpc_load_test', MODULE_PATH)
module = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(module)


class XPCLoadDriverTests(unittest.TestCase):
    def runner(self, returncode=0, stdout='', stderr=''):
        def run(args, **kwargs):
            self.assertEqual(args[-1], 'status')
            self.assertTrue(kwargs['capture_output'])
            self.assertEqual(kwargs['timeout'], 15)
            return SimpleNamespace(returncode=returncode, stdout=stdout, stderr=stderr)
        return run

    def test_accepts_compliant_protocol_one_report(self):
        report = {'protocolVersion': 1, 'observation': {'compliant': True}}
        result = module.request('/cli', '/config', 2, 3, self.runner(stdout=json.dumps(report)))
        self.assertTrue(result['ok'])
        self.assertEqual((result['worker'], result['sequence']), (2, 3))

    def test_rejects_nonzero_exit_malformed_json_wrong_protocol_and_noncompliance(self):
        cases = [
            (1, '{}', 'bad'),
            (0, 'not json', ''),
            (0, json.dumps({'protocolVersion': 2, 'observation': {'compliant': True}}), ''),
            (0, json.dumps({'protocolVersion': 1, 'observation': {'compliant': False}}), ''),
            (0, json.dumps([]), ''),
        ]
        for code, output, error in cases:
            with self.subTest(code=code, output=output):
                result = module.request('/cli', '/config', 0, 0,
                                        self.runner(returncode=code, stdout=output, stderr=error))
                self.assertFalse(result['ok'])

    def test_timeout_is_a_reported_failure(self):
        def timeout(*args, **kwargs):
            raise subprocess.TimeoutExpired(args[0], kwargs['timeout'])
        result = module.request('/cli', '/config', 1, 4, timeout)
        self.assertFalse(result['ok'])
        self.assertIn('timed out', result['error'])

    def test_percentile_uses_nearest_rank_and_handles_empty(self):
        self.assertEqual(module.percentile([], .95), 0.0)
        self.assertEqual(module.percentile([1, 2, 3, 4], .95), 4)
        self.assertEqual(module.percentile([4, 1, 3, 2], .5), 2)

    def test_result_is_private_and_replaces_symlink_without_touching_target(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output = root / 'summary.json'
            victim = root / 'victim'
            victim.write_text('keep me')
            output.symlink_to(victim)
            module.write_private(output, '{"ok":true}\n')
            self.assertEqual(victim.read_text(), 'keep me')
            self.assertTrue(stat.S_ISREG(output.lstat().st_mode))
            self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o600)
            self.assertEqual(output.read_text(), '{"ok":true}\n')
            self.assertEqual(os.stat(output).st_nlink, 1)


if __name__ == '__main__':
    unittest.main()
