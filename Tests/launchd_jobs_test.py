import importlib.util
from pathlib import Path
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts' / 'launchd_jobs.py'
spec = importlib.util.spec_from_file_location('launchd_jobs', SCRIPT)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class UserAgentJobTests(unittest.TestCase):
    def test_policy_service_jobs_use_default_process_type_in_both_domains(self):
        user_job = module.policy_service_job('dev.macstate.lab.502.1.2', '/tmp/macstated', '/tmp/config', system=False)
        system_job = module.policy_service_job('dev.macstate.agent', '/usr/libexec/macstated', '/etc/macstate.json', system=True)
        self.assertNotIn('ProcessType', user_job)
        self.assertNotIn('ProcessType', system_job)
        self.assertNotIn('UserName', user_job)
        self.assertEqual((system_job['UserName'], system_job['GroupName']), ('root', 'wheel'))
        self.assertEqual(user_job['MachServices'], {'dev.macstate.lab.502.1.2': True})

    def test_persistent_user_job_uses_default_launchd_process_type(self):
        job = module.persistent_user_agent('dev.macstate.test.sync', ['/path/macstatesync', 'run'])
        self.assertEqual(job, {
            'Label': 'dev.macstate.test.sync',
            'ProgramArguments': ['/path/macstatesync', 'run'],
            'RunAtLoad': True,
            'KeepAlive': True,
            'ThrottleInterval': 10,
        })
        self.assertNotIn('ProcessType', job)

    def test_rejects_ambiguous_launch_arguments_or_throttle(self):
        for label, arguments, throttle in [
            ('', ['/bin/true'], 10),
            ('dev.macstate.test', [], 10),
            ('dev.macstate.test', ['/bin/true', ''], 10),
            ('dev.macstate.test', ['/bin/true'], True),
            ('dev.macstate.test', ['/bin/true'], 0),
        ]:
            with self.subTest(label=label, arguments=arguments, throttle=throttle), self.assertRaises(ValueError):
                module.persistent_user_agent(label, arguments, throttle)


if __name__ == '__main__':
    unittest.main()
