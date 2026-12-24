import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('macstate_tls_migration',ROOT/'scripts/selfhost-enable-automatic-tls.py')
migration=importlib.util.module_from_spec(spec); spec.loader.exec_module(migration)
init=migration.init

class SelfHostTLSMigrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory(); cls.root=Path(cls.temp.name)
        config=cls.root/'openssl.cnf'
        config.write_text('[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=fleet.example.com\n[ext]\nsubjectAltName=DNS:fleet.example.com\n')
        cls.cert=cls.root/'fleet-cert.pem'; cls.key=cls.root/'fleet-key.pem'
        subprocess.run(['/usr/bin/openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','90',
                        '-config',str(config),'-keyout',str(cls.key),'-out',str(cls.cert)],check=True,
                       stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)

    @classmethod
    def tearDownClass(cls): cls.temp.cleanup()

    def deployment(self):
        parent=Path(tempfile.mkdtemp(prefix='macstate-tls-migration-'))
        self.addCleanup(lambda: __import__('shutil').rmtree(parent,ignore_errors=True))
        directory=parent/'deployment'
        init.initialize(directory,'https://fleet.example.com','ops@example.com',self.cert,self.key,
                        443,'0.0.0.0','macstate-server:test')
        return directory/'config.env'

    def test_activation_switches_to_automatic_only_after_private_state_is_prepared(self):
        config=self.deployment(); calls=[]
        def run(command,**kwargs):
            calls.append((command,kwargs))
            return subprocess.CompletedProcess(command,0,'','')
        with mock.patch.object(migration.compose,'validate_secrets'):
            migration.activate(config,runner=run,health=lambda _: (True,'healthy'),attempts=1)
        directory=config.parent
        self.assertIn("MACSTATE_TLS_MODE='automatic'",config.read_text())
        self.assertEqual((directory/'Caddyfile').read_bytes(),init.render_caddyfile('https://fleet.example.com','ops@example.com'))
        self.assertEqual((directory/'caddy-data').stat().st_mode & 0o777,0o700)
        self.assertEqual(len(calls),1)
        self.assertEqual(calls[0][0][-4:],['up','-d','--force-recreate','proxy'])

    def test_failed_https_readiness_restores_manual_configuration_and_proxy(self):
        config=self.deployment(); original=config.read_bytes(); calls=[]
        def run(command,**kwargs):
            calls.append(command)
            return subprocess.CompletedProcess(command,0,'','')
        health_results=iter([(False,'certificate not ready'),(False,'certificate not ready'),(True,'healthy')])
        with mock.patch.object(migration.compose,'validate_secrets'):
            with self.assertRaisesRegex(migration.TLSMigrationFailure,'original manual configuration and proxy were restored'):
                migration.activate(config,runner=run,health=lambda _: next(health_results),attempts=2,interval=0)
        self.assertEqual(config.read_bytes(),original)
        self.assertEqual(len(calls),2)
        self.assertTrue((config.parent/'Caddyfile').exists())
        self.assertTrue((config.parent/'caddy-data').is_dir())

    def test_failed_automatic_compose_start_restores_manual_proxy(self):
        config=self.deployment(); original=config.read_bytes(); calls=[]
        def run(command,**kwargs):
            calls.append(command)
            if len(calls)==1: raise subprocess.CalledProcessError(1,command)
            return subprocess.CompletedProcess(command,0,'','')
        with mock.patch.object(migration.compose,'validate_secrets'):
            with self.assertRaisesRegex(migration.TLSMigrationFailure,'original manual configuration and proxy were restored'):
                migration.activate(config,runner=run,health=lambda _: (True,'healthy'),attempts=1)
        self.assertEqual(config.read_bytes(),original)
        self.assertEqual(len(calls),2)

    def test_rejects_non_public_bind_before_mutating_configuration(self):
        config=self.deployment(); original=config.read_bytes()
        lines=config.read_text().replace("MACSTATE_BIND_ADDRESS='0.0.0.0'","MACSTATE_BIND_ADDRESS='127.0.0.1'")
        config.write_text(lines); config.chmod(0o600); changed=config.read_bytes()
        with self.assertRaisesRegex(ValueError,'non-loopback'):
            migration.activate(config)
        self.assertEqual(config.read_bytes(),changed)
        self.assertNotIn("MACSTATE_TLS_MODE='automatic'",config.read_text())
        self.assertNotEqual(changed,original)

if __name__=='__main__': unittest.main()
