import importlib.util
import base64
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import types
import unittest
from unittest import mock

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts/selfhost-init.py'
spec = importlib.util.spec_from_file_location('selfhost_init', SCRIPT)
module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
compose_spec = importlib.util.spec_from_file_location('selfhost_compose', SCRIPT.parent/'selfhost-compose.py')
compose = importlib.util.module_from_spec(compose_spec); compose_spec.loader.exec_module(compose)

class SelfHostInitTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(); cls.root = Path(cls.temp.name)
        config = cls.root/'openssl.cnf'
        config.write_text('[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=localhost\n[ext]\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n')
        cls.cert=cls.root/'cert.pem'; cls.key=cls.root/'key.pem'
        subprocess.run(['/usr/bin/openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','2',
                        '-config',str(config),'-keyout',str(cls.key),'-out',str(cls.cert)],check=True,
                       stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        wildcard=cls.root/'wildcard.cnf'
        wildcard.write_text('[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=not-the-san.invalid\n[ext]\nsubjectAltName=DNS:*.example.test\n')
        cls.wildcard=cls.root/'wildcard.pem'
        subprocess.run(['/usr/bin/openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','2',
                        '-config',str(wildcard),'-keyout',str(cls.root/'wildcard.key'),'-out',str(cls.wildcard)],check=True,
                       stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        def alternate(name, extension):
            conf=cls.root/(name+'.cnf'); cert=cls.root/(name+'.pem')
            conf.write_text('[req]\ndistinguished_name=dn\n'+('x509_extensions=ext\n' if extension else '')+
                            'prompt=no\n[dn]\nCN=foo.example.test\n'+('[ext]\nsubjectAltName='+extension+'\n' if extension else ''))
            subprocess.run(['/usr/bin/openssl','req','-new','-x509','-key',str(cls.key),'-days','2','-config',str(conf),'-out',str(cert)],
                           check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            return cert
        cls.partial=alternate('partial','DNS:f*.example.test')
        cls.cn_only=alternate('cn-only','')
        cls.dns_ip=alternate('dns-ip','DNS:127.0.0.1')
    @classmethod
    def tearDownClass(cls): cls.temp.cleanup()
    def test_creates_private_files_without_overwriting(self):
        with tempfile.TemporaryDirectory() as parent:
            directory=Path(parent)/'deployment'
            module.initialize(directory,'https://localhost:8443','admin@example.test',self.cert,self.key,8443,'127.0.0.1','macstate-server:test')
            self.assertEqual(stat.S_IMODE(directory.stat().st_mode),0o700)
            self.assertEqual({p.name for p in directory.iterdir()}, {'config.env','database-password','database-url','admin-password','tls.crt','tls.key','alert-webhook-secret','mfa-encryption-key'})
            for file in directory.iterdir(): self.assertEqual(stat.S_IMODE(file.stat().st_mode),0o600)
            self.assertEqual(len(base64.b64decode((directory/'mfa-encryption-key').read_bytes(),validate=True)),32)
            config=(directory/'config.env').read_text(); password=(directory/'admin-password').read_text()
            self.assertNotIn(password,config)
            self.assertIn('127.0.0.1',config)
            self.assertIn((directory/'database-password').read_text(),(directory/'database-url').read_text())
            with self.assertRaises(ValueError):
                module.initialize(directory,'https://localhost:8443','admin@example.test',self.cert,self.key,8443,'127.0.0.1','macstate-server:test')
            self.assertEqual((directory/'admin-password').read_text(),password)
    def test_rejects_bad_origin_and_mismatched_key_before_creating_directory(self):
        with tempfile.TemporaryDirectory() as parent:
            directory=Path(parent)/'deployment'
            for origin in ['http://localhost:8443','https://localhost:9999','https://user@localhost:8443','https://localhost:8443/path', 'https://localhost:0', 'https://foo..example:8443', 'https://-bad.example:8443', 'https://999.999.999.999:8443']:
                with self.subTest(origin=origin), self.assertRaises(ValueError):
                    module.initialize(directory,origin,'admin@example.test',self.cert,self.key,8443,'127.0.0.1','macstate-server:test')
                self.assertFalse(directory.exists())
            other=Path(parent)/'other.pem'
            subprocess.run(['/usr/bin/openssl','genpkey','-algorithm','RSA','-pkeyopt','rsa_keygen_bits:2048','-out',str(other)],
                           check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            with self.assertRaises(ValueError):
                module.initialize(directory,'https://localhost:8443','admin@example.test',self.cert,other,8443,'127.0.0.1','macstate-server:test')
            self.assertFalse(directory.exists())
            with self.assertRaisesRegex(ValueError, 'does not match'):
                module.initialize(directory,'https://wrong.example:8443','admin@example.test',self.cert,self.key,8443,'127.0.0.1','macstate-server:test')
            self.assertFalse(directory.exists())

    def test_hostname_and_ip_matching_rejects_wrong_names(self):
        cert = self.cert.read_bytes()
        module.validate_certificate_hostname(cert, 'https://LOCALHOST:8443')
        module.validate_certificate_hostname(cert, 'https://127.0.0.1:8443')
        for origin in ['https://wrong.example:8443', 'https://127.0.0.2:8443']:
            with self.subTest(origin=origin), self.assertRaisesRegex(ValueError, 'does not match'):
                module.validate_certificate_hostname(cert, origin)

    def test_wildcard_is_one_label_and_san_takes_precedence(self):
        cert = self.wildcard.read_bytes()
        module.validate_certificate_hostname(cert, 'https://one.example.test')
        for origin in ['https://example.test', 'https://two.one.example.test', 'https://not-the-san.invalid']:
            with self.subTest(origin=origin), self.assertRaisesRegex(ValueError, 'does not match'):
                module.validate_certificate_hostname(cert, origin)

    def test_unavailable_matcher_and_unexpected_output_fail_closed(self):
        with mock.patch.object(module.ssl._ssl, '_test_decode_cert', None):
            with self.assertRaisesRegex(ValueError, 'decoder is unavailable'):
                module.validate_certificate_hostname(self.cert.read_bytes(), 'https://localhost')
        unsupported=types.SimpleNamespace(returncode=1,stdout=b'',stderr=b'unknown option -checkhost')
        with mock.patch.object(module.subprocess, 'run', return_value=unsupported), \
             mock.patch.object(module.ssl, 'match_hostname', None, create=True):
            with self.assertRaisesRegex(ValueError, 'needs a recent OpenSSL'):
                module.validate_certificate_hostname(self.cert.read_bytes(), 'https://localhost')
        unexpected=types.SimpleNamespace(returncode=0,stdout=b'unexpected success output\n',stderr=b'')
        with mock.patch.object(module.subprocess, 'run', return_value=unexpected):
            with self.assertRaisesRegex(ValueError, 'does not match'):
                module.validate_certificate_hostname(self.cert.read_bytes(), 'https://localhost')

    def test_requires_san_and_rejects_partial_wildcards_and_dns_encoded_ip(self):
        with self.assertRaisesRegex(ValueError, 'unsupported wildcard'):
            module.validate_certificate_hostname(self.partial.read_bytes(), 'https://foo.example.test')
        with self.assertRaisesRegex(ValueError, 'subject alternative name'):
            module.validate_certificate_hostname(self.cn_only.read_bytes(), 'https://foo.example.test')
        with self.assertRaisesRegex(ValueError, 'subject alternative name'):
            module.validate_certificate_hostname(self.dns_ip.read_bytes(), 'https://127.0.0.1')

    def test_origin_matches_browser_serialization(self):
        self.assertEqual(module.validate_origin('https://EXAMPLE.COM:443/',443), 'https://example.com')
        self.assertEqual(module.validate_origin('https://EXAMPLE.COM:8443/',8443), 'https://example.com:8443')
        with self.assertRaises(ValueError): module.validate_origin('https://example.com:0',443)

    def test_automatic_tls_initialization_persists_private_caddy_state_without_manual_keys(self):
        with tempfile.TemporaryDirectory() as parent:
            directory=Path(parent)/'deployment'
            module.initialize(directory,'https://fleet.example.com','ops@example.com',None,None,443,
                              '0.0.0.0','macstate-server:test',automatic_tls=True)
            _,values=compose.load_config(directory/'config.env')
            self.assertEqual(values['MACSTATE_TLS_MODE'],'automatic')
            self.assertFalse((directory/'tls.crt').exists())
            self.assertFalse((directory/'tls.key').exists())
            self.assertIn('fleet.example.com', (directory/'Caddyfile').read_text())
            self.assertIn('email ops@example.com', (directory/'Caddyfile').read_text())
            self.assertEqual(stat.S_IMODE((directory/'Caddyfile').stat().st_mode),0o600)
            self.assertEqual(stat.S_IMODE((directory/'caddy-data').stat().st_mode),0o700)
            compose.validate_secrets(directory,values['MACSTATE_PUBLIC_ORIGIN'],
                                     tls_mode=values['MACSTATE_TLS_MODE'],admin_email=values['MACSTATE_ADMIN_EMAIL'])
            self.assertEqual(Path(compose.compose_files(values)[1]).name,'compose.selfhost-automatic.yaml')
            (directory/'Caddyfile').write_text('attacker.example { reverse_proxy another-host }')
            with self.assertRaisesRegex(ValueError,'does not match'):
                compose.validate_secrets(directory,values['MACSTATE_PUBLIC_ORIGIN'],
                                         tls_mode='automatic',admin_email=values['MACSTATE_ADMIN_EMAIL'])

    def test_automatic_tls_rejects_non_public_names_and_unreachable_ports(self):
        for origin,port,bind in [
            ('https://127.0.0.1',443,'0.0.0.0'),
            ('https://999.999.999.999',443,'0.0.0.0'),
            ('https://fleet.localhost',443,'0.0.0.0'),
            ('https://fleet.example.test',443,'0.0.0.0'),
            ('https://fleet..example.com',443,'0.0.0.0'),
            ('https://fleet.example.com:8443',8443,'0.0.0.0'),
            ('https://fleet.example.com',443,'127.0.0.1'),
        ]:
            with self.subTest(origin=origin,port=port,bind=bind), self.assertRaises(ValueError):
                module.automatic_tls_requirements(origin,'ops@example.com',port,bind)
        with self.assertRaisesRegex(ValueError,'valid administrator email'):
            module.automatic_tls_requirements('https://fleet.example.com','ops@example.com#attacker',443,'0.0.0.0')

    def test_existing_config_without_tls_mode_stays_on_manual_proxy(self):
        with tempfile.TemporaryDirectory() as parent:
            directory=Path(parent)/'deployment'
            module.initialize(directory,'https://localhost:8443','admin@example.test',self.cert,self.key,
                              8443,'127.0.0.1','macstate-server:test')
            config=directory/'config.env'
            config.write_text('\n'.join(line for line in config.read_text().splitlines()
                                         if not line.startswith('MACSTATE_TLS_MODE='))+'\n')
            config.chmod(0o600)
            _,values=compose.load_config(config)
            self.assertEqual(values['MACSTATE_TLS_MODE'],'manual')
            self.assertEqual(Path(compose.compose_files(values)[1]).name,'compose.selfhost-manual.yaml')

    def test_launcher_ignores_environment_overrides_and_rejects_mismatched_secrets(self):
        with tempfile.TemporaryDirectory() as parent:
            directory=Path(parent)/'deployment'
            module.initialize(directory,'https://localhost:8443','admin@example.test',self.cert,self.key,8443,'127.0.0.1','macstate-server:test')
            _,values=compose.load_config(directory/'config.env')
            self.assertEqual(values['MACSTATE_BIND_ADDRESS'],'127.0.0.1')
            filtered=compose.environment({'MACSTATE_BIND_ADDRESS':'0.0.0.0','COMPOSE_PROJECT_NAME':'other','DOCKER_CONTEXT':'orbstack'})
            self.assertEqual(filtered,{'DOCKER_CONTEXT':'orbstack'})
            compose.validate_secrets(directory, values['MACSTATE_PUBLIC_ORIGIN'])
            key=(directory/'mfa-encryption-key').read_bytes()
            self.assertEqual(len(base64.b64decode(key,validate=True)),32)
            (directory/'mfa-encryption-key').write_bytes(b'not a 32-byte base64 key')
            with self.assertRaises(ValueError): compose.validate_secrets(directory, values['MACSTATE_PUBLIC_ORIGIN'])
            (directory/'mfa-encryption-key').write_bytes(key)
            (directory/'mfa-encryption-key').write_bytes(b'x'*129)
            with self.assertRaises(ValueError): compose.validate_secrets(directory, values['MACSTATE_PUBLIC_ORIGIN'])
            (directory/'mfa-encryption-key').write_bytes(key)
            key_target=Path(parent)/'key-target'; key_target.write_bytes(key); key_target.chmod(0o600)
            (directory/'mfa-encryption-key').unlink()
            (directory/'mfa-encryption-key').symlink_to(key_target)
            with self.assertRaises(ValueError): compose.validate_secrets(directory, values['MACSTATE_PUBLIC_ORIGIN'])
            (directory/'mfa-encryption-key').unlink()
            (directory/'mfa-encryption-key').write_bytes(key); (directory/'mfa-encryption-key').chmod(0o600)
            with self.assertRaisesRegex(ValueError, 'does not match'):
                compose.validate_secrets(directory, 'https://wrong.example:8443')
            old_password=(directory/'database-password').read_text()
            (directory/'database-password').write_text('different')
            with self.assertRaises(ValueError): compose.validate_secrets(directory, values['MACSTATE_PUBLIC_ORIGIN'])
            (directory/'database-password').write_text(old_password)
            (directory/'tls.key').unlink()
            (directory/'tls.key').symlink_to(self.key)
            with self.assertRaises(ValueError): compose.validate_secrets(directory, values['MACSTATE_PUBLIC_ORIGIN'])
            os.chmod(directory/'config.env',0o644)
            with self.assertRaises(ValueError): compose.load_config(directory/'config.env')

    def test_launcher_adds_missing_mfa_key_for_existing_deployment_without_replacing_one(self):
        with tempfile.TemporaryDirectory() as parent:
            directory=Path(parent)/'deployment'
            module.initialize(directory,'https://localhost:8443','admin@example.test',self.cert,self.key,8443,'127.0.0.1','macstate-server:test')
            key_path=directory/'mfa-encryption-key'; original=key_path.read_bytes()
            compose.load_config(directory/'config.env')
            self.assertEqual(key_path.read_bytes(),original)
            key_path.unlink()
            compose.load_config(directory/'config.env')
            replacement=key_path.read_bytes()
            self.assertNotEqual(replacement,original)
            self.assertEqual(len(base64.b64decode(replacement,validate=True)),32)
            self.assertEqual(stat.S_IMODE(key_path.stat().st_mode),0o600)

    @unittest.skipUnless(os.uname().sysname == 'Darwin', 'macOS ACL syntax')
    def test_private_directory_with_acl_is_rejected(self):
        with tempfile.TemporaryDirectory() as parent:
            directory=Path(parent)/'private'; directory.mkdir(mode=0o700)
            subprocess.run(['/bin/chmod','+a','everyone allow list',str(directory)],check=True)
            with self.assertRaises(ValueError): module.require_private(directory, directory=True)

if __name__ == '__main__': unittest.main()
