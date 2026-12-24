import importlib.util
import contextlib
import io
import os
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts/selfhost-compose.py'
spec = importlib.util.spec_from_file_location('macstate_selfhost_compose', SCRIPT)
compose = importlib.util.module_from_spec(spec); spec.loader.exec_module(compose)
cli_spec = importlib.util.spec_from_file_location('macstate_selfhost_webhook', SCRIPT.parent/'selfhost-webhook.py')
cli = importlib.util.module_from_spec(cli_spec); cli_spec.loader.exec_module(cli)

class SelfHostWebhookTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(); self.directory=Path(self.temp.name)/'deployment'
        self.directory.mkdir(mode=0o700)
        values={
            'MACSTATE_PROJECT_NAME':'macstate-test', 'MACSTATE_DEPLOY_DIR':str(self.directory),
            'MACSTATE_UID':str(os.getuid()), 'MACSTATE_GID':str(os.getgid()),
            'MACSTATE_SERVER_IMAGE':'macstate-server:test', 'MACSTATE_ADMIN_EMAIL':'admin@example.test',
            'MACSTATE_PUBLIC_ORIGIN':'https://macstate.example.test',
            'MACSTATE_BIND_ADDRESS':'127.0.0.1', 'MACSTATE_PORT':'443',
        }
        self.config=self.directory/'config.env'
        self.config.write_text(''.join(f"{key}='{value}'\n" for key,value in values.items()))
        self.config.chmod(0o600)

    def tearDown(self): self.temp.cleanup()

    def test_configure_and_disable_preserve_private_atomic_config(self):
        secret='webhook-secret-'+'s'*40
        before=self.config.stat().st_ino
        compose.update_webhook_config(self.config,'https://receiver.example.test/hook',secret)
        path,values=compose.load_config(self.config)
        self.assertEqual(path,self.config)
        self.assertEqual(values['MACSTATE_ALERT_WEBHOOK_URL'],'https://receiver.example.test/hook')
        self.assertNotIn('MACSTATE_ALERT_WEBHOOK_SECRET',values)
        self.assertEqual((self.directory/'alert-webhook-secret').read_text(),secret)
        self.assertEqual(stat.S_IMODE((self.directory/'alert-webhook-secret').stat().st_mode),0o600)
        self.assertNotIn(secret,self.config.read_text())
        self.assertNotEqual(self.config.stat().st_ino,before)
        self.assertEqual(stat.S_IMODE(self.config.stat().st_mode),0o600)
        self.assertEqual(self.config.stat().st_nlink,1)
        compose.update_webhook_config(self.config)
        _,values=compose.load_config(self.config)
        self.assertNotIn('MACSTATE_ALERT_WEBHOOK_URL',values)
        self.assertNotIn('MACSTATE_ALERT_WEBHOOK_SECRET',values)
        self.assertEqual((self.directory/'alert-webhook-secret').read_bytes(),b'')

    def test_rejects_invalid_url_or_weak_secret_without_changing_config(self):
        original=self.config.read_bytes()
        for url,secret in [
            ('http://receiver.example.test/hook','s'*32),
            ('https://user@receiver.example.test/hook','s'*32),
            ('https://receiver.example.test/hook#fragment','s'*32),
            ('https://receiver.example.test/hook','short'),
        ]:
            with self.subTest(url=url), self.assertRaises(ValueError):
                compose.update_webhook_config(self.config,url,secret)
            self.assertEqual(self.config.read_bytes(),original)

    def test_rejects_unknown_secret_setting_and_linked_config(self):
        original=self.config.read_text()
        self.config.write_text(original+"MACSTATE_ALERT_WEBHOOK_URL='https://receiver.example.test/hook'\n")
        self.config.chmod(0o600)
        compose.load_config(self.config)
        self.config.write_text(original+"MACSTATE_ALERT_WEBHOOK_SECRET='not-allowed-in-config'\n")
        self.config.chmod(0o600)
        with self.assertRaisesRegex(ValueError,'invalid or duplicate'):
            compose.load_config(self.config)
        self.config.write_text(original); self.config.chmod(0o600)
        linked=self.directory/'linked-config'; os.link(self.config,linked)
        with self.assertRaises(ValueError): compose.load_config(self.config)
        linked.unlink()
        target=self.directory/'real-config'; os.replace(self.config,target)
        self.config.symlink_to(target.name)
        with self.assertRaises(ValueError): compose.update_webhook_config(self.config)

    def test_cli_hides_secret_and_restarts_only_control_service(self):
        secret='cli-secret-'+'x'*40
        output=io.StringIO()
        restart=mock.Mock()
        with mock.patch('sys.argv',['selfhost-webhook.py','--config',str(self.config),'configure']), \
             mock.patch('builtins.input',return_value='https://receiver.example.test/events'), \
             mock.patch.object(cli.getpass,'getpass',side_effect=[secret,secret]), \
             mock.patch.object(cli,'subprocess',SimpleNamespace(run=restart)), contextlib.redirect_stdout(output):
            cli.main()
        restart.assert_called_once_with([mock.ANY,str(cli.root/'scripts/selfhost-compose.py'),'--config',
            str(self.config),'--','up','-d','control'],check=True)
        self.assertNotIn(secret,output.getvalue())
        self.assertIn('Webhook settings saved',output.getvalue())

if __name__=='__main__': unittest.main()
