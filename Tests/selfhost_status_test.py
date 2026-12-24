import importlib.util
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
from unittest import mock
from datetime import datetime, timezone

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts/selfhost-status.py'
spec = importlib.util.spec_from_file_location('macstate_selfhost_status', SCRIPT)
status = importlib.util.module_from_spec(spec); spec.loader.exec_module(status)

class SelfHostStatusTests(unittest.TestCase):
    def test_parses_compose_json_array_and_json_lines(self):
        item={'Service':'control','State':'running','Health':'healthy','ID':'do-not-display'}
        self.assertEqual(status.parse_compose_status(json.dumps([item])),
                         [{'service':'control','state':'running','health':'healthy'}])
        self.assertEqual(status.parse_compose_status(json.dumps(item)+'\n'+json.dumps({'Service':'proxy','State':'exited'})),
                         [{'service':'control','state':'running','health':'healthy'},
                          {'service':'proxy','state':'exited','health':''}])

    def test_collect_reports_ready_without_disclosing_webhook_destination_or_secret(self):
        with tempfile.TemporaryDirectory() as folder:
            directory=Path(folder)/'deployment'; directory.mkdir(mode=0o700)
            config=directory/'config.env'
            values={'MACSTATE_PROJECT_NAME':'macstate-test','MACSTATE_DEPLOY_DIR':str(directory),
                    'MACSTATE_UID':str(os.getuid()),'MACSTATE_GID':str(os.getgid()),
                    'MACSTATE_SERVER_IMAGE':'macstate-server:test','MACSTATE_ADMIN_EMAIL':'a@example.test',
                    'MACSTATE_PUBLIC_ORIGIN':'https://fleet.example.test','MACSTATE_BIND_ADDRESS':'127.0.0.1',
                    'MACSTATE_PORT':'443','MACSTATE_ALERT_WEBHOOK_URL':'https://receiver.example.test/hidden-path'}
            config.write_text(''.join(f"{key}='{value}'\n" for key,value in values.items())); config.chmod(0o600)
            secret='status-secret-'+'z'*40
            secret_path=directory/'alert-webhook-secret'; secret_path.write_text(secret); secret_path.chmod(0o600)
            services=[{'Service':name,'State':'running','Health':'healthy' if name=='database' else ''}
                      for name in ('database','control','proxy')]
            def run(command,**_):
                if command[0]=='openssl': output='notAfter=Mar 31 03:04:05 2030 GMT\n'
                else: output=json.dumps(services)
                return subprocess.CompletedProcess(command,0,output,'')
            report=status.collect(config,runner=run,
                health=lambda origin,ca_file=None:(True,'healthy'),
                now=datetime(2029,12,31,tzinfo=timezone.utc),
                backup_check=lambda directory,runner,now:{'available':True,'configured':False,
                    'healthy':None,'detail':'Daily backup LaunchAgent is not installed.'})
            self.assertTrue(report['ok'])
            self.assertTrue(report['webhook']['valid'])
            self.assertFalse(report['backup']['configured'])
            self.assertEqual(report['certificate']['daysRemaining'],90)
            self.assertFalse(report['certificate']['renewalDue'])
            output=status.render(report)
            self.assertIn('Overall: ready',output)
            self.assertIn('Alert webhook: enabled; private secret valid',output)
            self.assertNotIn(secret,output)
            self.assertNotIn('hidden-path',output)
            self.assertIn('Scheduled backup: not installed',output)
            self.assertIn('Daily backup LaunchAgent is not installed',output)

    def test_scheduled_backup_status_distinguishes_unconfigured_failed_and_unsupported(self):
        with tempfile.TemporaryDirectory() as folder:
            directory=Path(folder)/'deployment'; directory.mkdir(mode=0o700)
            target=Path(folder)/'LaunchAgents'/'com.macstate.selfhost.daily-backup.plist'
            with mock.patch.object(status.sys,'platform','darwin'), \
                 mock.patch.object(status.backup_schedule,'agent_path',return_value=target):
                unconfigured=status.scheduled_backup_status(directory,runner=lambda *a,**k:None,
                    now=datetime(2030,1,1,tzinfo=timezone.utc))
                self.assertTrue(unconfigured['available'])
                self.assertFalse(unconfigured['configured'])
                self.assertFalse(unconfigured['healthy'])
                target.parent.mkdir(mode=0o700)
                target.write_text('fixture'); target.chmod(0o600)
                with mock.patch.object(status.backup_schedule,'status',return_value=(False,
                        'Daily backup LaunchAgent is installed but not loaded.\nLast scheduled run: failed.',False)):
                    failed=status.scheduled_backup_status(directory,
                        now=datetime(2030,1,1,tzinfo=timezone.utc))
                self.assertTrue(failed['configured'])
                self.assertFalse(failed['healthy'])
                self.assertIn('Last scheduled run: failed',failed['detail'])
            with mock.patch.object(status.sys,'platform','freebsd'):
                unsupported=status.scheduled_backup_status(directory)
            self.assertFalse(unsupported['available'])
            self.assertIsNone(unsupported['healthy'])

    def test_scheduled_backup_status_supports_linux_systemd_user_timer(self):
        with tempfile.TemporaryDirectory() as folder:
            directory=Path(folder)/'deployment'; directory.mkdir(mode=0o700)
            unit_dir=Path(folder)/'systemd-user'; unit_dir.mkdir(mode=0o700)
            timer=unit_dir/'com.macstate.selfhost.daily-backup.timer'
            service=unit_dir/'com.macstate.selfhost.daily-backup.service'
            with mock.patch.object(status.sys,'platform','linux'), \
                 mock.patch.object(status.backup_schedule,'systemd_timer_path',return_value=timer):
                missing=status.scheduled_backup_status(directory)
                self.assertTrue(missing['available'])
                self.assertFalse(missing['configured'])
                self.assertFalse(missing['healthy'])
                timer.write_text('[Timer]\n'); timer.chmod(0o600)
                service.write_text('[Service]\n'); service.chmod(0o600)
                with mock.patch.object(status.backup_schedule,'status',return_value=(True,
                        'Daily backup systemd user timer is enabled and active.\nLast scheduled run: succeeded.',True)):
                    loaded=status.scheduled_backup_status(directory)
            self.assertTrue(loaded['available'] and loaded['configured'] and loaded['healthy'])
            self.assertIn('systemd user timer',loaded['detail'])

    def test_reads_expiry_from_the_live_tls_peer(self):
        with tempfile.TemporaryDirectory() as folder:
            config_file=Path(folder)/'localhost.cnf'
            certificate=Path(folder)/'localhost.crt'; key=Path(folder)/'localhost.key'
            config_file.write_text('[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=localhost\n[ext]\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n')
            subprocess.run(['/usr/bin/openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','90',
                            '-config',str(config_file),'-keyout',str(key),'-out',str(certificate)],check=True,
                           stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            server_context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server_context.load_cert_chain(certificate,key)
            client_context=ssl.create_default_context(cafile=str(certificate))
            listener=socket.socket(); listener.bind(('127.0.0.1',0)); listener.listen(1)
            port=listener.getsockname()[1]
            def serve_once():
                peer,_=listener.accept()
                try:
                    with server_context.wrap_socket(peer,server_side=True): pass
                finally: listener.close()
            thread=threading.Thread(target=serve_once,daemon=True); thread.start()
            with mock.patch.object(status.ssl,'create_default_context',return_value=client_context):
                expiry=status.presented_certificate_expiry(f'https://localhost:{port}')
            thread.join(timeout=2)
            self.assertFalse(thread.is_alive())
            output=subprocess.run(['/usr/bin/openssl','x509','-in',str(certificate),'-noout','-enddate'],
                                  check=True,capture_output=True,text=True).stdout.strip().removeprefix('notAfter=')
            expected=datetime.strptime(output,'%b %d %H:%M:%S %Y %Z').replace(tzinfo=timezone.utc)
            self.assertEqual(expiry,expected)

    def test_collect_flags_a_valid_certificate_that_needs_renewal_soon(self):
        with tempfile.TemporaryDirectory() as folder:
            directory=Path(folder)/'deployment'; directory.mkdir(mode=0o700)
            config=directory/'config.env'
            values={'MACSTATE_PROJECT_NAME':'macstate-test','MACSTATE_DEPLOY_DIR':str(directory),
                    'MACSTATE_UID':str(os.getuid()),'MACSTATE_GID':str(os.getgid()),
                    'MACSTATE_SERVER_IMAGE':'macstate-server:test','MACSTATE_ADMIN_EMAIL':'a@example.test',
                    'MACSTATE_PUBLIC_ORIGIN':'https://fleet.example.test','MACSTATE_BIND_ADDRESS':'127.0.0.1',
                    'MACSTATE_PORT':'443'}
            config.write_text(''.join(f"{key}='{value}'\n" for key,value in values.items())); config.chmod(0o600)
            services=[{'Service':name,'State':'running','Health':'healthy' if name=='database' else ''}
                      for name in ('database','control','proxy')]
            def run(command,**_):
                output='notAfter=Jan 20 00:00:00 2030 GMT\n' if command[0]=='openssl' else json.dumps(services)
                return subprocess.CompletedProcess(command,0,output,'')
            report=status.collect(config,runner=run,
                health=lambda origin,ca_file=None:(True,'healthy'),
                now=datetime(2030,1,1,tzinfo=timezone.utc))
            self.assertTrue(report['certificate']['valid'])
            self.assertTrue(report['certificate']['renewalDue'])
            self.assertEqual(report['certificate']['daysRemaining'],19)
            self.assertFalse(report['ok'])
            self.assertIn('TLS certificate: renewal due',status.render(report))

    def test_collect_fails_for_stopped_service_unhealthy_tls_and_invalid_secret(self):
        with tempfile.TemporaryDirectory() as folder:
            directory=Path(folder)/'deployment'; directory.mkdir(mode=0o700)
            config=directory/'config.env'
            values={'MACSTATE_PROJECT_NAME':'macstate-test','MACSTATE_DEPLOY_DIR':str(directory),
                    'MACSTATE_UID':str(os.getuid()),'MACSTATE_GID':str(os.getgid()),
                    'MACSTATE_SERVER_IMAGE':'macstate-server:test','MACSTATE_ADMIN_EMAIL':'a@example.test',
                    'MACSTATE_PUBLIC_ORIGIN':'https://fleet.example.test','MACSTATE_BIND_ADDRESS':'127.0.0.1',
                    'MACSTATE_PORT':'443','MACSTATE_ALERT_WEBHOOK_URL':'https://receiver.example.test/hook'}
            config.write_text(''.join(f"{key}='{value}'\n" for key,value in values.items())); config.chmod(0o600)
            secret_path=directory/'alert-webhook-secret'; secret_path.write_text('weak'); secret_path.chmod(0o600)
            services=[{'Service':'database','State':'running','Health':'unhealthy'},
                      {'Service':'control','State':'exited'},{'Service':'proxy','State':'running'}]
            def run(command,**_):
                output='notAfter=Jan 02 03:04:05 2020 GMT\n' if command[0]=='openssl' else json.dumps(services)
                return subprocess.CompletedProcess(command,0,output,'')
            report=status.collect(config,runner=run,health=lambda origin,ca_file=None:(False,'TLS trust or hostname verification failed'),
                                  now=datetime(2029,12,31,tzinfo=timezone.utc))
            self.assertFalse(report['ok'])
            self.assertFalse(report['httpsHealthy'])
            self.assertFalse(report['certificate']['valid'])
            self.assertFalse(report['webhook']['valid'])
            output=status.render(report)
            self.assertIn('control: exited',output)
            self.assertIn('database: running (unhealthy)',output)
            self.assertIn('TLS trust or hostname verification failed',output)
            self.assertIn('Alert webhook: enabled; secret invalid',output)

    def test_automatic_tls_reports_live_certificate_and_caddy_renewal_state(self):
        with tempfile.TemporaryDirectory() as folder:
            directory=Path(folder)/'deployment'; directory.mkdir(mode=0o700)
            config=directory/'config.env'
            values={'MACSTATE_PROJECT_NAME':'macstate-test','MACSTATE_DEPLOY_DIR':str(directory),
                    'MACSTATE_UID':str(os.getuid()),'MACSTATE_GID':str(os.getgid()),
                    'MACSTATE_SERVER_IMAGE':'macstate-server:test','MACSTATE_ADMIN_EMAIL':'ops@example.com',
                    'MACSTATE_PUBLIC_ORIGIN':'https://fleet.example.com','MACSTATE_BIND_ADDRESS':'0.0.0.0',
                    'MACSTATE_PORT':'443','MACSTATE_TLS_MODE':'automatic'}
            config.write_text(''.join(f"{key}='{value}'\n" for key,value in values.items())); config.chmod(0o600)
            services=[{'Service':name,'State':'running','Health':'healthy' if name=='database' else ''}
                      for name in ('database','control','proxy')]
            def run(command,**_): return subprocess.CompletedProcess(command,0,json.dumps(services),'')
            def peer(_origin): return datetime(2030,1,25,tzinfo=timezone.utc)
            report=status.collect(config,runner=run,health=lambda origin,ca_file=None:(True,'healthy'),
                now=datetime(2030,1,1,tzinfo=timezone.utc),peer_certificate=peer)
            self.assertTrue(report['ok'])
            self.assertEqual(report['certificate']['renewalMode'],'automatic')
            self.assertEqual(report['certificate']['daysRemaining'],24)
            self.assertFalse(report['certificate']['renewalDue'])
            self.assertIn('Caddy manages renewal',status.render(report))

            def urgent(_origin): return datetime(2030,1,7,tzinfo=timezone.utc)
            report=status.collect(config,runner=run,health=lambda origin,ca_file=None:(True,'healthy'),
                now=datetime(2030,1,1,tzinfo=timezone.utc),peer_certificate=urgent)
            self.assertTrue(report['certificate']['valid'])
            self.assertTrue(report['certificate']['renewalDue'])
            self.assertFalse(report['ok'])
            self.assertIn('Caddy renewal needs attention',status.render(report))

if __name__=='__main__': unittest.main()
