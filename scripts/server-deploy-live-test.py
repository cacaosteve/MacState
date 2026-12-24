#!/usr/bin/env python3
"""Exercise production deployment and health code using an isolated launchd job."""
import os
from pathlib import Path
import plistlib
import socket
import subprocess
import tempfile
import uuid
from dev_paths import development_directory
from server_deploy import deploy, LocalLaunchdJob


def main():
    with tempfile.TemporaryDirectory(prefix='.deploy-test-', dir=development_directory()) as directory:
        root = Path(directory)
        label = 'dev.macstate.deploy-test.' + uuid.uuid4().hex
        domain = f'gui/{os.getuid()}'
        binary, job = root / 'server', root / 'job.plist'
        replacement, replacement_job = root / 'replacement', root / 'replacement.plist'
        marker = root / 'started'
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            port = sock.getsockname()[1]
        origin = f'http://127.0.0.1:{port}'

        def program(value, reply):
            return ('''#!/usr/bin/python3
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(REPLY)
    def log_message(self, *args): pass
server = HTTPServer(('127.0.0.1', PORT), Handler)
Path(MARKER).write_text(VALUE)
server.serve_forever()
'''.replace('REPLY', repr(reply.encode())).replace('PORT', str(port))
                .replace('MARKER', repr(str(marker))).replace('VALUE', repr(value)).encode())

        old_program = program('old', 'macstate-control-plane')
        bad_program = program('bad', 'unhealthy replacement')
        new_program = program('new', 'macstate-control-plane')
        binary.write_bytes(old_program); os.chmod(binary, 0o700)
        replacement.write_bytes(bad_program); os.chmod(replacement, 0o700)
        config = {'Label': label, 'ProgramArguments': [str(binary)], 'RunAtLoad': True,
                  'EnvironmentVariables': {'PUBLIC_ORIGIN': origin},
                  'StandardOutPath': str(root / 'out.log'), 'StandardErrorPath': str(root / 'error.log')}
        old_job = plistlib.dumps(config)
        config['EnvironmentVariables']['MACSTATE_DEPLOY_TEST'] = 'replacement'
        job.write_bytes(old_job); os.chmod(job, 0o600)
        replacement_job.write_bytes(plistlib.dumps(config)); os.chmod(replacement_job, 0o600)
        controller = LocalLaunchdJob(domain, label, job, attempts=30, delay=.1)

        try:
            controller.start(job)
            if not controller.healthy(job): raise RuntimeError('old fixture did not become healthy')
            try:
                deploy(binary, job, replacement, replacement_job, True,
                       controller.stop, controller.start, controller.healthy)
            except RuntimeError as error:
                if str(error) != 'Deployment failed; prior server artifacts were restored': raise
            else:
                raise AssertionError('unhealthy replacement unexpectedly succeeded')
            assert binary.read_bytes() == old_program and job.read_bytes() == old_job
            assert marker.read_text() == 'old' and controller.healthy(job)
            assert not list(root.glob('.server-rollback-*'))
            print('PASS: production health check rejected a live replacement and launchd restarted the old job')

            replacement.write_bytes(new_program); os.chmod(replacement, 0o700)
            deploy(binary, job, replacement, replacement_job, True,
                   controller.stop, controller.start, controller.healthy)
            assert binary.read_bytes() == new_program and marker.read_text() == 'new'
            assert controller.healthy(job) and not list(root.glob('.server-rollback-*'))
            print('PASS: production health check accepted the healthy replacement under launchd')
        finally:
            controller.stop()


if __name__ == '__main__': main()
