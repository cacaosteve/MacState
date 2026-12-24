"""Rollback-aware deployment of the local development server (not a production updater)."""
import os
from pathlib import Path
import plistlib
import re
import shutil
import subprocess
import tempfile
import time
import urllib.request
from urllib.parse import urlsplit


class LocalLaunchdJob:
    def __init__(self, domain, name, plist, attempts=60, delay=1):
        self.domain, self.name, self.plist = domain, name, Path(plist)
        self.attempts, self.delay = attempts, delay

    def state(self):
        result = subprocess.run(['/bin/launchctl', 'print', self.domain + '/' + self.name],
                                capture_output=True, text=True)
        if result.returncode:
            return None
        lines = {line.strip() for line in result.stdout.splitlines()}
        if 'path = ' + str(self.plist) not in lines:
            raise RuntimeError('Loaded server uses a different launchd plist; refusing to replace it')
        return lines

    def stop(self):
        if self.state() is None:
            return
        subprocess.run(['/bin/launchctl', 'bootout', self.domain + '/' + self.name], check=True)
        for _ in range(50):
            if self.state() is None:
                return
            time.sleep(.2)
        raise RuntimeError('Server job did not stop')

    def start(self, path):
        subprocess.run(['/bin/launchctl', 'bootstrap', self.domain, str(path)], check=True)

    def healthy(self, path):
        with path.open('rb') as source:
            origin = plistlib.load(source)['EnvironmentVariables']['PUBLIC_ORIGIN']
        url = urlsplit(origin)
        if url.scheme != 'http' or url.hostname not in ('127.0.0.1', 'localhost', '::1') or url.username or url.password:
            raise ValueError('The local server health check requires a loopback HTTP origin')
        port = url.port or 80
        for _ in range(self.attempts):
            try:
                state = self.state()
                if state is not None and 'state = running' in state:
                    pids = [int(match.group(1)) for line in state
                            if (match := re.fullmatch(r'pid = (\d+)', line))]
                    if len(pids) == 1:
                        listener = subprocess.run(['/usr/sbin/lsof', '-nP', '-a', '-p', str(pids[0]),
                                                   f'-iTCP:{port}', '-sTCP:LISTEN', '-t'],
                                                  capture_output=True, text=True)
                        if listener.returncode == 0 and str(pids[0]) in listener.stdout.splitlines():
                            with urllib.request.urlopen(origin + '/health', timeout=2) as response:
                                if response.status == 200 and response.read().decode() == 'macstate-control-plane':
                                    return True
            except (OSError, ValueError):
                pass
            time.sleep(self.delay)
        return False


def atomic_copy(source, destination, mode):
    destination = Path(destination)
    fd, temporary = tempfile.mkstemp(prefix='.macstate-deploy-', dir=destination.parent)
    try:
        with os.fdopen(fd, 'wb') as output, Path(source).open('rb') as input_file:
            shutil.copyfileobj(input_file, output)
            output.flush()
            os.fchmod(output.fileno(), mode)
            os.fsync(output.fileno())
        os.replace(temporary, destination)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def deploy(binary, job, new_binary, new_job, was_running, stop, start, healthy):
    """On ordinary failures, restore prior artifacts and (if loaded) the prior job.

    Preserve the private backup directory if rollback cannot be completed. A crash,
    forced termination or incompatible database migration still needs manual recovery.
    """
    binary, job = Path(binary), Path(job)
    leftovers = list(binary.parent.glob('.server-rollback-*'))
    if leftovers:
        raise RuntimeError(f'Previous server rollback needs review: {leftovers[0]}')
    backup = Path(tempfile.mkdtemp(prefix='.server-rollback-', dir=binary.parent))
    old_binary, old_job = backup / 'server', backup / 'job.plist'
    binary_existed, job_existed = binary.exists(), job.exists()
    if binary_existed: atomic_copy(binary, old_binary, 0o700)
    if job_existed: atomic_copy(job, old_job, 0o600)
    if was_running and not (binary_existed and job_existed):
        raise RuntimeError(f'Loaded server artifacts are missing; backup retained at {backup}')
    if was_running:
        try:
            stop()
        except Exception as error:
            raise RuntimeError(f'Could not confirm the old job stopped; backup retained at {backup}') from error
    try:
        atomic_copy(new_binary, binary, 0o700)
        atomic_copy(new_job, job, 0o600)
        start(job)
        if not healthy(job): raise RuntimeError('Replacement server did not become healthy')
    except Exception as error:
        try:
            # stop() must be idempotent when no job is loaded.
            stop()
            if binary_existed: atomic_copy(old_binary, binary, 0o700)
            elif binary.exists(): binary.unlink()
            if job_existed: atomic_copy(old_job, job, 0o600)
            elif job.exists(): job.unlink()
            if was_running:
                start(job)
                if not healthy(job): raise RuntimeError('Restored server did not become healthy')
        except Exception as rollback_error:
            raise RuntimeError(f'Deployment failed and rollback was incomplete; backup retained at {backup}: {rollback_error}') from error
        shutil.rmtree(backup)
        raise RuntimeError('Deployment failed; prior server artifacts were restored') from error
    shutil.rmtree(backup)
