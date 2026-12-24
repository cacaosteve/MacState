#!/usr/bin/env python3
"""Prepare a new, private MacState self-host configuration without starting it."""
import argparse
import base64
import errno
import ipaddress
import os
from pathlib import Path
import re
import secrets
import ssl
import stat
import subprocess
import sys
import tempfile
import urllib.parse
import warnings

MAX_PEM = 1_048_576

def pem(path):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= MAX_PEM:
            raise ValueError('Certificate and key must be regular PEM files under 1 MiB')
        with os.fdopen(fd, 'rb', closefd=False) as stream:
            data = stream.read(MAX_PEM + 1)
    finally:
        os.close(fd)
    if not data or len(data) > MAX_PEM:
        raise ValueError('Certificate and key must be nonempty PEM files under 1 MiB')
    return data

def openssl(args, data):
    result = subprocess.run(['openssl'] + args, input=data, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, timeout=15)
    if result.returncode != 0:
        raise ValueError('TLS certificate or unencrypted private key is invalid or expires within one day')
    return result.stdout

def validate_tls(certificate, key):
    openssl(['x509', '-noout', '-checkend', '86400'], certificate)
    cert_public = openssl(['x509', '-pubkey', '-noout'], certificate)
    key_public = openssl(['pkey', '-pubout', '-passin', 'pass:'], key)
    if cert_public != key_public:
        raise ValueError('TLS certificate and private key do not match')

def validate_certificate_hostname(certificate, origin):
    """Check identity only; this does not establish chain trust or reachability."""
    host = urllib.parse.urlsplit(origin).hostname
    if not host: raise ValueError('HTTPS origin has no hostname')
    try:
        ipaddress.ip_address(host)
        flag, label = '-checkip', 'IP'
    except ValueError:
        flag, label = '-checkhost', 'Hostname'
    # OpenSSL's default hostname check accepts partial wildcards that other
    # TLS clients may reject. Require a SAN and reject those ambiguous names.
    decoder = getattr(getattr(ssl, '_ssl', None), '_test_decode_cert', None)
    if decoder is None: raise ValueError('Certificate hostname decoder is unavailable')
    with tempfile.TemporaryDirectory(prefix='macstate-cert-check-') as folder:
        path = Path(folder) / 'certificate.pem'
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(descriptor, 'wb') as stream: stream.write(certificate)
        try: info = decoder(str(path))
        except (OSError, ValueError, ssl.SSLError): raise ValueError('TLS certificate is invalid') from None
    names = info.get('subjectAltName', ())
    expected_type = 'IP Address' if flag == '-checkip' else 'DNS'
    if not any(kind == expected_type for kind, _ in names):
        raise ValueError('TLS certificate needs a matching subject alternative name')
    for kind, name in names:
        if kind == 'DNS' and '*' in name:
            parts = name.split('.')
            if len(parts) < 3 or parts[0] != '*' or any('*' in part for part in parts[1:]):
                raise ValueError('TLS certificate has an unsupported wildcard subject alternative name')
    env = dict(os.environ, LC_ALL='C', LANG='C')
    result = subprocess.run(['openssl', 'x509', '-noout', flag, host], input=certificate,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15, env=env)
    output = result.stdout.decode('utf-8', errors='replace').splitlines()
    if result.returncode == 0 and output == [f'{label} {host} does match certificate']:
        return
    error = result.stderr.decode('utf-8', errors='replace').lower()
    unsupported = 'unknown option' in error or 'unrecognized option' in error
    if not unsupported:
        raise ValueError('TLS certificate does not match the HTTPS origin')
    # macOS's system LibreSSL lacks x509 -checkhost. Older Python versions
    # provide hostname matching; fail closed rather than guessing from text.
    matcher = getattr(ssl, 'match_hostname', None)
    if matcher is None:
        raise ValueError('Hostname validation needs a recent OpenSSL or Python hostname matcher')
    try:
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', DeprecationWarning)
            matcher(info, host)
    except (OSError, ValueError, ssl.SSLError):
        raise ValueError('TLS certificate does not match the HTTPS origin') from None

def validate_origin(text, port):
    try:
        url = urllib.parse.urlsplit(text)
        host = url.hostname or ''
        if (url.scheme != 'https' or not host or not host.isascii() or
            not re.fullmatch(r'[A-Za-z0-9.-]+', host) or url.username is not None or
            url.password is not None or url.query or url.fragment or url.path not in ('', '/') or
            (url.port if url.port is not None else 443) != port):
            raise ValueError
        # Browsers omit the default HTTPS port and lowercase DNS names when
        # serializing Origin. Match that representation for CSRF validation.
        return 'https://' + host.lower() + (':' + str(port) if port != 443 else '')
    except ValueError:
        raise ValueError('Origin must be an HTTPS DNS name or IPv4 address with the chosen port and no path') from None

def quoted(value):
    if not value or any(c in value for c in "'\\\r\n\0"):
        raise ValueError('Configuration contains an unsupported character')
    return "'" + value + "'"

def require_private(path, directory=False):
    info = os.lstat(path)
    kind_ok = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode) and info.st_nlink == 1
    if not kind_ok or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError('Secret directory and files must be private and owned by this account')
    if sys.platform == 'darwin':
        listing = subprocess.run(['/bin/ls', '-lde', str(path)], capture_output=True, text=True, check=True)
        if len(listing.stdout.splitlines()) != 1:
            raise ValueError('Secret directory and files must not have access control lists')
    elif sys.platform.startswith('linux'):
        names = ['system.posix_acl_access'] + (['system.posix_acl_default'] if directory else [])
        for name in names:
            try: os.getxattr(path, name, follow_symlinks=False)
            except OSError as error:
                if error.errno not in {errno.ENODATA, errno.ENOTSUP, errno.EOPNOTSUPP}: raise
            else: raise ValueError('Secret directory and files must not have access control lists')
    else:
        raise ValueError('Only macOS and Linux hosts are supported')

def write_private(directory, name, data):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    descriptor = os.open(directory / name, flags, 0o600)
    try:
        require_private(directory / name)
        with os.fdopen(descriptor, 'wb', closefd=False) as stream:
            stream.write(data); stream.flush(); os.fsync(stream.fileno())
    finally:
        os.close(descriptor)

def automatic_tls_requirements(origin, email, port, bind):
    host = urllib.parse.urlsplit(origin).hostname or ''
    try:
        ipaddress.ip_address(host)
    except ValueError:
        labels = host.split('.')
        if (re.fullmatch(r'[0-9.]+',host) or len(labels) < 2 or host.endswith('.') or any(
                not re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?', label)
                for label in labels) or
            host.lower().endswith(('.localhost', '.local', '.internal', '.home.arpa',
                                   '.test', '.invalid', '.example'))):
            raise ValueError('Automatic TLS requires a public DNS hostname, not a local name or IP address')
    else:
        raise ValueError('Automatic TLS requires a public DNS hostname, not a local name or IP address')
    if port != 443:
        raise ValueError('Automatic TLS requires public HTTPS port 443')
    try:
        if ipaddress.IPv4Address(bind).is_loopback:
            raise ValueError('Automatic TLS needs a non-loopback bind address reachable by the certificate authority')
    except ipaddress.AddressValueError:
        raise ValueError('Bind address must be an IPv4 address') from None
    if not re.fullmatch(r'[A-Za-z0-9._+-]{1,200}@[A-Za-z0-9.-]{1,53}', email):
        raise ValueError('Enter a valid administrator email address for ACME certificate notices')

def render_caddyfile(origin, email):
    host = urllib.parse.urlsplit(origin).hostname
    if not host or not re.fullmatch(r'[A-Za-z0-9.-]+', host) or any(
            not re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?', label)
            for label in host.split('.')):
        raise ValueError('Invalid hostname for the Caddy configuration')
    if not re.fullmatch(r'[A-Za-z0-9._+-]{1,200}@[A-Za-z0-9.-]{1,53}', email):
        raise ValueError('Invalid email for the Caddy configuration')
    return ('{\n'
            '    admin off\n'
            f'    email {email}\n'
            '}\n\n'
            f'{host} {{\n'
            '    encode zstd gzip\n'
            '    reverse_proxy control:8080\n'
            '}\n').encode()

def initialize(directory, origin, email, certificate_path, key_path, port, bind, image,
               automatic_tls=False):
    if os.getuid() == 0 or os.getgid() == 0:
        raise ValueError('Run initialization as the non-root account that owns the secret files')
    directory = Path(directory).absolute()
    if directory.exists() or directory.is_symlink():
        raise ValueError('The destination already exists; choose a new directory')
    if not directory.parent.is_dir(): raise ValueError('The destination parent directory must already exist')
    origin = validate_origin(origin, port)
    if not 1 <= port <= 65535: raise ValueError('Port must be between 1 and 65535')
    try: bind = str(ipaddress.IPv4Address(bind))
    except ValueError: raise ValueError('Bind address must be an IPv4 address') from None
    if not re.fullmatch(r'[^\s@]{1,200}@[^\s@]{1,53}', email): raise ValueError('Enter an administrator email address')
    if not re.fullmatch(r'[A-Za-z0-9._/:@-]+', image): raise ValueError('Invalid server image name')
    if automatic_tls:
        automatic_tls_requirements(origin, email, port, bind)
        if certificate_path is not None or key_path is not None:
            raise ValueError('Do not provide certificate files with automatic TLS')
        cert = key = None
    else:
        if certificate_path is None or key_path is None:
            raise ValueError('Manual TLS needs both a certificate and a private key')
        cert, key = pem(certificate_path), pem(key_path)
        validate_tls(cert, key)
        validate_certificate_hostname(cert, origin)
    password = secrets.token_urlsafe(32)
    admin_password = secrets.token_urlsafe(24)
    mfa_encryption_key = base64.b64encode(secrets.token_bytes(32))
    database_url = 'postgres://macstate:' + urllib.parse.quote(password, safe='') + '@database:5432/macstate?sslmode=disable'
    settings = dict(MACSTATE_PROJECT_NAME='macstate-' + secrets.token_hex(5),
                    MACSTATE_DEPLOY_DIR=str(directory), MACSTATE_UID=str(os.getuid()), MACSTATE_GID=str(os.getgid()),
                    MACSTATE_SERVER_IMAGE=image, MACSTATE_ADMIN_EMAIL=email, MACSTATE_PUBLIC_ORIGIN=origin,
                    MACSTATE_BIND_ADDRESS=bind, MACSTATE_PORT=str(port),
                    MACSTATE_TLS_MODE='automatic' if automatic_tls else 'manual')
    config = ''.join(key + '=' + quoted(value) + '\n' for key, value in settings.items()).encode()
    os.mkdir(directory, 0o700)
    try:
        require_private(directory, directory=True)
        for name, data in [('database-password', password.encode()), ('database-url', database_url.encode()),
                           ('admin-password', admin_password.encode()),
                           ('mfa-encryption-key', mfa_encryption_key),
                           ('alert-webhook-secret', b''),
                           ('config.env', config)]:
            write_private(directory, name, data)
        if automatic_tls:
            data_directory = directory / 'caddy-data'
            os.mkdir(data_directory, 0o700)
            require_private(data_directory, directory=True)
            write_private(directory, 'Caddyfile', render_caddyfile(origin, email))
        else:
            write_private(directory, 'tls.crt', cert)
            write_private(directory, 'tls.key', key)
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try: os.fsync(fd)
        finally: os.close(fd)
    except Exception:
        raise RuntimeError('Initialization was incomplete; inspect the new private directory before removing it') from None
    return directory

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--directory', required=True)
    parser.add_argument('--origin', required=True, help='Public HTTPS origin, including nonstandard port')
    parser.add_argument('--email', required=True, help='Initial administrator email')
    parser.add_argument('--certificate', help='PEM certificate chain (required for manual TLS)')
    parser.add_argument('--private-key', help='Unencrypted PEM key matching the certificate (manual TLS)')
    parser.add_argument('--automatic-tls', action='store_true',
                        help='Let Caddy obtain and renew a publicly trusted certificate')
    parser.add_argument('--port', type=int, default=443)
    parser.add_argument('--bind-address', default='127.0.0.1', help='IPv4 listen address; default loopback only')
    parser.add_argument('--image', default='macstate-server:selfhost')
    args = parser.parse_args()
    result = initialize(args.directory, args.origin, args.email, args.certificate, args.private_key,
                        args.port, args.bind_address, args.image, automatic_tls=args.automatic_tls)
    print('Private configuration created:', result)
    print('Initial administrator password file:', result / 'admin-password')
    print('No containers were started.')
    if args.automatic_tls:
        print('Caddy will request and renew a public certificate after DNS and ports 80/443 are reachable.')
    else:
        print('Confirm the certificate matches the HTTPS origin before deployment.')

if __name__ == '__main__':
    try: main()
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        print('Initialization failed:', str(error), file=sys.stderr)
        sys.exit(1)
