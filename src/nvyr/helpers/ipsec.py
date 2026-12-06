"""Native strongSwan configuration, credentials and transactional reload."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from nvyr.errors import RecoveryError, RouterError, ValidationError
from nvyr.helpers import filesystem, template
from nvyr.helpers.process import cmd, rc_cmd, run

RUNTIME = Path('/run/nvyr-ipsec')
CREDENTIALS = Path('/config/auth/ipsec')
SERVICE = 'nvyr-ipsec.service'


def credential(name):
    try:
        descriptor = filesystem.open_source(CREDENTIALS, name)
        with os.fdopen(descriptor, 'rb') as source:
            return source.read()
    except OSError as error:
        raise ValidationError(f'Cannot read IPsec credential {name}: {error.strerror}') from error


def public_key(data, arguments, name):
    result = subprocess.run(['openssl', *arguments], input=data, capture_output=True, check=False)
    if result.returncode:
        raise ValidationError(f'Invalid IPsec credential {name}; supply an unencrypted PEM file')
    return result.stdout


def check_certificate(cert):
    certificate = cert['local-certificate']
    key = cert['private-key']
    expected = public_key(credential(certificate), ['x509', '-pubkey', '-noout'], certificate)
    actual = public_key(credential(key), ['pkey', '-passin', 'pass:', '-pubout'], key)
    # Charon cannot authenticate if the selected certificate and private key differ.
    if expected != actual:
        raise ValidationError(f'{certificate} and {key} do not form a certificate/key pair')
    for ca in cert['trusted-ca']:
        public_key(credential(ca), ['x509', '-noout'], ca)


def bundle(configuration):
    vpn = configuration['vpn']
    peers = {name: value for name, value in vpn.get('peer', {}).items() if 'disable' not in value}
    if not peers:
        return {}
    result = {}
    children = {}
    for name, peer in peers.items():
        children[name] = sorted(k for k, child in peer['child'].items() if 'disable' not in child)
        cert = peer['authentication'].get('certificate')
        if cert:
            for kind, filenames in [('private', [cert['private-key']]), ('x509', [cert['local-certificate']]),
                                    ('x509ca', cert['trusted-ca'])]:
                for filename in filenames:
                    result[f'{kind}/{filename}'] = credential(filename)

    variables = dict(peers=peers, ike_profiles=vpn['ike-profile'], esp_profiles=vpn['esp-profile'],
                     xfrm=configuration['xfrm'], vti=configuration['vti'])
    result['swanctl.conf'] = template.render('ipsec/swanctl.conf.j2', variables).encode()
    result['children.json'] = json.dumps(children, sort_keys=True).encode()
    return result


def activate():
    if run(['systemctl', 'is-active', '--quiet', SERVICE]):
        cmd(['systemctl', 'start', SERVICE])
    else:
        cmd(['systemctl', 'reload', SERVICE])


def retire(old, new):
    for name, children in old.items():
        actions = [('--child', f'{name}@{child}') for child in set(children) - set(new.get(name, ()))]
        if name not in new:
            actions = [('--ike', name)]
        for option, value in actions:
            # Queue the local teardown even if the remote router is offline.
            force = ['--force'] if option == '--ike' else []
            status, message = rc_cmd(['swanctl', '--terminate', option, value, '--timeout', '-1', *force])
            if status and 'no matching sas' not in message.lower():
                raise RouterError(message.strip())


def install(files):
    current = RUNTIME / 'current'
    before = current.resolve(strict=True) if current.is_symlink() else None
    if not files and not before:
        return
    filesystem.protected_directory(RUNTIME)
    if not files:
        cmd(['systemctl', 'stop', SERVICE])
        current.unlink()
        shutil.rmtree(before)
        return
    if before and all((before / name).is_file() and (before / name).read_bytes() == content
                      for name, content in files.items()) and len(files) == sum(p.is_file() for p in before.rglob('*')):
        if run(['systemctl', 'is-active', '--quiet', SERVICE]):
            activate()
        return

    after = Path(tempfile.mkdtemp(dir=RUNTIME))
    pending = RUNTIME / 'next'
    try:
        for name, content in files.items():
            path = after / name
            path.parent.mkdir(mode=0o700, exist_ok=True)
            with path.open('xb') as target:
                os.fchmod(target.fileno(), 0o600)
                target.write(content)
        pending.unlink(missing_ok=True)
        pending.symlink_to(after)
        pending.replace(current)
        activate()
        if before:
            retire(json.loads((before / 'children.json').read_bytes()), json.loads(files['children.json']))
    except (OSError, RouterError) as error:
        try:
            if current.is_symlink() and current.resolve() == after:
                if before:
                    pending.symlink_to(before)
                    pending.replace(current)
                    activate()
                else:
                    cmd(['systemctl', 'stop', SERVICE])
                    current.unlink()
        except (OSError, RouterError) as rollback:
            raise RecoveryError(f'IPsec configuration failed: {error}. Could not restore previous configuration: {rollback}') from rollback
        shutil.rmtree(after)
        raise
    if before:
        shutil.rmtree(before)
