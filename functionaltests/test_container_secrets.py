"""Exercise operator secret rotation through configd and a real Quadlet container."""

from contextlib import closing, contextmanager
from hashlib import sha256
import secrets
import shlex

import pytest

from functionaltests.container_scenarios import IDLE_SCRIPT
from nvyr.helpers import container_accounts
from nvyr.helpers.process import cmd, rc_cmd
from nvyr.protocol import Client
from smoketests.assertions import assert_config_names_unused, assert_container_running
from smoketests.container_support import image
from smoketests.support import configuration_case


def operate(line):
    with closing(Client('/run/nvyr/configd.sock')) as client:
        result = client.request('execute', text=line)
    assert result.get('returncode', 0) == 0, result.get('text')


@contextmanager
def stored_secret(selector, source):
    operate(f'add container secret {selector} from-file {source}')
    try:
        yield
    finally:
        operate(f'delete container secret {selector}')


@pytest.mark.parametrize('delivery', ['mount', 'env'])
def test_secret_rotation(config, request, image, tmp_path, delivery):
    original = config.get_config()
    assert_config_names_unused(original, 'CTSECRET')
    name = 'functional-' + secrets.token_hex(8)
    source = tmp_path / 'secret'
    old, new = secrets.token_bytes(32), secrets.token_bytes(32)
    if delivery == 'env':
        old, new = old.hex().encode(), new.hex().encode()

    def application_digest():
        if delivery == 'env':
            return cmd(['podman', 'exec', 'CTSECRET', 'cat', '/tmp/startup-digest']).split()[0]
        return cmd(['podman', 'exec', 'CTSECRET', 'sha256sum', '/run/secrets/' + name]).split()[0]

    source.write_bytes(old)
    with stored_secret(name, source):
        with configuration_case(config, request, original):
            config.set(f'set container name CTSECRET image {shlex.quote(image)}')
            config.set('set container name CTSECRET command sh')
            script = IDLE_SCRIPT
            if delivery == 'env':
                # A new podman exec process can receive a different environment from the application.
                script = 'printf %s "$API_KEY" | sha256sum > /tmp/startup-digest; ' + script
            config.set('set container name CTSECRET argument ' + shlex.quote(shlex.join(['-c', script])))
            attachment = 'env API_KEY' if delivery == 'env' else 'mount'
            config.set(f'set container name CTSECRET secret {name} {attachment}')
            config.commit()
            identifier = assert_container_running('CTSECRET')['Id']
            assert application_digest() == sha256(old).hexdigest()

            source.write_bytes(new)
            operate(f'update container secret {name} from-file {source}')
            assert assert_container_running('CTSECRET')['Id'] == identifier
            assert application_digest() == sha256(old).hexdigest()

            operate('restart container CTSECRET')
            assert application_digest() == sha256(new).hexdigest()


def test_same_secret_name_in_separate_accounts(config, request, tmp_path):
    account = 'nvyr-test-secrets'
    name = 'functional-' + secrets.token_hex(8)
    source = tmp_path / 'secret'
    with configuration_case(config, request, config.get_config()):
        config.set(f'set system service-account {account}')
        config.commit()
        owner = container_accounts.identify(account)
        exists = ['podman', 'secret', 'exists', name]
        source.write_bytes(secrets.token_bytes(32))
        with stored_secret(f'{name} service-account {account}', source):
            assert rc_cmd(exists)[0] == 1
            source.write_bytes(secrets.token_bytes(32))
            with stored_secret(name, source):
                assert rc_cmd(exists)[0] == 0
            assert rc_cmd(owner.command(exists))[0] == 0
