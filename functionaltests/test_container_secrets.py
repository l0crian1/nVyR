"""Exercise operator secret rotation through configd and a real Quadlet container."""

from contextlib import closing
from hashlib import sha256
import secrets
import shlex

from functionaltests.container_scenarios import IDLE_SCRIPT
from nvyr.helpers.process import cmd
from nvyr.protocol import Client
from smoketests.assertions import assert_config_names_unused, assert_container_running
from smoketests.container_support import image
from smoketests.support import configuration_case


def test_secret_rotation(config, request, image, tmp_path):
    original = config.get_config()
    assert_config_names_unused(original, 'CTSECRET')
    name = 'functional-' + secrets.token_hex(8)
    source = tmp_path / 'secret'
    old = secrets.token_bytes(32)
    new = secrets.token_bytes(32)

    def operate(line):
        with closing(Client('/run/nvyr/configd.sock')) as client:
            result = client.request('execute', text=line)
        assert result.get('returncode', 0) == 0, result.get('text')

    def mounted_digest():
        return cmd(['podman', 'exec', 'CTSECRET', 'sha256sum', '/run/secrets/' + name]).split()[0]

    source.write_bytes(old)
    operate(f'add container secret {name} from-file {source}')
    try:
        with configuration_case(config, request, original):
            config.set(f'set container name CTSECRET image {shlex.quote(image)}')
            config.set('set container name CTSECRET command sh')
            config.set('set container name CTSECRET argument ' + shlex.quote(shlex.join(['-c', IDLE_SCRIPT])))
            config.set(f'set container name CTSECRET secret {name} mount')
            config.commit()
            identifier = assert_container_running('CTSECRET')['Id']
            assert mounted_digest() == sha256(old).hexdigest()

            source.write_bytes(new)
            operate(f'update container secret {name} from-file {source}')
            assert assert_container_running('CTSECRET')['Id'] == identifier
            assert mounted_digest() == sha256(old).hexdigest()

            operate('restart container CTSECRET')
            assert mounted_digest() == sha256(new).hexdigest()
    finally:
        operate(f'delete container secret {name}')
