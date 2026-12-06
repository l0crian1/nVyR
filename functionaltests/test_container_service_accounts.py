"""Verify Podman identity separation using a local image on the installed router."""

from contextlib import closing
import pwd
import shlex
import subprocess
from pathlib import Path

from nvyr.helpers import container_accounts
from nvyr.helpers.process import cmd, rc_cmd
from nvyr.protocol import Client
from smoketests.assertions import assert_config_names_unused
from smoketests.container_support import image
from smoketests.support import configuration_case


def test_rootless_pod_and_mapped_volume(config, request, image, tmp_path):
    original = config.get_config()
    account = 'nvyr-test-apps'
    assert account not in original.get('system', {}).get('service-account', {})
    assert_config_names_unused(original, 'SCWEB', 'SCPOD', 'SCNET')
    archive = tmp_path / 'image.tar'
    cmd(['podman', 'save', '--output', str(archive), image], timeout=180)
    with configuration_case(config, request, original):
        config.set(f'set system service-account {account}')
        config.set(f'set container network SCNET service-account {account}')
        config.set('set container network SCNET subnet 198.18.73.0/28')
        config.set(f'set container pod SCPOD service-account {account}')
        config.set('set container pod SCPOD network SCNET')
        config.set('set container name SCWEB pod SCPOD')
        config.set('set container name SCWEB image ' + shlex.quote(image))
        config.set('set container name SCWEB command sleep')
        config.set('set container name SCWEB argument 900')
        config.set('set container name SCWEB volume DATA source test-data')
        config.set('set container name SCWEB volume DATA destination /data')
        config.set('set container name SCWEB volume DATA owner user 123')
        config.commit()
        owner = container_accounts.identify(account)
        assert pwd.getpwnam(account).pw_shell == '/usr/sbin/nologin'
        # The fixture's local image may be unavailable from any remote registry.
        with archive.open('rb') as source:
            subprocess.run(owner.command(['podman', 'load']), stdin=source, check=True, timeout=180)
        with closing(Client('/run/nvyr/configd.sock')) as client:
            result = client.request('execute', text='restart container SCWEB')
        assert not result.get('returncode'), result
        assert cmd(owner.command(['podman', 'info', '--format', '{{.Host.Security.Rootless}}'])).strip() == 'true'
        assert rc_cmd(['podman', 'container', 'exists', 'SCWEB'])[0] == 1
        cmd(owner.command(['podman', 'exec', '--user', '123', 'SCWEB', 'touch', '/data/probe']))
        start = int(next(line.split(':')[1] for line in Path('/etc/subuid').read_text().splitlines() if line.startswith(account + ':')))
        assert (owner.volumes / 'test-data/probe').stat().st_uid == start + 122
