"""Native option behavior in an explicitly enabled disposable Podman host."""

from pathlib import Path

import pytest

from nvyr.errors import RouterError, Warning
from nvyr.helpers import container_config as config
from nvyr.op_scripts import containers as operations
from nvyr.helpers.process import cmd
from tests.test_containers_live import application, configuration_with_network, host_link, inspect, pytestmark, runtime


def test_native_capability_device_hostname_tmpfs(runtime):
    """Requested capabilities, mapped devices and volatile mounts reach the running process."""
    desired = {'name': {'LIVE': {
        **application(), 'capability': ['net-admin', 'net-raw'], 'host-name': 'nvyr-options',
        'device': {'/dev/null': {'destination': '/dev/test-null', 'permissions': 'rw'}},
        'tmpfs': {'/scratch': {'size': '8m', 'mode': '1777'}},
    }}}
    runtime.apply(runtime.generate(desired))
    assert cmd(['podman', 'exec', 'LIVE', 'hostname']).strip() == 'nvyr-options'
    cmd(['podman', 'exec', 'LIVE', 'sh', '-c', 'test -c /dev/test-null && echo test >/dev/test-null'])
    cmd(['podman', 'exec', 'LIVE', 'ip', 'link', 'add', 'test0', 'type', 'dummy'])
    mounts = cmd(['podman', 'exec', 'LIVE', 'cat', '/proc/mounts'])
    assert ' /scratch tmpfs ' in mounts
    assert 'size=8192k' in mounts


def test_native_environment_file_override_and_refresh(runtime):
    """Files stay confined, explicit variables win, and changed file contents trigger recreation."""
    source = Path('/config/containers/options-test.env')
    source.parent.mkdir(parents=True, exist_ok=True)
    source.write_text('FROM_FILE=hello\nOVERRIDE=file\nLITERAL=$HOME %n\n')
    desired = {'name': {'LIVE': {**application(), 'environment-file': source.name,
                               'environment': {'OVERRIDE': {'value': 'config'}}}}}
    try:
        runtime.apply(runtime.generate(desired))
        before = inspect()['Id']
        environment = cmd(['podman', 'exec', 'LIVE', 'env']).splitlines()
        assert 'FROM_FILE=hello' in environment
        assert 'OVERRIDE=config' in environment
        assert 'LITERAL=$HOME %n' in environment
        source.write_text('FROM_FILE=changed\n')
        runtime.apply(runtime.generate(desired))
        assert inspect()['Id'] != before
        assert 'FROM_FILE=changed' in cmd(['podman', 'exec', 'LIVE', 'env']).splitlines()
    finally:
        source.unlink()


def test_missing_environment_only_affects_its_container(runtime):
    source = Path(config.VOLUME_ROOT) / 'missing-environment-test.env'
    source.write_text('REQUIRED=yes\n')
    warnings = []
    runtime.report = warnings.append
    desired = {'name': {'LIVE': {**application(), 'environment-file': source.name, 'restart-policy': 'no'},
                        'OTHER': application()}}
    try:
        runtime.apply(runtime.generate(desired))
        identifier = inspect()['Id']
        source.unlink()
        desired['name']['OTHER']['memory'] = '64m'
        runtime.apply(runtime.generate(desired))
        assert inspect()['Id'] == identifier
        assert not warnings
        desired['name']['LIVE']['memory'] = '64m'
        runtime.apply(runtime.generate(desired))
        assert any(isinstance(item, Warning) and str(source) in item.message for item in warnings)
        assert inspect('OTHER')['State']['Running']
        assert not Path(config.environment_path('LIVE')).exists()
        unit = config.unit_name('LIVE')
        assert cmd(['systemctl', 'show', '-p', 'ActiveState', '--value', unit]).strip() == 'failed'
        assert 'EnvironmentFile=' in (runtime.quadlets / (unit + '.container')).read_text()
    finally:
        source.unlink(missing_ok=True)


def test_missing_bind_source_can_be_restored_and_restarted(runtime, tmp_path):
    source = tmp_path / 'external'
    warnings = []
    runtime.report = warnings.append
    desired = {'name': {'LIVE': {**application(), 'restart-policy': 'no', 'volume': {
        'DATA': {'source': str(source), 'destination': '/data'}}}, 'OTHER': application()}}
    runtime.apply(runtime.generate(desired))
    assert any(isinstance(item, Warning) and str(source) in item.message for item in warnings)
    assert inspect('OTHER')['State']['Running']
    source.write_text('restored')
    runtime.restart('LIVE')
    assert cmd(['podman', 'exec', 'LIVE', 'cat', '/data']) == 'restored'


@pytest.mark.parametrize('disable', [True, False])
def test_removing_unit_with_named_owner_after_tag_loss(runtime, tmp_path, disable):
    tag = 'localhost/nvyr-owner-test:old'
    cmd(['podman', 'tag', application()['image'], tag])
    desired = {'name': {'LIVE': {**application(), 'image': tag, 'volume': {
        'DATA': {'source': str(tmp_path), 'destination': '/data', 'owner': {'user': 'root'}}}}}}
    try:
        runtime.apply(runtime.generate(desired))
        cmd(['podman', 'untag', tag, tag])
        if disable:
            desired['name']['LIVE']['disable'] = True
        else:
            del desired['name']['LIVE']
        runtime.apply(runtime.generate(desired))
        assert not (runtime.quadlets / (config.unit_name('LIVE') + '.container')).exists()
    finally:
        cmd(['podman', 'rmi', '--ignore', tag])


def test_native_image_removal_checks_configured_tags(runtime, monkeypatch):
    tag = 'localhost/nvyr-delete-test:latest'
    alias = 'localhost/nvyr-delete-test:extra'
    base = application()['image']
    cmd(['podman', 'tag', base, tag, alias])
    desired = {'name': {'DISABLED': {'image': 'nvyr-delete-test', 'disable': True},
                        'APP': {**application(), 'image': tag}}}
    monkeypatch.setattr(operations, 'configured_state', lambda: {'configuration': desired})
    try:
        runtime.apply(runtime.generate(desired))
        cmd(['podman', 'commit', 'APP', tag])
        identifier = cmd(['podman', 'image', 'inspect', '--format', '{{.Id}}', tag]).strip()
        assert inspect('APP')['Image'] != identifier
        cmd(['podman', 'tag', tag, alias])
        for reference in [tag, 'nvyr-delete-test', identifier[:12]]:
            with pytest.raises(RouterError, match='APP, DISABLED'):
                operations._remove(reference)
        operations._remove(alias)
        assert cmd(['podman', 'image', 'inspect', '--format', '{{.Id}}', tag]).strip() == identifier
    finally:
        runtime.apply(runtime.generate({}))
        cmd(['podman', 'rmi', '--ignore', tag, alias])


def test_native_entrypoint_override_and_clear(runtime):
    """Entrypoint is argv rather than shell interpolation and an empty override is honored."""
    desired = {'name': {'LIVE': {'image': application()['image'], 'entrypoint': 'sleep', 'argument': 'infinity'}}}
    runtime.apply(runtime.generate(desired))
    assert inspect()['State']['Running']
    assert inspect()['Config']['Entrypoint'] == ['sleep']
    desired['name']['LIVE']['entrypoint'] = ''
    desired['name']['LIVE']['command'] = 'sleep'
    runtime.apply(runtime.generate(desired))
    assert not inspect()['Config']['Entrypoint']
    assert inspect()['State']['Running']
    desired['name']['LIVE']['entrypoint'] = 'sh -c "exec sleep infinity" "$HOME %n"'
    del desired['name']['LIVE']['command']
    del desired['name']['LIVE']['argument']
    runtime.apply(runtime.generate(desired))
    assert inspect()['Config']['Entrypoint'] == ['sh', '-c', 'exec sleep infinity', '$HOME %n']
    assert inspect()['State']['Running']


def test_native_tun_device(runtime):
    """TUN is available through an explicit device mapping without privileged mode."""
    desired = {'name': {'LIVE': {**application(), 'capability': ['net-admin'],
                               'device': {'/dev/net/tun': {'permissions': 'rw'}}}}}
    runtime.apply(runtime.generate(desired))
    cmd(['podman', 'exec', 'LIVE', 'test', '-c', '/dev/net/tun'])
    assert not inspect()['HostConfig']['Privileged']


def test_native_container_dns(runtime):
    """Explicit DNS servers are forwarded by Aardvark; disable-dns preserves the image file."""
    desired = configuration_with_network()
    desired['name']['LIVE']['name-server'] = ['1.1.1.1', '9.9.9.9']
    runtime.apply(runtime.generate(desired))
    assert inspect()['HostConfig']['Dns'] == ['1.1.1.1', '9.9.9.9']
    del desired['name']['LIVE']['name-server']
    desired['name']['LIVE']['disable-dns'] = True
    runtime.apply(runtime.generate(desired))
    assert inspect()['ResolvConfPath'] == ''
    assert inspect()['State']['Running']


def test_native_privileged(runtime):
    """Privileged mode is explicit and does not retain contradictory capability drops."""
    desired = {'name': {'LIVE': {**application(), 'privileged': True}}}
    runtime.apply(runtime.generate(desired))
    assert inspect()['HostConfig']['Privileged']
    status = cmd(['podman', 'exec', 'LIVE', 'cat', '/proc/1/status'])
    assert 'NoNewPrivs:\t0' in status


def test_native_network_vrf_and_mtu(runtime):
    """Netavark attaches its own bridge to a VRF and sets bridge/veth MTUs."""
    cmd(['ip', 'link', 'add', 'OPTBLUE', 'type', 'vrf', 'table', '2011'])
    cmd(['ip', 'link', 'set', 'OPTBLUE', 'up'])
    desired = configuration_with_network()
    desired['network']['LIVE'].update({'vrf': 'OPTBLUE', 'mtu': '1400', 'disable-dns': True})
    desired['name']['LIVE']['capability'] = ['net-raw']
    try:
        runtime.apply(runtime.generate(desired, vrfs=['OPTBLUE']))
        assert host_link('pd-LIVE')['master'] == 'OPTBLUE'
        assert host_link('pd-LIVE')['mtu'] == 1400
        assert host_link('pd-LIVE-0')['mtu'] == 1400
        cmd(['podman', 'exec', 'LIVE', 'ping', '-c', '1', '-W', '2', '172.29.210.1'])
    finally:
        runtime.apply(runtime.generate({}))
        cmd(['ip', 'link', 'delete', 'OPTBLUE'])


def test_native_ipv6_network_vrf(runtime):
    """IPv6 gateway reachability survives Netavark's VRF bridge attachment."""
    cmd(['ip', 'link', 'add', 'OPTBLUE6', 'type', 'vrf', 'table', '2012'])
    cmd(['ip', 'link', 'set', 'OPTBLUE6', 'up'])
    desired = {
        'network': {'LIVE': {'subnet': {'fd00:29:210::/64': {}}, 'vrf': 'OPTBLUE6', 'disable-dns': True}},
        'name': {'LIVE': {**application(), 'network': {'LIVE': {}}, 'capability': ['net-raw']}},
    }
    try:
        runtime.apply(runtime.generate(desired, vrfs=['OPTBLUE6']))
        assert host_link('pd-LIVE')['master'] == 'OPTBLUE6'
        cmd(['podman', 'exec', 'LIVE', 'ping6', '-c', '1', '-W', '2', 'fd00:29:210::1'])
    finally:
        runtime.apply(runtime.generate({}))
        cmd(['ip', 'link', 'delete', 'OPTBLUE6'])
