"""Verify namespace identity, localhost traffic and lifecycle in native Podman."""

from copy import deepcopy
from pathlib import Path
from shlex import join
import time

import pytest

from nvyr.helpers.process import cmd, rc_cmd
from tests.test_containers_live import application, inspect, pytestmark, runtime


def namespace(name):
    return Path(f'/proc/{inspect(name)["State"]["Pid"]}/ns/net').stat().st_ino


def check_traffic():
    cmd(['podman', 'exec', 'VPN', 'sh', '-ec', 'echo shared >/tmp/index.html; httpd -p 127.0.0.1:8080 -h /tmp'])
    for name in ('APP', 'SECOND'):
        assert namespace(name) == namespace('VPN')
        assert cmd(['podman', 'exec', name, 'wget', '-qO-', 'http://127.0.0.1:8080']).strip() == 'shared'


def test_network_container_restart_disable_and_failed_provider(runtime):
    desired = {'network': {'VPNLAN': {'subnet': {'172.29.245.0/24': {}}}},
               'name': {'VPN': {**application(), 'network': {'VPNLAN': {}}},
                        'APP': {**application(), 'network-container': 'VPN', 'host-name': 'downloader'},
                        'SECOND': {**application(), 'network-container': 'VPN'}}}
    runtime.apply(runtime.generate(desired))
    check_traffic()
    assert cmd(['podman', 'exec', 'APP', 'hostname']).strip() == 'downloader'
    before = {name: inspect(name)['Id'] for name in desired['name']}

    runtime.restart('APP')
    assert inspect('VPN')['Id'] == before['VPN']
    assert inspect('SECOND')['Id'] == before['SECOND']
    assert inspect('APP')['Id'] != before['APP']
    assert namespace('APP') == namespace('VPN')

    before['APP'] = inspect('APP')['Id']
    runtime.restart('VPN')
    assert all(inspect(name)['Id'] != old for name, old in before.items())
    check_traffic()

    broken = deepcopy(desired)
    broken['name']['VPN']['command'] = '/missing-test-command'
    broken['name']['VPN']['restart-policy'] = 'no'
    runtime.apply(runtime.generate(broken))
    assert runtime.read()['configuration'] == broken
    assert rc_cmd(['podman', 'container', 'exists', 'APP'])[0] == 1

    desired['name']['SECOND']['disable'] = True
    runtime.apply(runtime.generate(desired))
    desired['name']['VPN']['disable'] = True
    runtime.apply(runtime.generate(desired))
    for name in desired['name']:
        assert rc_cmd(['podman', 'container', 'exists', name])[0] == 1

    del desired['name']['VPN']['disable']
    runtime.apply(runtime.generate(desired))
    assert namespace('APP') == namespace('VPN')
    assert rc_cmd(['podman', 'container', 'exists', 'SECOND'])[0] == 1


def test_provider_process_failure_restarts_enabled_chain(runtime):
    workload = {'image': application()['image'], 'command': 'sh',
                'argument': join(['-c', 'trap "exit 0" TERM; while :; do sleep 1; done'])}
    desired = {'name': {'VPN': workload, 'APP': {**workload, 'network-container': 'VPN'},
                        'NESTED': {**workload, 'network-container': 'APP'}}}
    runtime.apply(runtime.generate(desired))
    previous = {name: inspect(name)['Id'] for name in desired['name']}
    cmd(['podman', 'kill', 'VPN'])

    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        current = cmd(['podman', 'ps', '--no-trunc', '--format', '{{.Names}} {{.ID}}'])
        running = dict(line.split() for line in current.splitlines())
        if all(name in running and running[name] != previous[name] for name in previous):
            break
        time.sleep(0.5)
    else:
        pytest.fail(f'Container chain did not restart: {running}')
    assert namespace('VPN') == namespace('APP') == namespace('NESTED')


def test_remove_interrupted_namespace_without_units(runtime):
    # This is the state at boot when Podman retains objects but /run has been cleared.
    for name, network in [('AOWNER', 'none'), ('ZCHILD', 'container:AOWNER')]:
        cmd(['podman', 'create', '--name', name, '--network', network,
             '--label', 'nvyr.managed=true', application()['image'], 'true'])
    runtime.remove_quadlets({'name': ['AOWNER', 'ZCHILD'], 'pod': [], 'network': []}, recovery=True)
    for name in ('AOWNER', 'ZCHILD'):
        assert rc_cmd(['podman', 'container', 'exists', name])[0] == 1


@pytest.mark.parametrize('provider', [
    {'image': 'localhost/missing-provider:test', 'gid': '1000'},
    {**application(), 'environment-file': 'no-such-test-file.env'},
    {**application(), 'device': {'/dev/missing-device-for-test': {}}, 'restart-policy': 'no'},
    {**application(), 'volume': {'DATA': {'source': '/missing-provider-volume', 'destination': '/data'}}},
])
def test_boot_with_unavailable_provider_starts_independent_container(runtime, provider):
    desired = {'name': {'VPN': provider,
                        'APP': {**application(), 'network-container': 'VPN'}, 'OTHER': application()}}
    runtime.apply(runtime.generate(desired, recovery=True))
    assert inspect('OTHER')['State']['Running']
    assert rc_cmd(['podman', 'container', 'exists', 'APP'])[0] == 1
