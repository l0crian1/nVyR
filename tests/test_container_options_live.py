"""Native option behavior in an explicitly enabled disposable Podman host."""

import json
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


def test_native_subnet_allocation_ranges(runtime):
    subnets = {'172.30.82.0/24': {'allocation-range': '172.30.82.90-172.30.82.90'},
               'fd00:82::/64': {'allocation-range': 'fd00:82::80/128'}}
    desired = {'network': {'LAN': {'subnet': subnets}},
               'pod': {'POD': {'network': {'LAN': {}}}},
               'name': {'MEMBER': {**application(), 'pod': 'POD'},
                        'STATIC': {**application(), 'network': {'LAN': {'address': ['172.30.82.10', 'fd00:82::10']}}}}}

    runtime.apply(runtime.generate(desired))
    for name, ipv4, ipv6 in [('MEMBER', '172.30.82.90', 'fd00:82::80'), ('STATIC', '172.30.82.10', 'fd00:82::10')]:
        addresses = cmd(['podman', 'exec', name, 'ip', 'addr', 'show', 'eth0'])
        assert f'inet {ipv4}/24' in addresses
        assert f'inet6 {ipv6}/64' in addresses

    del subnets['172.30.82.0/24']['allocation-range']
    runtime.apply(runtime.generate(desired))
    network, = json.loads(cmd(['podman', 'network', 'inspect', 'LAN']))
    by_prefix = {subnet['subnet']: subnet for subnet in network['subnets']}
    assert 'lease_range' not in by_prefix['172.30.82.0/24']
    assert by_prefix['fd00:82::/64']['lease_range'] == {'start_ip': 'fd00:82::80', 'end_ip': 'fd00:82::80'}
    addresses = cmd(['podman', 'exec', 'MEMBER', 'ip', 'addr', 'show', 'eth0'])
    assert 'inet6 fd00:82::80/64' in addresses
    assert 'inet 172.30.82.' in addresses and 'inet 172.30.82.90/24' not in addresses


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


def test_dual_stack_routes_through_secondary_vrf(runtime):
    """A routed client in BLUE receives replies from both a dual-homed service and a pod."""
    guest = {'subnet': {'172.30.0.0/24': {}, 'fd00:30::/64': {}}, 'vrf': 'BLUE', 'disable-dns': True,
             'no-default-route': True, 'default-route-distance': '200', 'isolation': {'disable': True},
             'route': {'198.51.100.0/24': {'next-hop': '172.30.0.1'},
                       '2001:db8:30::/64': {'next-hop': 'fd00:30::1', 'metric': '50'}}}
    desired = {
        'network': {'CORP': {'subnet': {'172.20.0.0/24': {}, 'fd00:20::/64': {}},
                             'default-route-distance': '100'}, 'GUEST': guest},
        'name': {'SERVICE': {**application(), 'network': {'CORP': {}, 'GUEST': {
            'id': '1', 'address': ['172.30.0.10', 'fd00:30::10']}}},
                 'MEMBER': {**application(), 'pod': 'POD'}},
        'pod': {'POD': {'network': {'GUEST': {'address': ['172.30.0.11', 'fd00:30::11']}}}},
    }

    def routes(name, family, prefix):
        pid = str(inspect(name)['State']['Pid'])
        return json.loads(cmd(['nsenter', '-t', pid, '-n', 'ip', '-j', family, 'route', 'show', 'exact', prefix]))

    def defaults(name, family):
        # Linux can combine equal-metric IPv6 defaults in one multipath route.
        return {hop['gateway'] for route in routes(name, family, 'default')
                for hop in route.get('nexthops', [route])}

    def selected_gateway(destination):
        pid = str(inspect('SERVICE')['State']['Pid'])
        route, = json.loads(cmd(['nsenter', '-t', pid, '-n', 'ip', '-j', 'route', 'get', destination]))
        return route['gateway']

    families = [
        ('-4', '198.51.100.0/24', '172.20.0.1', '172.30.0.1', ['172.30.0.10', '172.30.0.11']),
        ('-6', '2001:db8:30::/64', 'fd00:20::1', 'fd00:30::1', ['fd00:30::10', 'fd00:30::11']),
    ]
    cmd(['ip', 'link', 'add', 'BLUE', 'type', 'vrf', 'table', '2300'])
    try:
        cmd(['ip', 'link', 'set', 'BLUE', 'up'])
        cmd(['ip', 'netns', 'add', 'guest-client'])
        cmd(['ip', 'link', 'add', 'client-link', 'type', 'veth', 'peer', 'name', 'client0', 'netns', 'guest-client'])
        cmd(['ip', 'link', 'set', 'client-link', 'master', 'BLUE'])
        cmd(['ip', 'link', 'set', 'client-link', 'up'])
        cmd(['ip', 'address', 'add', '198.51.100.1/24', 'dev', 'client-link'])
        cmd(['ip', 'address', 'add', '2001:db8:30::1/64', 'dev', 'client-link', 'nodad'])
        client = ['ip', '-n', 'guest-client']
        cmd([*client, 'link', 'set', 'client0', 'up'])
        cmd([*client, 'address', 'add', '198.51.100.2/24', 'dev', 'client0'])
        cmd([*client, 'address', 'add', '2001:db8:30::2/64', 'dev', 'client0', 'nodad'])
        cmd([*client, 'route', 'add', '172.30.0.0/24', 'via', '198.51.100.1'])
        cmd([*client, 'route', 'add', 'fd00:30::/64', 'via', '2001:db8:30::1'])

        runtime.apply(runtime.generate(desired, vrfs=['BLUE']))
        assert host_link('pd-GUEST')['master'] == 'BLUE'
        for family, prefix, primary, secondary, targets in families:
            assert defaults('SERVICE', family) == {primary}
            assert not defaults('MEMBER', family)
            for name, target in zip(('SERVICE', 'MEMBER'), targets):
                route, = routes(name, family, prefix)
                assert route['gateway'] == secondary
                if family == '-6':
                    assert route['metric'] == 50
                cmd(['ip', 'netns', 'exec', 'guest-client', 'ping', family, '-c', '1', '-w', '5', target])

        del guest['route'], guest['no-default-route']
        runtime.apply(runtime.generate(desired, vrfs=['BLUE']))
        for family, prefix, primary, secondary, _ in families:
            service_defaults = routes('SERVICE', family, 'default')
            assert {r['gateway']: r['metric'] for r in service_defaults} == {primary: 100, secondary: 200}
            pod_default, = routes('MEMBER', family, 'default')
            assert (pod_default['gateway'], pod_default['metric']) == (secondary, 200)
            for name in ('SERVICE', 'MEMBER'):
                assert routes(name, family, prefix) == []

        probes = [('192.0.2.1', '172.20.0.1', '172.30.0.1'), ('2001:db8::1', 'fd00:20::1', 'fd00:30::1')]
        for destination, primary, _ in probes:
            assert selected_gateway(destination) == primary

        guest['default-route-distance'] = '20'
        runtime.apply(runtime.generate(desired, vrfs=['BLUE']))
        for destination, _, secondary in probes:
            assert selected_gateway(destination) == secondary

        del guest['default-route-distance'], desired['network']['CORP']['default-route-distance']
        runtime.apply(runtime.generate(desired, vrfs=['BLUE']))
        for family, _, primary, secondary, _ in families:
            assert defaults('SERVICE', family) == {primary, secondary}
            assert defaults('MEMBER', family) == {secondary}
    finally:
        runtime.apply(runtime.generate({}))
        cmd(['ip', 'netns', 'delete', 'guest-client'])
        cmd(['ip', 'link', 'delete', 'BLUE'])

def test_native_macvlan_static_dual_stack(runtime):
    parent = 'macnet-test'
    cmd(['ip', 'link', 'add', parent, 'type', 'dummy'])
    try:
        cmd(['ip', 'link', 'set', parent, 'up'])
        network = {'driver': {'macvlan': {'source-interface': parent, 'mode': 'bridge'}},
                   'ipam': 'host-local', 'subnet': {'198.18.77.0/24': {}, 'fd00:77::/64': {}}}
        desired = {'network': {'MACLAN': network},
                   'pod': {'POD': {'network': {'MACLAN': {'interface-name': 'lan0', 'mac-address': '02:ab:cd:00:00:22',
                                                          'address': ['198.18.77.22', 'fd00:77::22']}}}},
                   'name': {'MEMBER': {**application(), 'pod': 'POD'},
                            'CLIENT': {**application(), 'capability': ['net-raw'], 'network': {'MACLAN': {'mac-address': '02:ab:cd:00:00:11'}}}}}
        runtime.apply(runtime.generate(desired))
        assert cmd(['podman', 'exec', 'MEMBER', 'cat', '/sys/class/net/lan0/address']).strip() == '02:ab:cd:00:00:22'
        for tool, address in [('ping', '198.18.77.22'), ('ping6', 'fd00:77::22')]:
            cmd(['podman', 'exec', 'CLIENT', tool, '-c', '3', '-W', '3', address])
    finally:
        runtime.apply(runtime.generate({}))
        assert host_link(parent)['linkinfo']['info_kind'] == 'dummy'
        cmd(['ip', 'link', 'del', parent])
