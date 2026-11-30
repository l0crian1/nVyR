"""IPv6 lookups and locally sourced traffic after withdrawal of a cached route."""

import json
import os

import pytest

from functionaltests.native_network import network_namespace
from nvyr.helpers.process import cmd, rc_cmd
from smoketests.support import wait_for


@pytest.fixture
def router():
    with network_namespace() as router_ns, network_namespace() as peer_ns:
        ip = ['ip', '-n', router_ns]
        peer = ['ip', '-n', peer_ns]
        cmd([*ip, 'link', 'add', 'blue', 'type', 'vrf', 'table', '100'])
        cmd([*ip, 'link', 'set', 'blue', 'up'])
        # Give automatic source selection a second interface in the VRF.
        cmd([*ip, 'link', 'add', 'lan', 'type', 'dummy'])
        cmd([*ip, 'link', 'set', 'lan', 'master', 'blue', 'up'])
        cmd([*ip, 'addr', 'add', '2001:db8:60::1/64', 'dev', 'lan', 'nodad'])

        cmd([*ip, 'link', 'add', 'edge', 'type', 'veth', 'peer', 'name', 'uplink', 'netns', peer_ns])
        cmd([*ip, 'link', 'set', 'edge', 'master', 'blue', 'up'])
        cmd([*peer, 'link', 'set', 'uplink', 'up'])
        cmd([*ip, 'addr', 'add', '2001:db8:77::1/64', 'dev', 'edge', 'nodad'])
        cmd([*peer, 'addr', 'add', '2001:db8:77::2/64', 'dev', 'uplink', 'nodad'])
        for subnet in (1, 2, 3):
            cmd([*peer, 'addr', 'add', f'fd42:100:0:{subnet}::2/128', 'dev', 'uplink', 'nodad'])
        yield router_ns


@pytest.mark.parametrize('layout', ['covering', 'disjoint'])
@pytest.mark.parametrize('shared', [True, False], ids=['nhid', 'inline'])
def test_ipv6_route_withdrawal(router, layout, shared):
    ip = ['ip', '-n', router, '-6']
    route = [*ip, 'route']
    withdrawn = 'fd42:100:0:3::/64'
    warm_target = 'fd42:100:0:3::2'
    if layout == 'covering':
        survivors = {'fd42:100::/48': warm_target}
        path = ['via', '2001:db8:77::2', 'dev', 'edge']
    else:
        survivors = {
            'fd42:100:0:1::/64': 'fd42:100:0:1::2',
            'fd42:100:0:2::/64': 'fd42:100:0:2::2',
        }
        path = ['dev', 'edge']

    if shared:
        cmd([*ip, 'nexthop', 'add', 'id', '501', *path])
        path = ['nhid', '501']
    for prefix in [*survivors, withdrawn]:
        cmd([*route, 'add', prefix, 'vrf', 'blue', *path])

    cpus = sorted(os.sched_getaffinity(0))
    warm_cpu = cpus[0]
    ping = ['ip', 'netns', 'exec', router, 'ping', '-6', '-n', '-I', 'blue', '-c', '2', '-i', '0.2', '-W', '1']
    pinned = ['taskset', '-c', str(warm_cpu)]
    cmd([*pinned, *route, 'get', warm_target, 'vrf', 'blue'])
    wait_for(lambda: rc_cmd([*pinned, *ping, warm_target]),
             lambda result: result[0] == 0 and ', 0% packet loss' in result[1],
             description=f'two replies from {warm_target} on CPU {warm_cpu} before withdrawal')

    cmd([*route, 'del', withdrawn, 'vrf', 'blue'])
    assert not json.loads(cmd([*ip, '-j', 'route', 'show', 'vrf', 'blue', 'exact', withdrawn]))
    for prefix in survivors:
        installed, = json.loads(cmd([*ip, '-j', 'route', 'show', 'vrf', 'blue', 'exact', prefix]))
        assert installed['dst'] == prefix and installed['dev'] == 'edge', installed

    selected_cpus = sorted({warm_cpu, cpus[-1]})
    lookup_failures = []
    # A later probe can refresh the cache. Record the first lookup before sending traffic.
    for cpu in selected_cpus:
        pinned = ['taskset', '-c', str(cpu)]
        for destination in survivors.values():
            status, result = rc_cmd([*pinned, *ip, '-j', 'route', 'get', destination, 'vrf', 'blue'])
            if status or json.loads(result)[0].get('prefsrc') != '2001:db8:77::1':
                lookup_failures.append(f'{destination} CPU {cpu} lookup: {result.strip()}')
    assert not lookup_failures, '\n'.join(lookup_failures)

    def traffic_failures():
        failures = []
        for cpu in selected_cpus:
            pinned = ['taskset', '-c', str(cpu)]
            for destination in survivors.values():
                status, result = rc_cmd([*pinned, *ping, destination])
                if status or ', 0% packet loss' not in result:
                    failures.append(f'{destination} CPU {cpu} ping: {result.strip()}')
        return failures

    wait_for(traffic_failures, lambda failures: not failures, timeout=10,
             description='two consecutive replies on each selected CPU')
