"""Exercise the generated Quadlets against a separate dual-stack upstream."""

import json

import pytest

from nvyr.helpers.process import cmd
from tests.test_containers_live import application, host_link, inspect, pytestmark, runtime


@pytest.mark.parametrize('mode', ['l2', 'l3', 'l3s'])
def test_ipvlan_upstream(runtime, tmp_path, mode):
    parent = 'iv-parent'
    upstream = ['ip', '-n', 'iv-upstream']
    options = {'source-interface': parent}
    subnet4, subnet6 = '198.18.72', 'fd72::'
    if mode != 'l2':
        options['mode'] = mode
        subnet4, subnet6 = '198.18.73', 'fd73::'

    network = {'driver': {'ipvlan': options}, 'subnet': {
        f'{subnet4}.0/24': {'allocation-range': f'{subnet4}.30/32'},
        f'{subnet6}/64': {'allocation-range': f'{subnet6}30/128'},
    }}
    desired = {'network': {'LAN': network},
               'pod': {'POD': {'network': {'LAN': {'address': [f'{subnet4}.20', f'{subnet6}20'],
                                                   'interface-name': 'lan0'}}}},
               'name': {'MEMBER': {**application(), 'capability': ['net-raw'], 'pod': 'POD'},
                        'AUTO': {**application(), 'network': {'LAN': {}}}}}

    cmd(['ip', 'netns', 'add', 'iv-upstream'])
    try:
        cmd(['ip', 'link', 'add', parent, 'type', 'veth', 'peer', 'name', 'uplink', 'netns', 'iv-upstream'])
        cmd(['ip', 'link', 'set', parent, 'up'])
        cmd([*upstream, 'link', 'set', 'uplink', 'up'])
        cmd([*upstream, 'addr', 'add', '198.18.72.2/24', 'dev', 'uplink'])
        cmd([*upstream, 'addr', 'add', 'fd72::2/64', 'dev', 'uplink', 'nodad'])
        if mode != 'l2':
            cmd(['ip', 'addr', 'add', '198.18.72.1/24', 'dev', parent])
            cmd(['ip', 'addr', 'add', 'fd72::1/64', 'dev', parent, 'nodad'])
            cmd([*upstream, 'route', 'add', '198.18.73.0/24', 'via', '198.18.72.1'])
            cmd([*upstream, 'route', 'add', 'fd73::/64', 'via', 'fd72::1'])

        if mode == 'l3s':
            rules = tmp_path / 'conntrack.nft'
            rules.write_text('table inet iv_test {\n chain incoming {\n'
                             ' type filter hook prerouting priority filter; policy accept;\n'
                             ' ip saddr 198.18.72.2 ip daddr 198.18.73.20 ct state established counter\n'
                             ' ip6 saddr fd72::2 ip6 daddr fd73::20 ct state established counter\n }\n}\n')
            cmd(['nft', '-f', str(rules)])

        runtime.apply(runtime.generate(desired))
        parent_mac = host_link(parent)['address']
        for name, interface in [('MEMBER', 'lan0'), ('AUTO', 'eth0')]:
            pid = str(inspect(name)['State']['Pid'])
            link, = json.loads(cmd(['nsenter', '-t', pid, '-n', 'ip', '-j', '-d', 'link', 'show', interface]))
            assert link['address'] == parent_mac
            assert link['linkinfo']['info_data']['mode'] == mode

        for tool, external, endpoints in [
            ('ping', '198.18.72.2', [f'{subnet4}.20', f'{subnet4}.30']),
            ('ping6', 'fd72::2', [f'{subnet6}20', f'{subnet6}30']),
        ]:
            cmd(['podman', 'exec', 'MEMBER', tool, '-c', '2', '-W', '3', external])
            for destination in endpoints:
                cmd(['ip', 'netns', 'exec', 'iv-upstream', 'ping', '-c', '2', '-W', '3', destination])

        if mode == 'l3s':
            rules = json.loads(cmd(['nft', '-j', 'list', 'chain', 'inet', 'iv_test', 'incoming']))
            counts = [expr['counter']['packets'] for item in rules['nftables'] if 'rule' in item
                      for expr in item['rule']['expr'] if 'counter' in expr]
            assert len(counts) == 2 and all(counts)
    finally:
        runtime.apply(runtime.generate({}))
        cmd(['ip', 'netns', 'del', 'iv-upstream'])
        if mode == 'l3s':
            cmd(['nft', 'delete', 'table', 'inet', 'iv_test'])
