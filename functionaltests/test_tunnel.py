"""GRE forwarding to an independent peer in an IPv4/IPv6 front-door VRF."""

import json
import os
from types import SimpleNamespace

import pytest

from functionaltests.native_network import managed_links, native_namespace
from nvyr.config_scripts import interface_bridge, interface_bridge_ports, interface_tunnel
from nvyr.helpers import interfaces, ip_tunnel
from nvyr.helpers.process import cmd
from nvyr.netlink_daemon import dispatch
from nvyr.op_scripts import tunnel


@pytest.mark.parametrize('kind', ip_tunnel.GRE_KINDS)
def test_fixed_peer(kind, native_namespace, tmp_path, monkeypatch):
    peer = f'gre-peer-{os.getpid()}'
    cmd(['ip', 'netns', 'add', peer])
    try:
        with managed_links(native_namespace, tmp_path) as manager:
            monkeypatch.setattr(interfaces.manager, 'request',
                                lambda operation, **kwargs: dispatch(manager, dict(version=1, operation=operation, **kwargs)))
            exercise_peer(kind, peer, manager)
    finally:
        cmd(['ip', 'netns', 'del', peer])


def exercise_peer(kind, peer, manager):
    def ip(*args):
        return cmd(['ip', *args])

    remote = ['ip', 'netns', 'exec', peer]
    for vrf, table in [('WAN', '101'), ('BLUE', '102')]:
        ip('link', 'add', vrf, 'type', 'vrf', 'table', table)
        ip('link', 'set', vrf, 'up')
    ip('link', 'add', 'upl', 'type', 'veth', 'peer', 'name', 'upl2', 'netns', peer)
    ip('link', 'set', 'upl', 'master', 'WAN')
    ip('link', 'set', 'upl', 'up')
    ip('-n', peer, 'link', 'set', 'upl2', 'up')
    ipv6 = kind.startswith('ip6')
    tap = kind.endswith('tap')
    local, other = ('2001:db8::1', '2001:db8::2') if ipv6 else ('192.0.2.1', '192.0.2.2')
    subnet = '/64' if ipv6 else '/30'
    flags = ['nodad'] if ipv6 else []
    ip('addr', 'add', local + subnet, 'dev', 'upl', *flags)
    ip('-n', peer, 'addr', 'add', other + subnet, 'dev', 'upl2', *flags)
    ip('route', 'add', 'unreachable', other)

    ip('-n', peer, 'link', 'add', 'peer0', 'type', kind, 'local', other, 'remote', local,
       'ikey', '101', 'okey', '100', 'icsum', 'ocsum', 'iseq', 'oseq')
    ip('-n', peer, 'link', 'set', 'peer0', 'up')
    port = 'peer0'
    if tap:
        port = 'peer0.20'
        ip('-n', peer, 'link', 'add', 'link', 'peer0', 'name', port, 'type', 'vlan', 'id', '20')
        ip('-n', peer, 'link', 'set', port, 'up')
    ip('-n', peer, 'addr', 'add', '198.51.100.2/30', 'dev', port)
    ip('-n', peer, 'addr', 'add', '2001:db8:2::2/64', 'dev', port, 'nodad')

    profile = {'encapsulation': {kind: {'input': {'key': '100', 'checksum': {}, 'sequence': {}},
                                        'output': {'key': '101', 'checksum': {}, 'sequence': {}}}},
               'remote-address': other, 'source-address': local, 'source-vrf': 'WAN', 'mtu': '1380'}
    l3 = {'address': ['198.51.100.1/30', '2001:db8:2::1/64'], 'vrf': 'BLUE',
          'ipv6': {'duplicate-address-detection': {'disable': True}}}
    tree = {'interfaces': {'tunnel': {'tun1': profile}}, 'vrf': {'name': {'WAN': {}, 'BLUE': {}}}}
    context = SimpleNamespace(effective=tree, previous_effective={}, recovery=False)
    if tap:
        tree['interfaces']['bridge'] = {'br0': {'vlan-filtering': {}, 'mtu': '1380', 'vif': {'20': l3 | {'mtu': '1380'}},
                                                'member': {'interface': {'tun1': {'vlan': {'20': {}}}}}}}
        bridge = interface_bridge.get_config(context)
        interface_bridge.apply(interface_bridge.generate(bridge, context), context)
    else:
        profile.update(l3)

    def apply():
        config = interface_tunnel.get_config(context)
        interface_tunnel.verify(config, context)
        interface_tunnel.apply(interface_tunnel.generate(config, context), context)

    try:
        apply()
        if tap:
            ports = interface_bridge_ports.get_config(context)
            interface_bridge_ports.verify(ports, context)
            interface_bridge_ports.apply(interface_bridge_ports.generate(ports, context), context)

        for first, second in [('198.51.100.1', '198.51.100.2'), ('2001:db8:2::1', '2001:db8:2::2')]:
            cmd(['ping', '-I', 'BLUE', '-n', '-c', '2', '-w', '5', second])
            cmd([*remote, 'ping', '-n', '-c', '2', '-w', '5', first])

        initial, = json.loads(tunnel.show(interface='tun1', raw=True))
        assert initial['linkinfo']['info_data']['link'] == 'WAN'
        tunnel.show(interface='tun1')
        profile['firewall-mark'] = '0x21'
        profile['outer'] = ({'ipv6': {'encapsulation-limit': 'none', 'traffic-class': 'inherit',
                                     'flow-label': '99', 'hop-limit': 'inherit', 'allow-local-remote': {}}} if ipv6 else
                            {'ipv4': {'disable-path-mtu-discovery': {}, 'ignore-df': {}, 'tos': 'inherit'}})
        del profile['encapsulation'][kind]['input']['sequence']
        profile['disable'] = {}
        apply()
        changed, = json.loads(tunnel.show(interface='tun1', raw=True))
        assert changed['ifindex'] == initial['ifindex'] and 'UP' not in changed['flags']
        assert ip_tunnel.observed(kind, changed['linkinfo']['info_data']) == ip_tunnel.settings(profile)

        # Another peer with the same addresses may already own the unkeyed tuple.
        ip('link', 'add', 'plain', 'type', kind, 'local', local, 'remote', other)
        del profile['source-vrf']
        apply()
        unbound, = json.loads(tunnel.show(interface='tun1', raw=True))
        assert ip_tunnel.observed(kind, unbound['linkinfo']['info_data']) == ip_tunnel.settings(profile)
        ip('link', 'del', 'plain')

        for key in ('outer', 'firewall-mark', 'disable'):
            del profile[key]
        profile['encapsulation'][kind] = {}
        apply()
        restored, = json.loads(tunnel.show(interface='tun1', raw=True))
        assert restored['ifindex'] == initial['ifindex'] and 'UP' in restored['flags']
        assert ip_tunnel.observed(kind, restored['linkinfo']['info_data']) == ip_tunnel.settings(profile)
    finally:
        if tap:
            manager.replace_bridge_ports({})
        manager.replace('tunnel', {})
        if tap:
            manager.replace('bridge', {})
        ip('route', 'del', 'unreachable', other)
        ip('link', 'del', 'upl')
        ip('link', 'del', 'BLUE')
        ip('link', 'del', 'WAN')
    assert manager.kernel.device('tun1') is None
