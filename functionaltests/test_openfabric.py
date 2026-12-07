"""Dual-stack leaf/spine forwarding with a Babel router behind the second leaf."""

from contextlib import ExitStack
import json
from pathlib import Path
import re
import shutil
import uuid

from functionaltests.mpls_peer import processes
from nvyr.config_scripts import protocols_babel, protocols_openfabric
from nvyr.helpers import frr_babel, frr_openfabric
from nvyr.helpers.process import cmd, rc_cmd
from smoketests.support import wait_for


def ip(node, *args):
    return cmd(['ip', '-n', node, *args])


def address(node, family):
    return f'198.18.92.{node + 1}' if family == '-4' else f'2001:db8:92::{node + 1}'


def node_config(index, ports):
    native = ''
    if index < 4:
        circuits = {port: {'address-family': ['ipv4-unicast', 'ipv6-unicast'],
                           'timers': {'hello-interval': '1', 'hello-multiplier': '3'}, 'bfd': {}}
                    for port in ports if port != 'babel0'}
        circuits['lo'] = {'address-family': ['ipv4-unicast', 'ipv6-unicast'], 'passive': {}}
        settings = {'net': [f'49.0001.0000.0000.000{index + 1}.00'],
                    'options': {'fabric-tier': '0' if index < 2 else '1'},
                    'timers': {'lsp-generation': '1'}, 'interface': circuits}
        if index == 1:
            settings['address-family'] = {
                'ipv4-unicast': {'redistribute': {'babel': {'route-map': 'FROM-BABEL'}}},
                'ipv6-unicast': {'redistribute': {'babel': {}}},
            }
            native = ('ip prefix-list EDGE seq 10 permit 198.18.92.5/32\n'
                      'route-map FROM-BABEL permit 10\n match ip address prefix-list EDGE\nexit\n')
        desired = protocols_openfabric.generate({'openfabric': settings}, None)
        native = frr_openfabric.adapter.replace(native, desired)
    if index in (1, 4):
        source = 'openfabric' if index == 1 else 'connected'
        babel = {'interface': {'babel0': {'type': 'wired', 'hello-interval': '500', 'update-interval': '2000'}},
                 'redistribute': {af: {source: {}} for af in ('ipv4', 'ipv6')}}
        desired = protocols_babel.generate({'babel': babel}, None)
        native = frr_babel.adapter.replace(native, desired)
    if index == 0:
        native = native.removesuffix('end\n')
        native += ('route-map FABRIC-ONLY permit 10\n match source-protocol openfabric\nexit\n'
                   'router bgp 65001\n bgp router-id 198.18.92.1\n'
                   ' address-family ipv4 unicast\n'
                   '  redistribute openfabric route-map FABRIC-ONLY\n'
                   '  redistribute connected route-map FABRIC-ONLY\n exit-address-family\nexit\n')
    return native


def check_forwarding(nodes, origin, target):
    for family in ('-4', '-6'):
        probe = ['ip', 'netns', 'exec', nodes[origin], 'ping', family, '-I', address(origin, family),
                 '-c', '1', '-W', '1', address(target, family)]
        wait_for(lambda: rc_cmd(probe), lambda result: result[0] == 0,
                 description=f'{family} forwarding {origin} to {target}', timeout=60)


def check_route(node, family, target, protocol, ports):
    prefix = address(target, family) + ('/32' if family == '-4' else '/128')
    wait_for(lambda: ip(node, family, 'route', 'show', prefix),
             lambda route: f'proto {protocol} ' in route and set(re.findall(r'\bdev (\S+)', route)) == set(ports),
             description=f'{protocol} {prefix} through {ports}', timeout=60)


def test_dual_stack_fabric_and_babel_redistribution():
    prefix = 'of' + uuid.uuid4().hex[:7]
    nodes = [prefix + str(index) for index in range(5)]
    links = [(0, 2, 'a0'), (0, 3, 'a1'), (1, 2, 'b0'), (1, 3, 'b1'), (1, 4, 'babel0')]
    with ExitStack() as cleanup:
        for index, node in enumerate(nodes):
            cmd(['ip', 'netns', 'add', node])
            cleanup.callback(cmd, ['ip', 'netns', 'del', node])
            ip(node, 'link', 'set', 'lo', 'up')
            ip(node, 'address', 'add', address(index, '-4') + '/32', 'dev', 'lo')
            ip(node, '-6', 'address', 'add', address(index, '-6') + '/128', 'dev', 'lo', 'nodad')
            cmd(['ip', 'netns', 'exec', node, 'sysctl', '-qw', 'net.ipv4.ip_forward=1',
                 'net.ipv6.conf.all.forwarding=1'])

        ip(nodes[4], 'address', 'add', '198.18.92.42/32', 'dev', 'lo')

        for num, (left, right, port) in enumerate(links):
            ip(nodes[left], 'link', 'add', port, 'type', 'veth', 'peer', 'name', port, 'netns', nodes[right])
            for side, node in enumerate((nodes[left], nodes[right]), 1):
                ip(node, 'address', 'add', f'198.18.93.{4 * num + side}/30', 'dev', port)
                ip(node, 'link', 'set', port, 'up')

        for index, node in enumerate(nodes):
            ports = [port for left, right, port in links if index in (left, right)]
            daemons = ['zebra']
            if index < 4:
                daemons.extend(('bfdd', 'fabricd'))
            if index == 0:
                daemons.append('bgpd')
            if index in (1, 4):
                daemons.append('babeld')
            directory = Path('/run/frr') / node
            assert not directory.exists()
            cleanup.callback(shutil.rmtree, directory)
            cleanup.enter_context(processes(directory, node, node_config(index, ports), daemons=daemons))

        fabric_bfd = ['vtysh', '--vty_socket', '/run/frr/' + nodes[0], '-c', 'show bfd peers json']
        wait_for(lambda: json.loads(cmd(fabric_bfd)),
                 lambda peers: {peer.get('interface') for peer in peers if peer.get('status') == 'up'} >= {'a0', 'a1'},
                 description='OpenFabric created BFD sessions on both uplinks', timeout=45)

        for family in ('-4', '-6'):
            check_route(nodes[0], family, 1, 'openfabric', ['a0', 'a1'])
            check_route(nodes[0], family, 4, 'openfabric', ['a0', 'a1'])
            check_route(nodes[4], family, 0, 'babel', ['babel0'])
        # The same BGP import map accepts a fabric route and filters the leaf's own connected network.
        bgp = ['vtysh', '--vty_socket', '/run/frr/' + nodes[0], '-c', 'show bgp ipv4 unicast json']
        routes = wait_for(lambda: json.loads(cmd(bgp))['routes'], lambda table: '198.18.92.2/32' in table,
                          description='BGP imports the remote leaf through the source-protocol match', timeout=30)
        assert '198.18.93.0/30' not in routes
        wait_for(lambda: ip(nodes[1], '-4', 'route', 'show', '198.18.92.42/32'),
                 lambda route: 'proto babel' in route, description='second Babel prefix at the border', timeout=30)
        assert not ip(nodes[0], '-4', 'route', 'show', '198.18.92.42/32').strip()
        check_forwarding(nodes, 0, 4)

        ip(nodes[0], 'link', 'set', 'a0', 'down')
        for family in ('-4', '-6'):
            check_route(nodes[0], family, 1, 'openfabric', ['a1'])
        check_forwarding(nodes, 0, 4)
        ip(nodes[0], 'link', 'set', 'a0', 'up')
        fabric_bfd = ['vtysh', '--vty_socket', '/run/frr/' + nodes[0], '-c', 'show bfd peers json']
        wait_for(lambda: json.loads(cmd(fabric_bfd)),
                 lambda peers: {peer.get('interface') for peer in peers if peer.get('status') == 'up'} >= {'a0', 'a1'},
                 description='OpenFabric created BFD sessions on both uplinks', timeout=45)

        for family in ('-4', '-6'):
            check_route(nodes[0], family, 1, 'openfabric', ['a0', 'a1'])
        check_forwarding(nodes, 4, 0)

        # Removing one import must withdraw the route from the fabric while Babel still owns it.
        configure = ['vtysh', '--vty_socket', '/run/frr/' + nodes[1], '-c', 'configure terminal',
                     '-c', 'router openfabric nvyr', '-c']
        cmd([*configure, 'no redistribute ipv4 babel'])
        wait_for(lambda: ip(nodes[0], '-4', 'route', 'show', address(4, '-4') + '/32'),
                 lambda output: not output.strip(), description='OpenFabric withdraws the Babel import', timeout=30)
        check_route(nodes[1], '-4', 4, 'babel', ['babel0'])
        check_route(nodes[0], '-6', 4, 'openfabric', ['a0', 'a1'])
        cmd([*configure, 'redistribute ipv4 babel route-map FROM-BABEL'])
        check_route(nodes[0], '-4', 4, 'openfabric', ['a0', 'a1'])

        # Withdraw an actual origin while both control planes and all adjacencies stay up.
        ip(nodes[4], 'address', 'del', address(4, '-4') + '/32', 'dev', 'lo')
        wait_for(lambda: ip(nodes[0], '-4', 'route', 'show', address(4, '-4') + '/32'),
                 lambda output: not output.strip(), description='withdrawn Babel prefix leaves the fabric', timeout=75)
        check_route(nodes[0], '-6', 4, 'openfabric', ['a0', 'a1'])
