"""Three Babel routers sharing no routing namespace or interfaces with the appliance."""

from contextlib import ExitStack
from pathlib import Path
import shutil
import uuid

from functionaltests.mpls_peer import processes
from nvyr.config_scripts import protocols_babel
from nvyr.helpers import frr_babel
from nvyr.helpers.process import cmd, rc_cmd
from smoketests.support import wait_for


def ip(node, *args):
    return cmd(['ip', '-n', node, *args])


def check_path(node, device):
    for family, source, destination, length in (
        ('-4', '198.18.90.1', '198.18.90.2', '32'),
        ('-6', '2001:db8:90::1', '2001:db8:90::2', '128'),
    ):
        prefix = destination + '/' + length
        wait_for(lambda: ip(node, family, 'route', 'show', prefix, 'proto', 'babel'),
                 lambda route: f'dev {device} ' in route + ' ', description=f'{prefix} via {device}', timeout=30)
        ping = ['ip', 'netns', 'exec', node, 'ping', family, '-I', source, '-c', '1', '-W', '1', destination]
        wait_for(lambda: rc_cmd(ping), lambda result: result[0] == 0,
                 description=f'forwarding from {source} to {destination}', timeout=30)


def test_dual_stack_reconvergence():
    prefix = 'ba' + uuid.uuid4().hex[:8]
    nodes = [prefix + letter for letter in 'abc']
    links = [(0, 1, 'ab'), (0, 2, 'ac'), (1, 2, 'bc')]
    directory = Path('/run/frr')
    with ExitStack() as cleanup:
        for number, node in enumerate(nodes, 1):
            cmd(['ip', 'netns', 'add', node])
            cleanup.callback(cmd, ['ip', 'netns', 'del', node])
            ip(node, 'link', 'set', 'lo', 'up')
            ip(node, 'link', 'add', 'origin', 'type', 'dummy')
            ip(node, 'link', 'set', 'origin', 'up')
            ip(node, 'address', 'add', f'198.18.90.{number}/32', 'dev', 'origin')
            ip(node, '-6', 'address', 'add', f'2001:db8:90::{number}/128', 'dev', 'origin', 'nodad')
            cmd(['ip', 'netns', 'exec', node, 'sysctl', '-qw',
                 'net.ipv4.ip_forward=1', 'net.ipv6.conf.all.forwarding=1'])

        for subnet, (left, right, port) in enumerate(links, 1):
            ip(nodes[left], 'link', 'add', port, 'type', 'veth', 'peer', 'name', port, 'netns', nodes[right])
            for address, node in enumerate((nodes[left], nodes[right]), 1):
                ip(node, 'address', 'add', f'198.18.{subnet}.{address}/30', 'dev', port)
                ip(node, 'link', 'set', port, 'up')

        for index, node in enumerate(nodes):
            ports = {port: {'type': 'wired', 'hello-interval': '500', 'update-interval': '2000'}
                     for left, right, port in links if index in (left, right)}
            settings = {'interface': ports, 'redistribute': {'ipv4': {'connected': {}}, 'ipv6': {'connected': {}}}}
            desired = protocols_babel.generate({'babel': settings}, None)
            native = frr_babel.adapter.replace('', desired)
            # babeld also writes its sequence-number file in the native pathspace.
            assert not (directory / node).exists()
            cleanup.callback(shutil.rmtree, directory / node)
            cleanup.enter_context(processes(directory / node, node, native, daemons=('zebra', 'babeld')))

        check_path(nodes[0], 'ab')
        # Keep carrier up. Babel must age out the neighbor and select the two-hop path.
        for node in nodes[:2]:
            cmd(['ip', 'netns', 'exec', node, 'tc', 'qdisc', 'add', 'dev', 'ab', 'root', 'netem', 'loss', '100%'])
        check_path(nodes[0], 'ac')

        # Apply an IPv6-only export filter while continuing to carry IPv4 over the same adjacency.
        configure = ['vtysh', '--vty_socket', str(directory / nodes[1]), '-c', 'configure terminal']
        cmd([*configure, '-c', 'ipv6 prefix-list BABEL6 seq 10 deny 2001:db8:90::2/128',
             '-c', 'ipv6 prefix-list BABEL6 seq 20 permit ::/0 le 128', '-c', 'router babel',
             '-c', 'ipv6 distribute-list prefix BABEL6 out'])
        wait_for(lambda: ip(nodes[0], '-6', 'route', 'show', '2001:db8:90::2/128'),
                 lambda route: 'via ' not in route, description='withdrawal of filtered IPv6 route', timeout=45)
        cmd(['ip', 'netns', 'exec', nodes[0], 'ping', '-4', '-I', '198.18.90.1', '-c', '1', '-W', '2', '198.18.90.2'])
        cmd([*configure, '-c', 'router babel', '-c', 'no ipv6 distribute-list prefix BABEL6 out'])
        check_path(nodes[0], 'ac')
