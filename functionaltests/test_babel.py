"""Dual-stack Babel forwarding on isolated routers."""

from contextlib import ExitStack, contextmanager
import json
from pathlib import Path
import shutil
import uuid

from functionaltests.mpls_peer import processes
from nvyr.config_scripts import protocols_babel
from nvyr.helpers import frr_babel
from nvyr.helpers.process import cmd
from smoketests.support import wait_for


IPV4 = ('-4', '198.18.90.1', '198.18.90.2', 32)
IPV6 = ('-6', '2001:db8:90::1', '2001:db8:90::2', 128)


def ip(node, *args):
    return cmd(['ip', '-n', node, *args])


def babel_devices(node, family, prefix):
    routes = json.loads(ip(node, family, '-j', 'route', 'show', 'exact', prefix, 'proto', 'babel'))
    return [route.get('dev') for route in routes if route.get('type', 'unicast') == 'unicast']


def check_forwarding(path, families=(IPV4, IPV6)):
    # Each link has the same port name at both ends. Check every hop of the
    # echo request and reply in the kernel before using packets as evidence.
    expected = {}
    for family, source, destination, length in families:
        for left, port, right in path:
            expected[left, family, f'{destination}/{length}'] = [port]
            expected[right, family, f'{source}/{length}'] = [port]

    def devices():
        return {key: babel_devices(*key) for key in expected}

    wait_for(devices, lambda observed: observed == expected, description=f'Babel routes {expected}',
             timeout=120, interval=1)
    for family, source, destination, _ in families:
        cmd(['ip', 'netns', 'exec', path[0][0], 'ping', family, '-I', source,
             '-c', '3', '-i', '0.2', '-W', '1', destination])


@contextmanager
def babel_network(*, alternate_path=False):
    prefix = 'ba' + uuid.uuid4().hex[:8]
    nodes = [prefix + 'a', prefix + 'b']
    links = [(0, 1, 'ab', 96)]
    if alternate_path:
        nodes.append(prefix + 'c')
        links.extend([(0, 2, 'ac', 256), (1, 2, 'bc', 256)])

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

        for subnet, (left, right, port, _) in enumerate(links, 1):
            ip(nodes[left], 'link', 'add', port, 'type', 'veth', 'peer', 'name', port, 'netns', nodes[right])
            for address, node in enumerate((nodes[left], nodes[right]), 1):
                ip(node, 'address', 'add', f'198.18.{subnet}.{address}/30', 'dev', port)
                ip(node, 'link', 'set', port, 'up')

        for index, node in enumerate(nodes):
            ports = {port: {'type': 'wired', 'receive-cost': str(cost)}
                     for left, right, port, cost in links if index in (left, right)}
            settings = {'interface': ports, 'redistribute': {'ipv4': {'connected': {}}, 'ipv6': {'connected': {}}}}
            desired = protocols_babel.generate({'babel': settings}, None)
            native = frr_babel.adapter.replace('', desired)
            # babeld also writes its sequence-number file in the native pathspace.
            assert not (directory / node).exists()
            cleanup.callback(shutil.rmtree, directory / node)
            cleanup.enter_context(processes(directory / node, node, native, daemons=('zebra', 'babeld')))

        yield nodes


def test_dual_stack_reconvergence():
    with babel_network(alternate_path=True) as (a, b, c):
        check_forwarding([(a, 'ab', b)])

        # Keep carrier up. Babel must age out the neighbor and select the two-hop path.
        for node in (a, b):
            cmd(['ip', 'netns', 'exec', node, 'tc', 'qdisc', 'add', 'dev', 'ab', 'root', 'netem', 'loss', '100%'])
        check_forwarding([(a, 'ac', c), (c, 'bc', b)])


def test_ipv6_export_filter_preserves_ipv4():
    with babel_network() as (a, b):
        path = [(a, 'ab', b)]
        check_forwarding(path)

        configure = ['vtysh', '--vty_socket', str(Path('/run/frr') / b), '-c', 'configure terminal']
        cmd([*configure, '-c', 'ipv6 prefix-list BABEL6 seq 10 deny 2001:db8:90::2/128',
             '-c', 'ipv6 prefix-list BABEL6 seq 20 permit ::/0 le 128', '-c', 'router babel',
             '-c', 'ipv6 distribute-list prefix BABEL6 out'])
        wait_for(lambda: babel_devices(a, '-6', '2001:db8:90::2/128'), lambda devices: not devices,
                 description='withdrawal of filtered IPv6 route', timeout=120, interval=1)
        check_forwarding(path, families=(IPV4,))

        cmd([*configure, '-c', 'router babel', '-c', 'no ipv6 distribute-list prefix BABEL6 out'])
        check_forwarding(path)
