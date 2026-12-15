"""Route real packets across default, BLUE and RED with the production link manager."""

import os
from types import SimpleNamespace
import subprocess

import pytest

from nvyr.config_scripts import service_vrf_static
from nvyr.helpers import service_vrf
from nvyr.helpers.link_manager import Manager
from nvyr.helpers.netlink import Kernel
from tests.test_netlink import Leases

pytestmark = pytest.mark.skipif(os.environ.get('NVYR_NETLINK_TEST') != '1',
                                reason='requires a disposable privileged network namespace')


def invoke(scope, *argv):
    command = service_vrf.command(scope, argv) if scope else argv
    return subprocess.run(command, check=True, capture_output=True, text=True).stdout


def test_default_blue_red_static_routing(tmp_path):
    scopes = []
    address_added = False
    kernel = Kernel()
    manager = Manager(kernel, Leases(), tmp_path)
    links = {}
    try:
        for scope, address in [('BLUE', '192.0.2.2'), ('RED', '192.0.2.3')]:
            invoke(None, 'ip', 'netns', 'add', service_vrf.namespace(scope))
            scopes.append(scope)
            invoke(scope, 'ip', 'link', 'set', 'lo', 'up')
            invoke(scope, 'ip', 'addr', 'add', address + '/32', 'dev', 'lo')
            invoke(scope, 'sysctl', '-qw', 'net.ipv4.ip_forward=1')
        invoke(None, 'ip', 'link', 'set', 'lo', 'up')
        invoke(None, 'ip', 'addr', 'add', '192.0.2.1/32', 'dev', 'lo')
        address_added = True
        for end, peer, scope, address in (
                (100, 101, None, '198.18.10.0'), (101, 100, 'BLUE', '198.18.10.1'),
                (102, 103, 'BLUE', '198.18.10.2'), (103, 102, 'RED', '198.18.10.3')):
            links[f'veth{end}'] = {'kind': 'virtual-ethernet', 'attributes': {'peer-name': f'veth{peer}'},
                                   'addresses': [address + '/31'], **({'service-vrf': scope} if scope else {})}
        manager.replace('virtual-ethernet', links)
        manager.replace('virtual-ethernet', links)
        vlan = 'veth101.20'
        address = '198.18.20.1/24'
        manager.replace('virtual-ethernet', links | {
            vlan: {'kind': 'vlan', 'attributes': {'parent': 'veth101', 'vlan': 20},
                   'addresses': [address], 'service-vrf': 'BLUE'}})
        invoke('BLUE', 'ip', 'addr', 'del', address, 'dev', vlan)
        manager.reconcile()
        assert not manager.failures
        assert address in invoke('BLUE', 'ip', '-o', '-4', 'addr', 'show', 'dev', vlan)
        static = {('BLUE', 4, '192.0.2.1/32'): {'198.18.10.0': {}},
                  ('BLUE', 4, '192.0.2.3/32'): {'198.18.10.3': {}},
                  ('RED', 4, '192.0.2.1/32'): {'198.18.10.2': {}},
                  ('RED', 4, '192.0.2.2/32'): {'198.18.10.2': {}}}
        service_vrf_static.apply((static, {}), SimpleNamespace(recovery=False))
        for host in ('192.0.2.2', '192.0.2.3'):
            invoke(None, 'ip', 'route', 'add', host + '/32', 'via', '198.18.10.1')
        for scope, source, dest in [(None, '192.0.2.1', '192.0.2.2'), ('BLUE', '192.0.2.2', '192.0.2.3'),
                                    ('RED', '192.0.2.3', '192.0.2.1')]:
            invoke(scope, 'ping', '-n', '-c1', '-W2', '-I', source, dest)
        manager.replace('virtual-ethernet', {})
        assert not manager.state['records']
    finally:
        if address_added:
            invoke(None, 'ip', 'addr', 'del', '192.0.2.1/32', 'dev', 'lo')
        for scope in reversed(scopes):
            invoke(None, 'ip', 'netns', 'del', service_vrf.namespace(scope))
        kernel.close()
