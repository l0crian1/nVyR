"""Exercise the native Netavark proxy against a DHCP reservation across a tagged link."""

from contextlib import ExitStack

import pytest

from functionaltests.container_scenarios import tagged_dhcp_server
from nvyr.helpers.bridge_netlink import vlan_inventory
from nvyr.helpers.process import cmd, rc_cmd
from smoketests.support import wait_for
from tests.test_containers_live import application, pytestmark, runtime


@pytest.mark.parametrize('driver', ['macvlan', 'host-bridge'])
def test_tagged_dhcp_reservation(runtime, tmp_path, driver):
    upstream = 'mv-dhcp-peer'
    with ExitStack() as cleanup:
        cmd(['ip', 'netns', 'add', upstream])
        cleanup.callback(cmd, ['ip', 'netns', 'del', upstream])
        cmd(['ip', 'link', 'add', 'mv-parent', 'type', 'veth', 'peer', 'name', 'uplink', 'netns', upstream])
        cleanup.callback(cmd, ['ip', 'link', 'del', 'mv-parent'])
        cmd(['ip', 'link', 'set', 'mv-parent', 'up'])
        cmd(['ip', '-n', upstream, 'link', 'set', 'uplink', 'up'])
        vlan_links = [(['ip', '-n', upstream], 'uplink')]
        options = {'source-interface': 'mvt20'}
        bridges = {}
        if driver == 'macvlan':
            vlan_links.append((['ip'], 'mv-parent'))
        else:
            options = {'source-interface': 'br20', 'access-vlan': '20'}
            bridges = {'br20': {'vlan-filtering': {}}}
            cmd(['ip', 'link', 'add', 'br20', 'type', 'bridge', 'vlan_filtering', '1'])
            cleanup.callback(cmd, ['ip', 'link', 'del', 'br20'])
            cmd(['ip', 'link', 'set', 'br20', 'up'])
            cmd(['ip', 'link', 'set', 'mv-parent', 'master', 'br20'])
            cmd(['bridge', 'vlan', 'add', 'dev', 'mv-parent', 'vid', '20'])
            # The bridge itself is on native VLAN 1, in a separate broadcast domain.
            cmd(['ip', 'addr', 'add', '192.0.2.8/24', 'dev', 'br20'])
        for prefix, interface in vlan_links:
            cmd([*prefix, 'link', 'add', 'link', interface, 'name', 'mvt20', 'type', 'vlan', 'id', '20'])
            cmd([*prefix, 'link', 'set', 'mvt20', 'up'])
        cmd(['ip', '-n', upstream, 'address', 'add', '192.0.2.1/24', 'dev', 'mvt20'])

        mac = '02:ab:cd:00:20:05'
        with tagged_dhcp_server(upstream, tmp_path, mac) as log:
            desired = {'network': {'MACLAN': {'driver': {driver: options}, 'ipam': 'dhcp'}},
                       'name': {'CLIENT': {**application(), 'capability': ['net-raw'], 'network': {'MACLAN': {'mac-address': mac}}}}}
            for attempt in range(2):
                runtime.apply(runtime.generate(desired, bridges=bridges))
                assert '192.0.2.5/24' in cmd(['podman', 'exec', 'CLIENT', 'ip', '-4', 'addr'])
                cmd(['podman', 'exec', 'CLIENT', 'ping', '-c', '1', '-W', '2', '192.0.2.1'])
                if driver == 'host-bridge':
                    assert vlan_inventory('pd-CLIENT-0') == {20: (True, True)}
                    assert 'nameserver 192.0.2.53' in cmd(['podman', 'exec', 'CLIENT', 'cat', '/etc/resolv.conf'])
                    assert rc_cmd(['podman', 'exec', 'CLIENT', 'ping', '-c', '1', '-W', '1', '192.0.2.8'])[0] == 1
                    if attempt == 0:
                        wait_for(log.read_text, lambda text: 'DHCPREQUEST (type 3) received from 192.0.2.5 to 192.0.2.1' in text,
                                 description='unicast DHCP renewal on the workload VLAN', timeout=20)
                runtime.apply(runtime.generate({}))
                if driver == 'host-bridge':
                    wait_for(log.read_text, lambda text: text.count('DHCPRELEASE (type 7) received from 192.0.2.5') > attempt,
                             description='DHCP release on the workload VLAN')
                    assert 'master br20' in cmd(['ip', 'link', 'show', 'mv-parent'])
                    assert rc_cmd(['ip', 'link', 'show', 'pd-CLIENT-0'])[0] != 0
