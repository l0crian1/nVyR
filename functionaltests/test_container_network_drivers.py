"""Container traffic to an independent dual-stack peer on the router's veth pair."""

from datetime import datetime
import json
from pathlib import Path
import shlex

import pytest

from functionaltests.container_scenarios import IDLE_SCRIPT, tagged_dhcp_server
from functionaltests.native_network import native_namespace
from nvyr.helpers.process import cmd
from smoketests.assertions import assert_bridge_vlans, assert_config_commit_rejected, assert_config_names_unused, assert_container_running
from smoketests.container_support import image
from smoketests.support import configuration_case, wait_for


@pytest.fixture
def peer(config, request, image, native_namespace):
    original = config.get_config()
    assert_config_names_unused(original, 'veth971', 'veth972', 'br971', 'CTROUTE', 'CTPRIMARY',
                              'CTSECOND', 'CTCLIENT', 'CTMEMBER', 'CTPOD')
    for name in ('veth971', 'veth972', 'br971', 'CTROUTE'):
        assert not Path('/sys/class/net', name).exists()

    with configuration_case(config, request, original):
        config.set('set interfaces virtual-ethernet veth971 peer-name veth972')
        config.set('set interfaces virtual-ethernet veth972 peer-name veth971')
        config.commit()
        # The peer lives across the wire. Its routes and sockets are independent of the router.
        cmd(['ip', 'link', 'add', 'link', 'veth972', 'name', 'client0', 'netns', native_namespace,
             'type', 'macvlan', 'mode', 'bridge'])
        cmd(['ip', '-n', native_namespace, 'link', 'set', 'client0', 'up'])
        yield native_namespace


def idle_workload(config, name, image):
    config.set(f'set container name {name} image {shlex.quote(image)}')
    config.set(f'set container name {name} command sh')
    config.set(f'set container name {name} argument ' + shlex.quote(shlex.join(['-c', IDLE_SCRIPT])))


def lease_ack_span(log):
    acknowledgments = [datetime.fromisoformat(line[:23]) for line in log.read_text().splitlines()
                       if 'trying to send packet DHCPACK' in line]
    return (acknowledgments[-1] - acknowledgments[0]).total_seconds() if acknowledgments else 0


def test_access_vlan_survives_rejected_bridge_edit(config, request, image):
    original = config.get_config()
    assert_config_names_unused(original, 'br971', 'CTROUTE', 'CTSECOND', 'CTCLIENT')
    with configuration_case(config, request, original):
        config.set('set vrf name CTROUTE table 29710')
        config.set('set interfaces bridge br971 vrf CTROUTE')
        config.set('set interfaces bridge br971 vlan-filtering')
        config.set('set container network CTSECOND driver host-bridge source-interface br971')
        config.set('set container network CTSECOND driver host-bridge access-vlan 95')
        config.set('set container network CTSECOND disable-dns')
        config.set('set container network CTSECOND subnet 198.18.72.0/24')
        idle_workload(config, 'CTCLIENT', image)
        config.set('set container name CTCLIENT network CTSECOND id 0')
        config.commit()

        port = 'pc-CTCLIENT-0'
        container_id = assert_container_running('CTCLIENT')['Id']
        ifindex = Path('/sys/class/net', port, 'ifindex')
        original_index = ifindex.read_text()
        assert_bridge_vlans(port, {95: (True, True)})

        # The VRF edit schedules conntrack before bridge verification rejects the VLAN change.
        config.delete('delete interfaces bridge br971 vrf')
        config.delete('delete interfaces bridge br971 vlan-filtering')
        assert_config_commit_rejected(config, 'access-vlan requires vlan-filtering on br971')
        assert Path('/sys/class/net/br971/master').resolve().name == 'CTROUTE'
        assert assert_container_running('CTCLIENT')['Id'] == container_id
        assert ifindex.read_text() == original_index
        assert_bridge_vlans(port, {95: (True, True)})


@pytest.mark.parametrize('driver', ['macvlan', 'host-bridge'])
def test_dhcp_on_tagged_network(config, peer, image, tmp_path, driver):
    upstream = ['ip', '-n', peer]
    cmd([*upstream, 'link', 'add', 'link', 'client0', 'name', 'mvt20', 'type', 'vlan', 'id', '20'])
    cmd([*upstream, 'addr', 'add', '192.0.2.1/24', 'dev', 'mvt20'])
    cmd([*upstream, 'link', 'set', 'mvt20', 'up'])

    if driver == 'macvlan':
        config.set('set interfaces virtual-ethernet veth971 vif 20')
        config.set('set container network CTSECOND driver macvlan source-interface veth971.20')
    else:
        config.set('set interfaces bridge br971 vlan-filtering')
        config.set('set interfaces bridge br971 member interface veth971 vlan 20')
        config.set('set container network CTSECOND driver host-bridge source-interface br971')
        config.set('set container network CTSECOND driver host-bridge access-vlan 20')

    mac = '02:ab:cd:00:20:05'
    config.set('set container network CTSECOND ipam dhcp')
    idle_workload(config, 'CTCLIENT', image)
    config.set(f'set container name CTCLIENT network CTSECOND mac-address {mac}')
    with tagged_dhcp_server(peer, tmp_path, mac) as log:
        config.commit()
        pid = assert_container_running('CTCLIENT')['State']['Pid']
        client = ['nsenter', '-t', str(pid), '-n']
        addresses = json.loads(cmd([*client, 'ip', '-j', '-4', 'addr', 'show', 'dev', 'eth0']))
        assert '192.0.2.5' in [address['local'] for address in addresses[0]['addr_info']]
        cmd([*client, 'ping', '-c', '2', '-w', '4', '192.0.2.1'])
        if driver == 'host-bridge':
            assert_bridge_vlans('pc-CTCLIENT-0', {20: (True, True)})
            wait_for(log.read_text, lambda s: 'DHCPREQUEST (type 3) received from 192.0.2.5 to 192.0.2.1' in s,
                     description='unicast renewal on the workload VLAN', timeout=22)
        else:
            # An unnumbered macvlan parent can reacquire by broadcast. Require a
            # fresh ACK beyond the first lease lifetime and a working client.
            wait_for(lambda: lease_ack_span(log), lambda span: span >= 45,
                     description='tagged DHCP ACK after the original 45-second lease', timeout=80)
            cmd([*client, 'ping', '-c', '2', '-w', '4', '192.0.2.1'])

        config.set('set container name CTCLIENT disable')
        config.commit()
        if driver == 'host-bridge':
            wait_for(log.read_text, lambda s: 'DHCPRELEASE (type 7) received from 192.0.2.5' in s,
                     description='DHCP release on the workload VLAN')


def test_return_traffic_through_secondary_vrf(config, peer, image):
    config.set('set vrf name CTROUTE table 29710')
    config.set('set interfaces virtual-ethernet veth971 vrf CTROUTE')
    config.set('set interfaces virtual-ethernet veth971 address 198.18.71.1/24')
    config.set('set interfaces virtual-ethernet veth971 address fd00:71::1/64')
    config.set('set container network CTPRIMARY subnet 198.18.70.0/24 gateway 198.18.70.1')
    config.set('set container network CTPRIMARY subnet fd00:70::/64 gateway fd00:70::1')
    config.set('set container network CTPRIMARY default-route-distance 100')
    config.set('set container network CTSECOND subnet 198.18.72.0/24 gateway 198.18.72.1')
    config.set('set container network CTSECOND subnet fd00:72::/64 gateway fd00:72::1')
    config.set('set container network CTSECOND vrf CTROUTE disable-dns')
    config.set('set container network CTSECOND isolation disable')
    config.set('set container network CTSECOND default-route-distance 200')
    config.set('set container network CTSECOND route 198.18.71.0/24 next-hop 198.18.72.1')
    config.set('set container network CTSECOND route fd00:71::/64 next-hop fd00:72::1')
    idle_workload(config, 'CTCLIENT', image)
    idle_workload(config, 'CTMEMBER', image)
    config.set('set container name CTMEMBER pod CTPOD')
    for owner, suffix in [('name CTCLIENT', '10'), ('pod CTPOD', '11')]:
        config.set(f'set container {owner} network CTPRIMARY id 0')
        config.set(f'set container {owner} network CTSECOND id 1')
        config.set(f'set container {owner} network CTPRIMARY interface-name primary0')
        config.set(f'set container {owner} network CTSECOND interface-name guest0')
        config.set(f'set container {owner} network CTSECOND address 198.18.72.{suffix}')
        config.set(f'set container {owner} network CTSECOND address fd00:72::{suffix}')
    config.commit()

    upstream = ['ip', '-n', peer]
    cmd([*upstream, 'addr', 'add', '198.18.71.2/24', 'dev', 'client0'])
    cmd([*upstream, '-6', 'addr', 'add', 'fd00:71::2/64', 'dev', 'client0', 'nodad'])
    cmd([*upstream, 'route', 'add', '198.18.72.0/24', 'via', '198.18.71.1'])
    cmd([*upstream, '-6', 'route', 'add', 'fd00:72::/64', 'via', 'fd00:71::1'])
    for name, suffix in [('CTCLIENT', '10'), ('CTMEMBER', '11')]:
        pid = assert_container_running(name)['State']['Pid']
        for probe, source, target in [('192.0.2.9', '198.18.71.2', '198.18.72.' + suffix),
                                       ('2001:db8::9', 'fd00:71::2', 'fd00:72::' + suffix)]:
            for destination, device in [(probe, 'primary0'), (source, 'guest0')]:
                route, = json.loads(cmd(['nsenter', '-t', str(pid), '-n', 'ip', '-j', 'route', 'get', destination]))
                assert route['dev'] == device
            cmd(['ip', 'netns', 'exec', peer, 'ping', '-c', '2', '-w', '5', target])


@pytest.mark.parametrize('mode', ['l3', 'l3s'])
def test_routed_ipvlan(config, peer, mode, image, tmp_path):
    config.set('set interfaces virtual-ethernet veth971 address 198.18.71.1/24')
    config.set('set interfaces virtual-ethernet veth971 address fd00:71::1/64')
    config.set('set container network CTSECOND driver ipvlan source-interface veth971')
    config.set(f'set container network CTSECOND driver ipvlan mode {mode}')
    config.set('set container network CTSECOND subnet 198.18.73.0/24')
    config.set('set container network CTSECOND subnet fd00:73::/64')
    idle_workload(config, 'CTCLIENT', image)
    config.set('set container name CTCLIENT network CTSECOND address 198.18.73.20')
    config.set('set container name CTCLIENT network CTSECOND address fd00:73::20')
    config.commit()
    pid = assert_container_running('CTCLIENT')['State']['Pid']

    upstream = ['ip', '-n', peer]
    cmd([*upstream, 'addr', 'add', '198.18.71.2/24', 'dev', 'client0'])
    cmd([*upstream, '-6', 'addr', 'add', 'fd00:71::2/64', 'dev', 'client0', 'nodad'])
    cmd([*upstream, 'route', 'add', '198.18.73.0/24', 'via', '198.18.71.1'])
    cmd([*upstream, '-6', 'route', 'add', 'fd00:73::/64', 'via', 'fd00:71::1'])

    if mode == 'l3s':
        rules = tmp_path / 'observe.nft'
        rules.write_text('create table inet ct_ipvlan_test\n'
                         'add chain inet ct_ipvlan_test observe { type filter hook prerouting priority filter; }\n'
                         'add rule inet ct_ipvlan_test observe ip saddr 198.18.71.2 ip daddr 198.18.73.20 ct state established counter\n'
                         'add rule inet ct_ipvlan_test observe ip6 saddr fd00:71::2 ip6 daddr fd00:73::20 ct state established counter\n')
        cmd(['nft', '-f', str(rules)])
    try:
        net = ['nsenter', '-t', str(pid), '-n']
        device, = json.loads(cmd([*net, 'ip', '-j', '-d', 'link', 'show', 'dev', 'eth0']))
        assert device['linkinfo']['info_data']['mode'] == mode
        for gateway, target in [('198.18.71.2', '198.18.73.20'), ('fd00:71::2', 'fd00:73::20')]:
            cmd([*net, 'ping', '-c', '2', '-w', '5', gateway])
            cmd(['ip', 'netns', 'exec', peer, 'ping', '-c', '2', '-w', '5', target])
        if mode == 'l3s':
            chain = json.loads(cmd(['nft', '-j', 'list', 'chain', 'inet', 'ct_ipvlan_test', 'observe']))
            packets = [expr['counter']['packets'] for row in chain['nftables'] if 'rule' in row
                       for expr in row['rule']['expr'] if 'counter' in expr]
            assert len(packets) == 2 and all(packets), packets
    finally:
        if mode == 'l3s':
            cmd(['nft', 'delete', 'table', 'inet', 'ct_ipvlan_test'])
