"""Exercise the nVyR Geneve lifecycle against an independent Linux endpoint."""

import json
import socket
import struct
import time

import pytest

from functionaltests.native_network import native_namespace
from nvyr.config_session import CommitError
from nvyr.helpers.process import cmd, rc_cmd
from smoketests.assertions import assert_link_addresses
from smoketests.support import configuration_case


@pytest.fixture
def peer(config, request, native_namespace):
    local, far = 'gn-test-u', 'gn-test-peer'
    cmd(['ip', 'link', 'add', local, 'type', 'veth', 'peer', 'name', far, 'netns', native_namespace])

    def run(*args):
        return cmd(['ip', 'netns', 'exec', native_namespace, *args])

    try:
        for execute, name, end in [(lambda *args: cmd(list(args)), local, 1), (run, far, 2)]:
            execute('ip', 'link', 'set', name, 'up')
            execute('ip', 'address', 'add', f'198.18.237.{end}/29', 'dev', name)
            execute('ip', 'address', 'add', f'2001:db8:237::{end}/64', 'dev', name, 'nodad')
        with configuration_case(config, request, config.get_config()):
            yield run
    finally:
        for name in ('gn-tag', 'gn-peer'):
            rc_cmd(['ip', '-n', native_namespace, 'link', 'delete', name])
        cmd(['ip', 'link', 'delete', local])


def create_peer(run, remote, vni):
    run('ip', 'link', 'add', 'gn-peer', 'type', 'geneve', 'id', str(vni),
        'remote', remote, 'dstport', '16081')
    run('ip', 'link', 'set', 'gn-peer', 'address', '02:00:00:00:48:01', 'up')


def view():
    return json.loads(cmd(['geneve.nvyr.op', 'show', '--interface', 'geneve481', '--raw']))[0]


@pytest.mark.parametrize('family', [4, 6])
def test_routed_geneve(config, peer, family):
    prefix = '198.18.237.' if family == 4 else '2001:db8:237::'
    root = 'interfaces geneve geneve481'
    path = 'set ' + root
    create_peer(peer, prefix + '1', 481)
    peer('ip', 'address', 'add', '198.18.236.2/30', 'dev', 'gn-peer')
    peer('ip', 'address', 'add', '2001:db8:236::2/64', 'dev', 'gn-peer', 'nodad')
    config.set(f'{path} remote-address {prefix}2 vni 481 destination-port 16081')
    config.set(f'{path} source-port minimum 41000 maximum 41063')
    config.set(f'{path} address 198.18.236.1/30 address 2001:db8:236::1/64')
    host = []
    if family == 6:
        config.set('set vrf name GN-OVERLAY table 42481')
        config.set(f'{path} vrf GN-OVERLAY')
        host = ['ip', 'vrf', 'exec', 'GN-OVERLAY']
    config.set(f'{path} ttl inherit tos inherit')
    config.set(f'{path} ' + ('checksum ipv4 enable' if family == 4 else 'flow-label 123'))
    config.commit()

    ping = ['ping', '-n', '-c', '1', '-W', '2']
    ethertype = 0x0800 if family == 4 else 0x86dd
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)) as capture:
        capture.bind(('gn-test-u', 0))
        cmd([*host, *ping, '198.18.236.2'])
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            capture.settimeout(max(0.01, deadline - time.monotonic()))
            frame = capture.recv(65535)
            if int.from_bytes(frame[12:14], 'big') != ethertype:
                continue
            udp = 14 + (4 * (frame[14] & 15) if family == 4 else 40)
            if len(frame) >= udp + 16:
                sport, dport = struct.unpack_from('!HH', frame, udp)
                if dport == 16081 and 41000 <= sport <= 41063 and int.from_bytes(frame[udp+12:udp+15], 'big') == 481:
                    break
        else:
            pytest.fail('No encapsulated frame with configured source port, destination port and VNI')

    assert_link_addresses('geneve481', '2001:db8:236::1/64')
    peer(*ping, '198.18.236.1')
    cmd([*host, *ping, '2001:db8:236::2'])
    peer(*ping, '2001:db8:236::1')
    installed = view()
    assert installed['rx_packets'] and installed['tx_packets']
    assert installed['options']['TTL_INHERIT']
    config.set(f'{path} ttl 27 tos 16')
    config.commit()
    edited = view()['options']
    assert edited['TTL'] == 27 and not edited['TTL_INHERIT']

    # Changing the peer in place redirects traffic; the old peer still answers once restored.
    index = socket.if_nametoindex('geneve481')
    config.set(f'{path} remote-address {prefix}3')
    config.commit()
    assert rc_cmd([*host, *ping, '198.18.236.2'])[0] != 0
    config.set(f'{path} remote-address {prefix}2')
    config.commit()
    assert socket.if_nametoindex('geneve481') == index
    cmd([*host, *ping, '198.18.236.2'])

    # Change only the remote side's VNI. Restore it and verify immediate forwarding recovery.
    peer('ip', 'link', 'delete', 'gn-peer')
    create_peer(peer, prefix + '1', 482)
    peer('ip', 'address', 'add', '198.18.236.2/30', 'dev', 'gn-peer')
    assert rc_cmd([*host, *ping, '198.18.236.2'])[0] != 0
    peer('ip', 'link', 'delete', 'gn-peer')
    create_peer(peer, prefix + '1', 481)
    peer('ip', 'address', 'add', '198.18.236.2/30', 'dev', 'gn-peer')
    cmd([*host, *ping, '198.18.236.2'])

    config.set(f'{path} vni 483')
    with pytest.raises(CommitError, match='vni cannot change'):
        config.commit()
    assert view()['options']['ID'] == 481


def test_bridged_tagged_geneve(config, peer):
    create_peer(peer, '198.18.237.1', 481)
    peer('ip', 'link', 'add', 'link', 'gn-peer', 'name', 'gn-tag', 'type', 'vlan', 'id', '20')
    peer('ip', 'link', 'set', 'gn-tag', 'up')
    peer('ip', 'address', 'add', '198.18.236.2/30', 'dev', 'gn-tag')
    config.set('set interfaces geneve geneve481 remote-address 198.18.237.2 vni 481 destination-port 16081')
    config.set('set interfaces bridge br481 vlan-filtering default-pvid 0')
    config.set('set interfaces bridge br481 member interface geneve481 vlan 20')
    config.set('set interfaces bridge br481 vif 20 address 198.18.236.1/30')
    config.commit()
    cmd(['ping', '-c', '1', '-W', '2', '198.18.236.2'])
    peer('ping', '-c', '1', '-W', '2', '198.18.236.1')
