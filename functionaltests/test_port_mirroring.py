"""Observe local SPAN, redirection and ERSPAN at independent receiving ports."""

import socket
from contextlib import contextmanager

import pytest
from pyroute2 import netns

from functionaltests.native_network import native_namespace, peer, peer_tunnel, veth_underlay
from nvyr.helpers.process import cmd, rc_cmd
from smoketests.support import configuration_case, wait_for


@pytest.fixture(scope='module')
def underlay(native_namespace):
    with veth_underlay(native_namespace, 'span-test-u', 'span-test-peer', '198.18.252.', '2001:db8:252::') as namespace:
        yield namespace


@pytest.fixture(autouse=True)
def restore(config, request, underlay):
    with configuration_case(config, request, config.get_config()):
        yield


@contextmanager
def capture_peer(namespace, interface):
    netns.pushns(namespace)
    try:
        capture = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    finally:
        netns.popns()
    with capture:
        capture.bind((interface, 0))
        capture.setblocking(False)
        yield capture


def captured_frames(capture):
    while True:
        try:
            yield capture.recv(65535)
        except BlockingIOError:
            return


def test_local_span_destination_recreation_and_redirect(config, underlay):
    """A late collector receives copies, then redirected originals, after re-creation."""
    path = 'firewall port-mirroring interface span-test-u ingress rule 10'
    config.set(f'set {path} protocol icmp source-address 198.18.252.2 dup interface span-out counter')
    config.commit()
    view = ['port_mirroring.nvyr.op', 'show', '--interface', 'span-test-u', '--direction', 'ingress']
    assert 'Unbound' in cmd(view)
    probes = ['ip', 'netns', 'exec', underlay, 'ping', '-n', '-c', '1', '-W', '1', '198.18.252.1']
    cmd(probes)
    for redirect in (False, True):
        cmd(['ip', 'link', 'add', 'span-out', 'type', 'veth', 'peer', 'name', 'span-rx', 'netns', underlay])
        try:
            cmd(['ip', 'link', 'set', 'span-out', 'up'])
            peer(underlay, 'ip', 'link', 'set', 'span-rx', 'up')
            wait_for(lambda: cmd(view), lambda output: 'Installed' in output, description='collector binding')
            if redirect:
                config.delete(f'delete {path} dup')
                config.set(f'set {path} action fwd fwd-target interface span-out')
                config.commit()
            with capture_peer(underlay, 'span-rx') as capture:
                code, output = rc_cmd(probes)
                assert code == int(redirect), output
                assert any(frame[12:14] == b'\x08\x00' and frame[23] == 1 and frame[34] == 8
                           for frame in captured_frames(capture))
            assert 'Installed' in cmd(view)
        finally:
            cmd(['ip', 'link', 'del', 'span-out'])


def test_erspan_map_miss_and_fallback(config, underlay):
    path = 'firewall port-mirroring'
    config.set(f'set {path} erspan-interface er491 outer-family ipv4')
    config.set(f'set {path} erspan ANALYZER remote-address 198.18.252.2 session-id 42 type-ii index 7')
    config.set(f'set {path} erspan-map BY-SOURCE match source-address protocol')
    config.set(f'set {path} erspan-map BY-SOURCE entry A source-address 192.0.2.1 protocol icmp result erspan ANALYZER')
    config.set(f'set {path} interface span-test-u ingress rule 10 protocol icmp dup erspan-map BY-SOURCE action drop')
    config.commit()
    probes = ['ip', 'netns', 'exec', underlay, 'ping', '-n', '-c', '1', '-W', '1', '198.18.252.1']
    cmd(probes)
    config.set(f'set {path} erspan-map BY-SOURCE default-result erspan ANALYZER')
    config.commit()
    with capture_peer(underlay, 'span-test-peer') as capture:
        assert rc_cmd(probes)[0] == 1
        assert any(frame[12:14] == b'\x08\x00' and frame[23] == 47 and frame[36:38] == b'\x88\xbe'
                   for frame in captured_frames(capture))


def test_two_source_rules_select_independent_sessions(config, underlay):
    path = 'firewall port-mirroring'
    config.set(f'set {path} erspan-interface er491 outer-family ipv4')
    for number, name in ((10, 'FIRST'), (20, 'SECOND')):
        config.set(f'set {path} erspan {name} remote-address 198.18.252.2 session-id {number} type-ii index 7')
        config.set(f'set {path} interface span-test-u egress rule {number} protocol icmp dup erspan {name}')
    config.set(f'set {path} interface span-test-u egress rule 10 limit rate packets 1/h burst packets 2')
    config.commit()
    with capture_peer(underlay, 'span-test-peer') as capture:
        probes = cmd(['ping', '-n', '-c', '4', '-i', '0.1', '-W', '2', '198.18.252.2'])
        assert '4 received' in probes, probes
        sessions = [int.from_bytes(frame[44:46], 'big') & 1023 for frame in captured_frames(capture)
                    if frame[12:14] == b'\x08\x00' and frame[23] == 47 and frame[36:38] == b'\x88\xbe']
    # Exhausting the first collector's bucket must leave the second copy and original intact.
    assert sorted(sessions) == [10, 10, 20, 20, 20, 20]


@pytest.mark.parametrize('outer,device', [('ipv4', 'vxlan495'), ('ipv6', 'span-test-u')])
def test_erspan_copy_preserves_fixed_vni(config, underlay, outer, device):
    """Read original encapsulation and sampled ERSPAN copies at an independent receiver."""
    path = 'firewall port-mirroring'
    peer_tunnel(underlay, 'fixed', 1495, '198.18.252.2', '198.18.252.1', '198.18.247')
    try:
        config.set('set interfaces vxlan vxlan495 vni 1495 source-address 198.18.252.1 remote 198.18.252.2')
        config.set('set interfaces vxlan vxlan495 destination-port 4789 address 198.18.247.1/24')
        config.commit()
        cmd(['ping', '-n', '-c', '2', '-W', '2', '198.18.247.2'])
        config.set(f'set {path} erspan-interface er491 outer-family {outer}')
        rule = f'set {path} interface {device} egress rule 10'
        if outer == 'ipv4':
            collector = '198.18.252.9'
            peer(underlay, 'ip', 'addr', 'add', collector + '/32', 'dev', 'span-test-peer')
            cmd(['ip', 'route', 'add', collector + '/32', 'dev', 'span-test-u'])
            config.set(f'set {path} erspan ANALYZER remote-address {collector} session-id 42 type-ii index 7')
            config.set(f'{rule} protocol icmp dup erspan ANALYZER sample every 3')
        else:
            collector = '2001:db8:252::2'
            config.set(f'set {path} erspan ANALYZER remote-address {collector} session-id 42 type-iii direction egress hardware-id 3')
            config.set(f'set {path} erspan-map UDP match destination-port')
            config.set(f'set {path} erspan-map UDP entry VTEP destination-port 4789 result erspan ANALYZER')
            config.set(f'{rule} protocol udp destination-port 4789 dup erspan-map UDP')
        config.set(f'{rule} counter')
        config.commit()

        cmd(['ping', '-n', '-c', '2', '-W', '2', '198.18.247.2'])
        cmd(['ping', '-n', '-c', '1', '-W', '2', collector])
        marker = '4142434445464748'
        with capture_peer(underlay, 'span-test-peer') as capture:
            result = cmd(['ping', '-n', '-c', '6', '-i', '0.05', '-W', '2', '-p', marker, '198.18.247.2'])
            assert '6 received' in result
            frames = [frame for frame in captured_frames(capture) if bytes.fromhex(marker) in frame]
        originals = [frame for frame in frames if frame[12:14] == b'\x08\x00' and frame[23] == 17
                     and int.from_bytes(frame[36:38], 'big') == 4789 and frame[30:34] == socket.inet_aton('198.18.252.2')]
        assert [int.from_bytes(frame[46:49], 'big') for frame in originals] == [1495] * 6
        if outer == 'ipv4':
            headers = [frame[34:] for frame in frames if frame[23] == 47 and frame[30:34] == socket.inet_aton(collector)]
            protocol = 0x88be
        else:
            headers = [frame[54:] for frame in frames if frame[20] == 47
                       and frame[38:54] == socket.inet_pton(socket.AF_INET6, collector)]
            protocol = 0x22eb
        assert [(int.from_bytes(gre[2:4], 'big'), int.from_bytes(gre[10:12], 'big') & 1023)
                for gre in headers] == [(protocol, 42)] * (2 if outer == 'ipv4' else 6)
    finally:
        peer(underlay, 'ip', 'link', 'del', 'fixed')
        if outer == 'ipv4':
            rc_cmd(['ip', 'route', 'del', '198.18.252.9/32', 'dev', 'span-test-u'])
            rc_cmd(['ip', '-n', underlay, 'addr', 'del', '198.18.252.9/32', 'dev', 'span-test-peer'])
