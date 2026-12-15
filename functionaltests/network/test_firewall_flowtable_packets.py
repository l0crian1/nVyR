"""Global flowtable enrollment/accounting and teardown packet behavior.

IPv4 and IPv6 use host namespaces and router veth pairs from the package topology.
The module temporarily installs global offload policy; counter deltas and exact
connection ports distinguish probes. Prefix and teardown cases change only their
required settings. Ordinary scoped offload coexists with the main network rules.
"""

from contextlib import contextmanager
import json
import os
import socket
import struct

import pytest


if __name__ == '__main__':
    import sys

    raise SystemExit(pytest.main([__file__, '-v', '-s', *sys.argv[1:]]))


from nvyr.helpers.process import cmd
from nvyr.helpers.qos import classid
from functionaltests.routed_network import remove_firewall
from smoketests.assertions import (
    assert_equal, assert_in, assert_connection_accounting,
    firewall_rule_packets, assert_firewall_rule_packets, assert_raises,
)
from smoketests.logging_support import CONNTRACK_LOG
from smoketests.support import configuration_case, wait_for


@pytest.fixture(scope='module')
def global_offload(config, request, routed_network):
    """Global early acceptance conflicts with detailed rule counters, not topology."""
    with configuration_case(config, request, routed_network):
        remove_firewall(config)
        config.set('set firewall global-options connection-accounting')
        config.set('set firewall global-options connection-tracking logging event new event destroy')
        config.set('set firewall flowtable FAST interface veth41050 interface veth41052 counter')
        config.set('set firewall global-options state-policy established action accept')
        config.set('set firewall global-options flowtable FAST')
        config.commit()
        yield config.get_config()


@pytest.fixture(autouse=True)
def network_case(config, request, global_offload):
    """Keep common offload policy installed; restore only prefix/teardown mutations."""
    with configuration_case(config, request, global_offload):
        yield


@contextmanager
def endpoint_socket(namespace, family, kind):
    """Create a socket in its host namespace and immediately restore the test thread."""
    with open('/proc/self/ns/net', 'rb') as original, open('/run/netns/' + namespace, 'rb') as target:
        try:
            os.setns(target.fileno(), 0)
            endpoint = socket.socket(family, kind)
        finally:
            os.setns(original.fileno(), 0)
    with endpoint:
        endpoint.settimeout(3)
        yield endpoint


def exchange_datagrams(family, count=6, *, expected_source=None):
    """Reply on one UDP tuple, then send more packets without creating another flow."""
    ipv6 = family == 'ipv6'
    address_family = socket.AF_INET6 if ipv6 else socket.AF_INET
    source = '2001:db8:5050::2' if ipv6 else '198.18.50.2'
    destination = '2001:db8:5051::2' if ipv6 else '198.18.51.2'

    with (
        endpoint_socket('nvyr-ft-source', address_family, socket.SOCK_DGRAM) as sender,
        endpoint_socket('nvyr-ft-destination', address_family, socket.SOCK_DGRAM) as receiver,
    ):
        sender.settimeout(3)
        receiver.settimeout(3)
        sender.bind((source, 0))
        receiver.bind((destination, 0))

        for number in range(count):
            message = f'nvyr-flow-{number}'.encode()
            sender.sendto(message, receiver.getsockname())
            data, peer = receiver.recvfrom(128)
            assert_equal(data, message)
            if expected_source is not None:
                assert_equal(peer[0], expected_source)
            receiver.sendto(data, peer)
            assert_equal(sender.recv(128), message)

        return sender.getsockname()[1], receiver.getsockname()[1]


@contextmanager
def established_tcp(family):
    """Complete the handshake before the test enables flow offload."""
    ipv6 = family == 'ipv6'
    address_family = socket.AF_INET6 if ipv6 else socket.AF_INET
    source = '2001:db8:5050::2' if ipv6 else '198.18.50.2'
    destination = '2001:db8:5051::2' if ipv6 else '198.18.51.2'

    with (
        endpoint_socket('nvyr-ft-source', address_family, socket.SOCK_STREAM) as sender,
        endpoint_socket('nvyr-ft-destination', address_family, socket.SOCK_STREAM) as listener,
    ):
        sender.settimeout(3)
        listener.settimeout(3)
        sender.bind((source, 0))
        listener.bind((destination, 0))
        listener.listen(1)
        sender.connect(listener.getsockname())
        receiver, _ = listener.accept()
        with receiver:
            receiver.settimeout(3)
            yield sender, receiver


def reset_connection(sender, receiver):
    """Send RST on an established tuple: flow add must skip teardown packets."""
    sender.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
    sender.close()
    with assert_raises(ConnectionResetError):
        receiver.recv(128)


def test_ipv4_successful_enrollment_counter(config):
    """Count one successful enrollment, not every packet on the established IPv4 flow."""
    before = firewall_rule_packets('forward', 'global-offload')
    exchange_datagrams('ipv4')
    assert_firewall_rule_packets('forward', 'global-offload', before + 1)


def test_ipv6_successful_enrollment_counter(config):
    """IPv6 forwarding also counts only the newly installed flow."""
    before = firewall_rule_packets('forward', 'global-offload')
    exchange_datagrams('ipv6')
    assert_firewall_rule_packets('forward', 'global-offload', before + 1)


def test_ipv4_flowtable_packet_accounting(config):
    """The flowtable counter records accelerated IPv4 packets in conntrack."""
    source_port, destination_port = exchange_datagrams('ipv4')
    assert_connection_accounting('ipv4', '198.18.50.2', '198.18.51.2', 6,
                                 source_port=source_port, destination_port=destination_port)


def test_ipv6_flowtable_packet_accounting(config):
    """Accelerated IPv6 traffic updates the same per-connection accounting."""
    source_port, destination_port = exchange_datagrams('ipv6')
    assert_connection_accounting('ipv6', '2001:db8:5050::2', '2001:db8:5051::2', 6,
                                 source_port=source_port, destination_port=destination_port)


@pytest.mark.parametrize(('family', 'restore'), [('ipv4', False), ('ipv4', True), ('ipv6', True)],
                         ids=['packet-mark-only', 'restore-ipv4-masquerade', 'restore-ipv6-masquerade'])
def test_qos_marks_after_flowtable_enrollment(config, family, restore):
    """Observe marking on the normal path and classification after the fast path takes over."""
    for line in (
        'qos policy shaper FASTOUT bandwidth 100mbit default-class 20',
        'qos policy shaper FASTOUT class 10 bandwidth 50mbit',
        'qos policy shaper FASTOUT class 20 bandwidth 50mbit',
        'qos policy shaper FASTOUT rule 1 match packet-mark 0x30 mask 0xf0',
        'qos policy shaper FASTOUT rule 1 class 10',
        'qos interface veth41052 egress FASTOUT',
    ):
        config.set('set ' + line)

    source = '198.18.50.2' if family == 'ipv4' else '2001:db8:5050::2'
    destination = '198.18.51.2' if family == 'ipv4' else '2001:db8:5051::2'
    expected_source = source
    config.set(f'set firewall {family} prerouting raw rule 1 inbound-interface veth41050 '
               f'source-address {source} destination-address {destination} protocol udp counter action continue')
    if restore:
        expected_source = '198.18.51.1' if family == 'ipv4' else '2001:db8:5051::1'
        nat = 'nat' if family == 'ipv4' else 'nat66'
        config.set(f'set {nat} source rule 1 outbound-interface veth41052 source-address {source} '
                   'translation address masquerade')
        config.set(f'set firewall {family} forward filter rule 1 inbound-interface veth41050 protocol udp '
                   'action continue modify packet-mark 0x35 connection-mark 0x35')
        config.set('set qos interface veth41050 ingress restore-connection-mark')
    else:
        config.set(f'set firewall {family} prerouting raw rule 1 modify packet-mark 0x35')
    config.commit()

    def counts():
        rows = json.loads(cmd(['qos.nvyr.op', 'show', 'shaper', '--interface', 'veth41052', '--raw']))
        return {row['handle']: row['stats']['packets'] for row in rows['veth41052']['statistics']}

    before = counts()
    chain = f'{family}_prerouting'
    slow_before = firewall_rule_packets(chain, 1)
    sport, dport = exchange_datagrams(family, count=64, expected_source=expected_source)
    after = counts()
    slow_packets = firewall_rule_packets(chain, 1) - slow_before
    assert 0 < slow_packets < 64, slow_packets
    assert '[OFFLOAD]' in cmd(['conntrack', '-L', '-f', family, '-p', 'udp', '-s', source,
                              '-d', destination, '--sport', str(sport), '--dport', str(dport)])
    marked = after[classid(10)] - before[classid(10)]
    default = after[classid(20)] - before[classid(20)]
    if restore:
        assert marked == 64, (marked, slow_packets)
    else:
        assert marked == slow_packets and marked + default >= 64, (marked, default, slow_packets)


@pytest.mark.parametrize('family', ['ipv4', 'ipv6'])
def test_offloaded_connection_events(config, family):
    """Actually offloaded flows still produce lifecycle records with both counters."""
    source = '198.18.50.2' if family == 'ipv4' else '2001:db8:5050::2'
    destination = '198.18.51.2' if family == 'ipv4' else '2001:db8:5051::2'
    offset = CONNTRACK_LOG.stat().st_size
    source_port, destination_port = exchange_datagrams(family)
    selector = ['-f', family, '-p', 'udp', '-s', source, '-d', destination,
                '--sport', str(source_port), '--dport', str(destination_port)]
    assert_in('[OFFLOAD]', cmd(['conntrack', '-L', *selector]))
    assert_connection_accounting(family, source, destination, 6,
                                 source_port=source_port, destination_port=destination_port)
    # Exercise the operational filters against a real offloaded flow, not only
    # decoded netlink fixtures. Both directions must retain accelerated counts.
    command = f'show conntrack {family} offload accounting source-address {source} sort-by source'
    records = json.loads(cmd(['conntrack.nvyr.op', 'show', command, '--raw']))
    ports = [record['original']['source-port'] for record in records]
    assert ports == sorted(ports), records
    record = next(record for record in records if record['original']['source-port'] == source_port
                  and record['original']['destination-port'] == destination_port)
    assert 'offload' in record['status'], record
    for direction in ('original', 'reply'):
        assert record[direction]['packets'] >= 6 and record[direction]['bytes'] > 0, record
    summary = cmd(['conntrack.nvyr.op', 'show', command])
    assert 'Packets' in summary and 'Bytes' in summary
    assert 'Timeout' not in summary and 'State' not in summary

    cmd(['conntrack', '-D', *selector])

    identity = f'SRC={source} DST={destination} PROTO=UDP SPT={source_port} DPT={destination_port}'
    text = wait_for(lambda: CONNTRACK_LOG.read_bytes()[offset:].decode(),
                    lambda text: any(identity in line and '[DESTROY]' in line for line in text.splitlines()),
                    description='offloaded connection destroy record')
    lines = [line for line in text.splitlines() if identity in line]
    assert_in('[NEW]', '\n'.join(lines))
    destroyed = next(line for line in lines if '[DESTROY]' in line)
    for direction in destroyed.split(', REPLY:', 1):
        fields = dict(item.split('=', 1) for item in direction.split() if '=' in item)
        assert int(fields['PKTS']) >= 6, destroyed
        assert int(fields['BYTES']) > 0, destroyed


def test_ipv4_prefix_enrollment_counter(config):
    """A native interface prefix enrolls the same IPv4 forwarding path exactly once."""
    config.delete('delete firewall flowtable FAST interface')
    config.set('set firewall flowtable FAST interface veth4105*')
    config.set('set firewall global-options state-policy established action accept')
    config.set('set firewall global-options flowtable FAST')
    config.commit()
    before = firewall_rule_packets('forward', 'global-offload')

    exchange_datagrams('ipv4')
    assert_firewall_rule_packets('forward', 'global-offload', before + 1)
    assert_in('[OFFLOAD]', cmd(['conntrack', '-L', '-f', 'ipv4', '-p', 'udp',
                               '--orig-src', '198.18.50.2', '--orig-dst', '198.18.51.2']))


def test_ipv6_prefix_enrollment_counter(config):
    """IPv6 flow enrollment works through native prefix hook registration too."""
    config.delete('delete firewall flowtable FAST interface')
    config.set('set firewall flowtable FAST interface veth4105*')
    config.set('set firewall global-options state-policy established action accept')
    config.set('set firewall global-options flowtable FAST')
    config.commit()
    before = firewall_rule_packets('forward', 'global-offload')

    exchange_datagrams('ipv6')
    assert_firewall_rule_packets('forward', 'global-offload', before + 1)
    assert_in('[OFFLOAD]', cmd(['conntrack', '-L', '-f', 'ipv6', '-p', 'udp',
                               '--orig-src', '2001:db8:5050::2', '--orig-dst', '2001:db8:5051::2']))


def test_ipv4_failed_enrollment_not_counted(config):
    """An established IPv4 reset matches the rule but cannot enroll the closing flow."""
    # The connection must exist before enrollment is enabled.
    config.delete('delete firewall global-options flowtable')
    config.commit()
    with established_tcp('ipv4') as (sender, receiver):
        config.set('set firewall flowtable FAST interface veth41050 interface veth41052')
        config.set('set firewall global-options state-policy established action accept')
        config.set('set firewall global-options flowtable FAST')
        config.commit()
        before = firewall_rule_packets('forward', 'global-offload')
        reset_connection(sender, receiver)
    assert_firewall_rule_packets('forward', 'global-offload', before)


def test_ipv6_failed_enrollment_not_counted(config):
    """An established IPv6 reset cannot reach the counter after flow add."""
    # The connection must exist before enrollment is enabled.
    config.delete('delete firewall global-options flowtable')
    config.commit()
    with established_tcp('ipv6') as (sender, receiver):
        config.set('set firewall flowtable FAST interface veth41050 interface veth41052')
        config.set('set firewall global-options state-policy established action accept')
        config.set('set firewall global-options flowtable FAST')
        config.commit()
        before = firewall_rule_packets('forward', 'global-offload')
        reset_connection(sender, receiver)
    assert_firewall_rule_packets('forward', 'global-offload', before)
