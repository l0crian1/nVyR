"""Opt-in kernel tests; run in a private network namespace, never the host namespace."""

import os
from pathlib import Path
import socket
import struct
import subprocess
import time

import pytest

from nvyr.helpers import interface_ip, ipsec_interfaces, wireguard
from nvyr.helpers.link_manager import Manager
from nvyr.helpers.netlink import Kernel
from tests.test_netlink import Leases

pytestmark = pytest.mark.skipif(os.environ.get('NVYR_IP_OPTIONS_TEST') != '1',
                                reason='requires an isolated native network namespace')


@pytest.fixture
def native(tmp_path):
    assert os.geteuid() == 0
    assert os.stat('/proc/self/ns/net').st_ino != os.stat('/proc/1/ns/net').st_ino
    kernel = Kernel()
    kernel.ip_controller = interface_ip.Controller(secret=tmp_path / 'secret.json', profile=tmp_path / 'profile.conf')
    manager = Manager(kernel, Leases(), tmp_path / 'state')
    yield manager
    for owner in list(manager.state['owners']):
        manager.replace(owner, {})
    kernel.close()


def dummy(options=None):
    return {'dum987': {'kind': 'dummy', 'ip-options': options or {}}}


def test_static_neighbors_native_lifecycle(native):
    """Both families survive repair/recreation; deletion preserves unrelated entries."""
    from copy import deepcopy

    options = {'ip': {'arp-entry': {'192.0.2.2': {'mac-address': '02:00:00:00:00:02'}}},
               'ipv6': {'neighbor': {'2001:db8::2': {'mac-address': '02:00:00:00:00:02'}}}}
    definition = dummy(options)
    native.replace('dummy', definition)
    kernel = native.kernel
    assert kernel.neighbors('dum987') == {'192.0.2.2': ('02:00:00:00:00:02', 128),
                                          '2001:db8::2': ('02:00:00:00:00:02', 128)}
    kernel.neighbor('replace', 'dum987', '192.0.2.99', '02:00:00:00:00:99')

    changed = deepcopy(definition)
    changed['dum987']['ip-options']['ip']['arp-entry']['192.0.2.2']['mac-address'] = '02:00:00:00:00:03'
    native.replace('dummy', changed)
    assert kernel.neighbors('dum987')['192.0.2.2'] == ('02:00:00:00:00:03', 128)
    kernel.neighbor('del', 'dum987', '2001:db8::2')
    native.reconcile()
    assert kernel.neighbors('dum987')['2001:db8::2'][1] == 128

    native.replace('dummy', dummy())
    assert kernel.neighbors('dum987') == {'192.0.2.99': ('02:00:00:00:00:99', 128)}
    native.replace('dummy', definition)
    kernel.ipr.link('del', index=kernel.device('dum987')['index'])
    native.reconcile()
    assert set(kernel.neighbors('dum987')) == {'192.0.2.2', '2001:db8::2'}


def pair(options=None):
    return {
        'veth987': {'kind': 'virtual-ethernet', 'attributes': {'peer-name': 'veth988'}, 'ip-options': options or {}},
        'veth988': {'kind': 'virtual-ethernet', 'attributes': {'peer-name': 'veth987'}},
    }


def test_static_neighbor_packets(native):
    """A real peer namespace receives both families through permanent bindings."""
    options = {'ip': {'arp-entry': {'192.0.2.2': {'mac-address': '02:00:00:00:00:02'}}},
               'ipv6': {'neighbor': {'2001:db8::2': {'mac-address': '02:00:00:00:00:02'}}}}
    links = pair(options)
    links['veth987']['addresses'] = ['192.0.2.1/24', '2001:db8::1/64']
    links['veth988']['attributes']['mac'] = '02:00:00:00:00:02'
    native.replace('virtual-ethernet', links)

    def run(*args):
        return subprocess.run(args, check=True, capture_output=True, text=True).stdout

    peer = subprocess.Popen(['unshare', '-n', 'sleep', '60'])
    moved = False
    try:
        deadline = time.monotonic() + 3
        while os.stat(f'/proc/{peer.pid}/ns/net').st_ino == os.stat('/proc/self/ns/net').st_ino:
            assert time.monotonic() < deadline
            time.sleep(.01)
        run('ip', 'link', 'set', 'veth988', 'netns', str(peer.pid))
        moved = True
        prefix = ('nsenter', '-t', str(peer.pid), '-n')
        run(*prefix, 'ip', 'link', 'set', 'lo', 'up')
        run(*prefix, 'ip', 'link', 'set', 'veth988', 'up')
        run(*prefix, 'ip', 'address', 'add', '192.0.2.2/24', 'dev', 'veth988')
        run(*prefix, 'ip', '-6', 'address', 'add', '2001:db8::2/64', 'dev', 'veth988', 'nodad')
        for address in ('192.0.2.2', '2001:db8::2'):
            run('ping', '-n', '-c', '2', '-W', '2', '-I', 'veth987', address)
            assert native.kernel.neighbors('veth987')[address] == ('02:00:00:00:00:02', 128)
    finally:
        if moved:
            run('nsenter', '-t', str(peer.pid), '-n', 'ip', 'link', 'set', 'veth988', 'netns', str(os.getpid()))
        peer.terminate()
        peer.wait(timeout=5)


def value(interface, key, family='ipv6', area='conf'):
    return (Path('/proc/sys/net') / family / area / interface / key).read_text().strip()


def advertise(*, lifetime=600):
    """Send a real RA without installing another router service or packet library."""
    source = socket.inet_pton(socket.AF_INET6, 'fe80::abcd')
    destination = socket.inet_pton(socket.AF_INET6, 'ff02::1')
    prefix = socket.inet_pton(socket.AF_INET6, '2001:db8:987::')
    payload = (struct.pack('!BBHBBHII', 134, 0, 0, 42, 0, 1800, 0, 0)
               + struct.pack('!BBBBIII16s', 3, 4, 64, 0xc0, lifetime, lifetime, 0, prefix)
               + struct.pack('!BBHI', 5, 1, 0, 1400))
    pseudo = source + destination + struct.pack('!I3xB', len(payload), 58) + payload
    total = sum(struct.unpack(f'!{len(pseudo) // 2}H', pseudo))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    payload = payload[:2] + struct.pack('!H', (~total) & 65535) + payload[4:]
    header = struct.pack('!IHBB16s16s', 6 << 28, len(payload), 58, 255, source, destination)
    ethernet = bytes.fromhex('33330000000102000000098786dd')
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as stream:
        stream.bind(('veth988', 0))
        stream.send(ethernet + header + payload)
        time.sleep(.05)
        stream.send(ethernet + header + payload)


def wait_addresses(kernel, predicate):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        addresses = kernel.addresses('veth987', fresh=True)
        if predicate(addresses):
            return addresses
        time.sleep(.05)
    raise AssertionError(f'Expected IPv6 addresses did not appear: {addresses}')


def test_ipv4_options_and_removal(native):
    native.replace('dummy', dummy({'ip': {'arp-ignore': '2', 'arp-announce': 'best-local',
                                         'arp-cache-timeout': '2m', 'disable-forwarding': True}}))
    assert value('dum987', 'arp_ignore', 'ipv4') == '2'
    assert value('dum987', 'arp_announce', 'ipv4') == '2'
    assert value('dum987', 'forwarding', 'ipv4') == '0'
    assert value('dum987', 'base_reachable_time_ms', 'ipv4', 'neigh') == '120000'

    native.state['kernel-settings'] = {'ipv4 arp ignore': '1'}
    native.replace('dummy', dummy())
    assert value('dum987', 'arp_ignore', 'ipv4') == '1'
    assert value('dum987', 'forwarding', 'ipv4') == '1'


@pytest.mark.parametrize(('owner', 'profile'), [
    ('ipsec', {'interface-id': '987'}),
    ('vti', {'source-address': '192.0.2.1', 'remote-address': '192.0.2.2',
             'key': {'inbound': '987', 'outbound': '987'}}),
    ('vti', {'source-address': '2001:db8::1', 'remote-address': '2001:db8::2',
             'key': {'inbound': '987', 'outbound': '987'}}),
], ids=['xfrm', 'vti', 'vti6'])
def test_routed_ipsec_interface_options(native, owner, profile):
    name = owner + '987'
    profile = dict(profile, address=['198.51.100.1/32'])
    config = {'profiles': {name: profile}, 'ports': set(), 'vrfs': {}}
    baseline = ipsec_interfaces.definitions(config, owner)
    native.replace(owner, baseline)
    index = native.kernel.device(name)['index']
    hop_limit = value(name, 'hop_limit')

    profile.update({'link-group': '42', 'ip': {'disable-forwarding': True},
                    'ipv6': {'hop-limit': '48', 'link-local-address': 'fe80::987'}})
    native.replace(owner, ipsec_interfaces.definitions(config, owner))
    assert native.kernel.device(name)['attributes']['link-group'] == 42
    assert value(name, 'forwarding', 'ipv4') == '0'
    assert value(name, 'hop_limit') == '48'
    assert 'fe80::987/64' in native.kernel.addresses(name, fresh=True)

    native.replace(owner, baseline)
    device = native.kernel.device(name)
    assert device['index'] == index
    assert device['attributes']['link-group'] == 0
    assert value(name, 'forwarding', 'ipv4') == '1'
    assert value(name, 'hop_limit') == hop_limit
    addresses = native.kernel.addresses(name, fresh=True)
    assert 'fe80::987/64' not in addresses
    assert '198.51.100.1/32' in addresses


def test_ipv6_eui64_mac_change_and_link_local(native):
    links = dummy({'ipv6': {'eui64': ['2001:db8:987::/64'], 'link-local-address': 'fe80::1234'}})
    native.replace('dummy', links)
    assert 'fe80::1234/64' in native.kernel.addresses('dum987')
    assert len(native.kernel.addresses('dum987')) == 2
    old = next(prefix for prefix in native.kernel.addresses('dum987') if prefix.startswith('2001:'))
    links['dum987']['attributes'] = {'mac': '02:00:00:12:34:56'}
    native.replace('dummy', links)
    assert '2001:db8:987::ff:fe12:3456/64' in native.kernel.addresses('dum987')
    assert old not in native.kernel.addresses('dum987')


def test_ipv6_disabled_and_restored(native):
    native.replace('dummy', dummy({'ipv6': {'disable': True}}))
    assert value('dum987', 'disable_ipv6') == '1'
    assert not native.kernel.addresses('dum987')
    native.replace('dummy', dummy())
    assert value('dum987', 'disable_ipv6') == '0'
    assert any(prefix.startswith('fe80:') for prefix in native.kernel.addresses('dum987'))


def test_ipv6_slaac_token_lifetimes_survive_reconciliation(native):
    links = pair({'ipv6': {'autoconf': True, 'interface-identifier': '::1234'}})
    native.replace('virtual-ethernet', links)
    advertise()
    addresses = wait_addresses(native.kernel, lambda items: '2001:db8:987::1234/64' in items)
    assert addresses['2001:db8:987::1234/64']['valid_lft'] <= 600
    assert value('veth987', 'hop_limit') == '42'

    native.replace('virtual-ethernet', links)
    addresses = native.kernel.addresses('veth987', fresh=True)
    assert 0 < addresses['2001:db8:987::1234/64']['valid_lft'] <= 600
    assert value('veth987', 'hop_limit') == '42'


def test_ipv6_ra_without_slaac_and_no_default(native):
    native.replace('virtual-ethernet', pair({'ipv6': {
        'accept-router-advertisements': True, 'no-default-route': True, 'no-ra-mtu': True}}))
    advertise()
    time.sleep(.2)
    assert not any(prefix.startswith('2001:') for prefix in native.kernel.addresses('veth987', fresh=True))
    assert value('veth987', 'mtu') == '1500'
    routes = native.kernel.ipr.get_routes(family=socket.AF_INET6)
    assert not any(route['dst_len'] == 0 and route['proto'] == 9 for route in routes)


def test_ipv6_stable_privacy_survives_recreation(native):
    links = dummy({'ipv6': {'address-generation': 'stable-privacy'}})
    native.replace('dummy', links)
    first = set(native.kernel.addresses('dum987'))
    assert first
    native.replace('dummy', {})
    native.replace('dummy', links)
    assert set(native.kernel.addresses('dum987')) == first


@pytest.mark.parametrize('options, mode', [
    ({}, '3'), ({'address-generation': 'eui64'}, '3'),
    ({'address-generation': 'stable-privacy'}, '2'),
    ({'link-local-address': 'fe80::987'}, '1'), ({'no-default-link-local': True}, '1'),
])
def test_wireguard_ipv6_policy_on_open_and_reconciliation(native, monkeypatch, tmp_path, options, mode):
    monkeypatch.setattr(wireguard, 'DIRECTORY', tmp_path / 'wireguard')
    # Linux prints this secret in expanded form when the next reconciliation reads it.
    monkeypatch.setattr(native.kernel.ip_controller, 'stable_secret', lambda name: '2001:db8::987')
    name = 'wg987'
    address = '2001:db8:987::1/128'
    spec = {'kind': 'wireguard', 'addresses': [address], 'ip-options': {'ipv6': options}}
    for disabled in (False, True, False):
        native.replace('wireguard', {name: dict(spec, disabled=disabled)})
        assert native.kernel.device(name)['up'] == (not disabled)
        if disabled:
            continue

        assert value(name, 'addr_gen_mode') == mode
        addresses = set(native.kernel.addresses(name, fresh=True))
        assert address in addresses
        local = {prefix for prefix in addresses if prefix.startswith('fe80:')}
        if 'link-local-address' in options:
            assert local == {'fe80::987/64'}
        else:
            assert len(local) == (0 if 'no-default-link-local' in options else 1)

        # Toggling IPv6 can regenerate the same address while interrupting traffic.
        with monkeypatch.context() as guard:
            guard.setattr(native.kernel.ip_controller.settings, '_write',
                          lambda path, value: pytest.fail(f'Unexpected sysctl write to {path}: {value}'))
            native.reconcile({name})
            native.reconcile()
        assert native.error is None
        assert set(native.kernel.addresses(name, fresh=True)) == addresses

    if mode == '2':
        native.replace('wireguard', {})
        native.replace('wireguard', {name: spec})
        assert set(native.kernel.addresses(name, fresh=True)) == addresses


def test_ipv6_temporary_addresses_survive_reconciliation(native):
    links = pair({'ipv6': {'autoconf': True, 'temporary-addresses': 'prefer-temporary'}})
    native.replace('virtual-ethernet', links)
    advertise()
    addresses = wait_addresses(native.kernel, lambda items: any(state['flags'] & 1 for state in items.values()))
    temporary = {prefix for prefix, state in addresses.items() if state['flags'] & 1}
    native.replace('virtual-ethernet', links)
    assert temporary <= native.kernel.addresses('veth987', fresh=True).keys()

    native.replace('virtual-ethernet', pair({'ipv6': {'autoconf': True}}))
    assert not temporary & native.kernel.addresses('veth987', fresh=True).keys()


def test_ipv6_infinite_slaac_lifetime_survives_reconciliation(native):
    links = pair({'ipv6': {'autoconf': True}})
    native.replace('virtual-ethernet', links)
    advertise(lifetime=0xffffffff)
    addresses = wait_addresses(native.kernel, lambda items: any(prefix.startswith('2001:') for prefix in items))
    public = {prefix for prefix in addresses if prefix.startswith('2001:')}
    native.replace('virtual-ethernet', links)
    assert public <= native.kernel.addresses('veth987', fresh=True).keys()


def test_ipv6_link_local_suppression_and_removal(native):
    native.replace('dummy', dummy({'ipv6': {'no-default-link-local': True}}))
    assert not native.kernel.addresses('dum987')
    native.replace('dummy', dummy())
    assert any(prefix.startswith('fe80:') for prefix in native.kernel.addresses('dum987'))


def test_ipv6_remove_slaac_and_token(native):
    native.replace('virtual-ethernet', pair({'ipv6': {'autoconf': True, 'interface-identifier': '::1234'}}))
    advertise()
    wait_addresses(native.kernel, lambda items: '2001:db8:987::1234/64' in items)
    native.replace('virtual-ethernet', pair())
    assert not any(prefix.startswith('2001:') for prefix in native.kernel.addresses('veth987', fresh=True))
    assert value('veth987', 'accept_ra') == '0'
    assert not any(route['proto'] == 9 for route in native.kernel.ipr.get_routes(family=socket.AF_INET6))


def test_ipv6_disable_learned_default_route(native):
    native.replace('virtual-ethernet', pair({'ipv6': {'accept-router-advertisements': True}}))
    advertise()
    time.sleep(.2)
    assert any(route['dst_len'] == 0 and route['proto'] == 9
               for route in native.kernel.ipr.get_routes(family=socket.AF_INET6))
    native.replace('virtual-ethernet', pair({'ipv6': {'accept-router-advertisements': True, 'no-default-route': True}}))
    assert not any(route['dst_len'] == 0 and route['proto'] == 9
                   for route in native.kernel.ipr.get_routes(family=socket.AF_INET6))


def test_ipv6_dad_and_neighbor_parameters(native):
    native.replace('dummy', dummy({'ipv6': {
        'duplicate-address-detection': {'disable': True}, 'neighbor-reachable-time': '2m',
        'neighbor-retransmit-interval': '500ms', 'neighbor-stale-time': '3m', 'hop-limit': '42'}}))
    assert value('dum987', 'accept_dad') == '0'
    assert value('dum987', 'hop_limit') == '42'
    assert value('dum987', 'base_reachable_time_ms', area='neigh') == '120000'
    assert value('dum987', 'retrans_time_ms', area='neigh') == '500'
    assert value('dum987', 'gc_stale_time', area='neigh') == '180'
    native.replace('dummy', dummy())
    assert value('dum987', 'accept_dad') == '1'


def test_ipv4_invalid_apply_restores_previous_policy(native, monkeypatch):
    native.replace('dummy', dummy({'ip': {'arp-ignore': '1'}}))
    original = native.kernel.set_addresses
    failed = False

    def fail_once(*args, **kwargs):
        nonlocal failed
        if not failed:
            failed = True
            raise RuntimeError('injected address failure')
        return original(*args, **kwargs)

    monkeypatch.setattr(native.kernel, 'set_addresses', fail_once)
    with pytest.raises(Exception, match='previous configuration restored'):
        native.replace('dummy', dummy({'ip': {'arp-ignore': '8'}}))
    assert value('dum987', 'arp_ignore', 'ipv4') == '1'
