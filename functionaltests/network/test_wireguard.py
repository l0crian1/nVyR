"""IPv4/IPv6 tunnels over both endpoint families, using the shared routed setup.

The IPv6 transport tunnel carries its inner traffic in NVYRLEFT; the IPv4
transport tunnel uses the default VRF. The second tunnel also verifies PSKs.
Overlapping /8 and /24 peers (and IPv6 /48 and /64) share the second tunnel.
No setup per case; the default-prefix case edits only its broad peer's prefixes.
Incompatible with removing the shared peers or VRFs.
"""
import pytest
import json

from nvyr.helpers.process import cmd, rc_cmd
from nvyr.helpers import wireguard
from nvyr.tree import lookup
from smoketests.assertions import assert_config_names_unused, assert_kernel_route, assert_kernel_route_absent
from smoketests.support import wait_for

OVERLAPPING_PEERS = (
    (4, '10.1.0.2', 'nvyr-routed-right', 'zo060cy2M+x7cMF4FKXHbs0CloUFDTRHRboFhw5YfVk='),
    (4, '10.0.0.2', 'nvyr-routed-left', 'Xf7dO2vUf2+ijuFdlp1bsOpTd01Ii9r53xxuASSz7yI='),
    (6, 'fd42:100:0:2::2', 'nvyr-routed-right', 'zo060cy2M+x7cMF4FKXHbs0CloUFDTRHRboFhw5YfVk='),
    (6, 'fd42:100:0:1::2', 'nvyr-routed-left', 'Xf7dO2vUf2+ijuFdlp1bsOpTd01Ii9r53xxuASSz7yI='),
)


def overlapping_traffic(family, address, namespace, key):
    before = wireguard.state('wg42076')['peers'][key]
    args = ['ping', f'-{family}', '-n', '-c', '3', '-W', '2', '-i', '0.2']
    assert '0% packet loss' in cmd([*args, '-I', 'NVYRLEFT', address])
    host = '198.18.77.1' if family == 4 else '2001:db8:77::1'
    assert '0% packet loss' in cmd(['ip', 'netns', 'exec', namespace, *args, '-I', address, host])
    after = wireguard.state('wg42076')['peers'][key]
    assert after['sent'] > before['sent'] and after['received'] > before['received']


@pytest.mark.parametrize('family,address,namespace,key', OVERLAPPING_PEERS)
def test_overlapping_prefixes_select_peer_bidirectionally(family, address, namespace, key):
    overlapping_traffic(family, address, namespace, key)


def test_create_and_remove_wireguard_with_static_routes(config):
    interface = 'wg42087'
    prefixes = ('fd42:4208:7:1::/64', 'fd42:4208:7:2::/64')
    root = 'vrf name NVYRLEFT protocols static route6'
    assert_config_names_unused(config.get_config(), interface)
    for prefix in prefixes:
        assert_kernel_route_absent(prefix, vrf='NVYRLEFT')

    key = cmd(['wg', 'genkey']).strip()
    config.set(f'set interfaces wireguard {interface} private-key {key} vrf NVYRLEFT address fd42:4208:7::1/64')
    for prefix in prefixes:
        config.set(f'set {root} {prefix} interface {interface}')
    config.commit()
    for prefix in prefixes:
        assert_kernel_route(prefix, f'dev {interface}', 'proto static', vrf='NVYRLEFT')

    for prefix in prefixes:
        config.delete(f'delete {root} {prefix}')
    config.delete(f'delete interfaces wireguard {interface}')
    config.commit()
    for prefix in prefixes:
        assert_kernel_route_absent(prefix, vrf='NVYRLEFT')
    assert interface not in cmd(['wg', 'show', 'interfaces']).split()


@pytest.mark.parametrize('family,source,namespace', [
    (4, '10.0.0.99', 'nvyr-routed-right'), (4, '10.1.0.99', 'nvyr-routed-left'),
    (6, 'fd42:100:0:1::99', 'nvyr-routed-right'), (6, 'fd42:100:0:2::99', 'nvyr-routed-left'),
])
def test_overlapping_prefixes_reject_wrong_source_peer(family, source, namespace):
    def receive_errors():
        link = json.loads(cmd(['ip', '-s', '-j', 'link', 'show', 'dev', 'wg42076']))[0]
        return link['stats64']['rx']['errors']

    host = '198.18.77.1' if family == 4 else '2001:db8:77::1'
    before = receive_errors()
    status, output = rc_cmd(['ip', 'netns', 'exec', namespace, 'ping', f'-{family}', '-n',
                            '-c', '2', '-W', '1', '-i', '0.2', '-I', source, host])
    assert status == 1 and '100% packet loss' in output
    # A missing reply alone could be asymmetric routing: confirm WireGuard rejected ingress.
    assert receive_errors() >= before + 2


def test_default_prefix_with_more_specific_peer(config):
    config.delete('delete interfaces wireguard wg42076 peer routed allowed-ips 10.0.0.0/8')
    config.delete('delete interfaces wireguard wg42076 peer routed allowed-ips fd42:100::/48')
    config.set('set interfaces wireguard wg42076 peer routed allowed-ips 0.0.0.0/0 allowed-ips ::/0')
    config.commit()
    for values in OVERLAPPING_PEERS:
        overlapping_traffic(*values)


@pytest.mark.parametrize('suffix,subnet,vrf', [(75, 78, None), (76, 77, 'NVYRLEFT')])
@pytest.mark.parametrize('family', [4, 6])
def test_tunnel_traffic(suffix, subnet, vrf, family):
    target = f'198.18.{subnet}.2' if family == 4 else f'2001:db8:{subnet}::2'
    args = ['ping', f'-{family}', '-n', '-c', '3', '-W', '2', '-i', '0.2']
    if vrf:
        args += ['-I', vrf]
    assert '0% packet loss' in cmd([*args, target])
    reverse = f'198.18.{subnet}.1' if family == 4 else f'2001:db8:{subnet}::1'
    assert '0% packet loss' in cmd(['ip', 'netns', 'exec', 'nvyr-routed-right',
        'ping', f'-{family}', '-n', '-c', '3', '-W', '2', '-i', '0.2', reverse])
    peer = next(iter(wireguard.state(f'wg420{suffix}')['peers'].values()))
    assert peer['handshake'] > 0 and peer['sent'] > 0 and peer['received'] > 0


@pytest.mark.parametrize('family,source,target', [
    (4, '198.18.78.99', '198.18.78.1'), (6, '2001:db8:78::99', '2001:db8:78::1')])
def test_peer_source_prefix_enforced(family, source, target):
    command = ['ip', 'netns', 'exec', 'nvyr-routed-right', 'ping', f'-{family}', '-n', '-c', '1', '-W', '1']
    # The established peer works, but authenticated packets outside AllowedIPs do not.
    cmd([*command, target])
    status, output = rc_cmd([*command, '-I', source, target])
    assert status == 1 and '100% packet loss' in output


@pytest.mark.parametrize('suffix,subnet,vrf,family,endpoint', [
    (75, 78, None, 'ipv4', '198.18.79.2:52075'),
    (76, 77, 'NVYRLEFT', 'ipv6', '[2001:db8:79::2]:52076'),
])
def test_hostname_endpoint_resolution_and_refresh(config, suffix, subnet, vrf, family, endpoint):
    """Resolve real A/AAAA answers through the shared DNS service and pass traffic."""
    if lookup(config.get_config(), ('system', 'name-server'), None):
        config.delete('delete system name-server')
    config.set('set system name-server 127.0.0.1')
    config.set('set service dns forwarding port 53')
    config.set('set system static-host-mapping wireguard.example.org address 198.18.79.2')
    config.set('set system static-host-mapping wireguard.example.org address 2001:db8:79::2')
    config.commit()

    interface = f'wg420{suffix}'
    config.set(f'set interfaces wireguard {interface} peer routed endpoint address wireguard.example.org address-family {family}')
    config.commit()
    key = 'zo060cy2M+x7cMF4FKXHbs0CloUFDTRHRboFhw5YfVk='
    wait_for(lambda: wireguard.state(interface)['peers'][key]['endpoint'],
             lambda current: current == endpoint, description=family + ' resolved WireGuard endpoint')
    output = cmd(['wireguard.nvyr.op', 'refresh', interface, '--peer', 'routed'])
    assert endpoint in output, output

    for version, destination in [('-4', f'198.18.{subnet}.2'), ('-6', f'2001:db8:{subnet}::2')]:
        arguments = ['ping', version, '-n', '-c', '2', '-W', '2']
        if vrf:
            arguments.extend(['-I', vrf])
        cmd([*arguments, destination])
