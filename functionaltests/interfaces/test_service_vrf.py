"""Routed service namespaces using the public CLI and the packaged daemons."""

from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
import socket
import subprocess
import time

import pytest

from nvyr.protocol import Client
from nvyr.helpers.process import cmd
from nvyr.helpers import service_vrf
from smoketests.interface_support import interface_test, spare_ethernet
from smoketests.support import wait_for


@pytest.fixture(autouse=True)
def restore_case(config):
    previous = config.get_config()
    try:
        yield
    finally:
        config.discard()
        config.load(previous)
        config.commit()


def operational(line):
    with closing(Client('/run/nvyr/configd.sock')) as client:
        result = client.request('execute', text=line)
    assert result.get('returncode', 0) == 0, result
    return result['text']


def test_routed_service_namespaces(config):
    for line in (
        'set vrf name SVBLUE table 41979',
        'set interfaces dummy dum49701 address 2001:db8:497::1/128',
        'set service-vrf name SVBLUE interfaces loopback lo address 2001:db8:497::2/128',
        'set service-vrf name SVRED interfaces loopback lo address 2001:db8:497::3/128',
        'set protocols static route6 2001:db8:497::3/128 next-hop 2001:db8:498::1',
        'set service-vrf name SVBLUE protocols static route6 2001:db8:497::1/128 next-hop 2001:db8:498::',
        'set service-vrf name SVBLUE protocols static route6 2001:db8:497::3/128 next-hop 2001:db8:498::3 interface veth49702',
        'set service-vrf name SVRED protocols static route6 2001:db8:497::1/128 next-hop 2001:db8:498::2',
        'set service-vrf name SVBLUE nat source rule 10 outbound-interface veth49702 protocol udp destination-port 49700 translation address 198.19.242.2',
        'set service-vrf name SVBLUE nat66 source rule 10 outbound-interface veth49702 protocol udp destination-port 49700 translation address 2001:db8:498::2',
        'set service-vrf name SVBLUE interfaces loopback lo address 198.19.241.2/32',
        'set service-vrf name SVRED interfaces loopback lo address 198.19.241.3/32',
        'set interfaces dummy dum49701 address 198.19.241.1/32',
        'set service-vrf name SVBLUE service ssh listen-address 198.19.241.2',
        'set service-vrf name SVRED service dns forwarding listen-address 198.19.241.3',
        'set system static-host-mapping service-check.example.org address 198.19.241.3',
        'set service-vrf name SVRED service dns forwarding local-data static-host-mapping',
        'set service-vrf name SVRED service dns forwarding allow-from 198.19.242.0/30',
        'set protocols static route 198.19.241.2/32 next-hop 198.19.242.1',
        'set protocols static route 198.19.241.3/32 next-hop 198.19.242.1',
        'set service-vrf name SVBLUE protocols static route 198.19.241.1/32 next-hop 198.19.242.0',
        'set service-vrf name SVBLUE protocols static route 198.19.241.3/32 next-hop 198.19.242.3',
        'set service-vrf name SVRED protocols static route 198.19.241.1/32 next-hop 198.19.242.2',
        'set service-vrf name SVRED protocols static route 198.19.241.2/32 next-hop 198.19.242.2',
    ):
        config.set(line)
    for name, peer, address, scope in (
            ('veth49700', 'veth49701', '198.19.242.0', None), ('veth49701', 'veth49700', '198.19.242.1', 'SVBLUE'),
            ('veth49702', 'veth49703', '198.19.242.2', 'SVBLUE'), ('veth49703', 'veth49702', '198.19.242.3', 'SVRED')):
        base = 'set interfaces virtual-ethernet ' + name
        config.set(f'{base} peer-name {peer}')
        config.set(f'{base} address {address}/31')
        suffix = int(address.split('.')[-1])
        config.set(f'{base} address 2001:db8:498::{suffix:x}/127')
        if scope:
            config.set(f'{base} service-vrf {scope}')
    config.commit()
    assert '198.19.241.3' in operational('show ip route service-vrf SVBLUE')
    cmd(['ping', '-6nc', '1', '-W3', '-I', '2001:db8:497::1', '2001:db8:497::3'])
    for family, source, dest, translated in (
            (socket.AF_INET, '198.19.241.1', '198.19.241.3', '198.19.242.2'),
            (socket.AF_INET6, '2001:db8:497::1', '2001:db8:497::3', '2001:db8:498::2')):
        # Read the source on the far side of BLUE's translation for each address family.
        listener = ("import socket,sys; s=socket.socket(int(sys.argv[1]),socket.SOCK_DGRAM); "
                    "s.settimeout(5); s.bind((sys.argv[2],49700)); print('ready',flush=True); print(s.recvfrom(64)[1][0])")
        with subprocess.Popen(service_vrf.command('SVRED', ['python3', '-c', listener, str(int(family)), dest]),
                              stdout=subprocess.PIPE, text=True) as receiver:
            assert receiver.stdout.readline().strip() == 'ready'
            with socket.socket(family, socket.SOCK_DGRAM) as sender:
                sender.bind((source, 0))
                sender.sendto(b'service-vrf', (dest, 49700))
            assert receiver.communicate(timeout=7)[0].strip() == translated
    assert '198.19.241.2' in operational('show service-vrf SVBLUE interfaces lo detail')
    for source, dest, selector in [(1, 2, ''), (2, 3, 'service-vrf SVBLUE'), (3, 1, 'service-vrf SVRED')]:
        result = operational(f'ping 198.19.241.{dest} source-address 198.19.241.{source} {selector} count 1 deadline 3 numeric')
        assert '1 received' in result
    assert '198.19.241.2:22' in cmd(service_vrf.command('SVBLUE', ['ss', '-Hln', '-t']))
    assert '198.19.241.3' in operational('show dns forwarding service-vrf SVRED')
    assert 'ssh-ed25519' in cmd(['ssh-keyscan', '-T', '3', '-t', 'ed25519', '198.19.241.2'])
    assert '198.19.241.3' in cmd(service_vrf.command('SVBLUE', ['dig', '+short', '+tries=1', '+time=2',
                                                                  '@198.19.241.3', 'service-check.example.org']))


def test_independent_firewall_collectors_and_schedules(config):
    scopes = {'LOGA': '192.0.2.40', 'LOGB': '192.0.2.41'}
    with TemporaryDirectory(prefix='nvyr-service-feeds-', dir='/run') as directory:
        for scope, address in scopes.items():
            feed = Path(directory) / scope
            feed.write_text(address + '\n')
            config.set(f'set service-vrf name {scope} interfaces loopback lo address {address}/32')
            base = f'set service-vrf name {scope} firewall'
            config.set(f'{base} group address-group ipv4 TEST from-list FEED source {feed}')
            config.set(f'{base} group address-group ipv4 TEST from-list FEED interval 1h')
            config.set(f'{base} group log-group PACKETS snaplen 128')
            config.set(f'{base} global-options connection-tracking logging event new')
            config.set(f'{base} ipv4 input filter rule 10 action accept protocol icmp destination-address-group TEST connection state new log group PACKETS')
        config.commit()
        for scope, address in scopes.items():
            stem = 'svrf-' + service_vrf.identifier(scope)
            root = Path('/var/log/nvyr/firewall')
            paths = [root / (stem + '-group-PACKETS.log'), root / (stem + '-conntrack.log')]
            offsets = {path: path.stat().st_size if path.exists() else 0 for path in paths}
            cmd(service_vrf.command(scope, ['ping', '-nc', '1', address]))
            for path in paths:
                until = time.monotonic() + 5
                while not (path.exists() and address in path.read_text()[offsets[path]:]) and time.monotonic() < until:
                    time.sleep(.1)
                assert address in path.read_text()[offsets[path]:]
                assert all(other not in path.read_text()[offsets[path]:] for key, other in scopes.items() if key != scope)
        # Serve the changed feed on LOGA's own loopback. A worker fetching in the
        # default namespace could read the file but cannot reach this listener.
        server = ("import http.server,sys; "
                  "s=http.server.HTTPServer(('127.0.0.1',0),http.server.SimpleHTTPRequestHandler); "
                  "print(s.server_port,flush=True); s.serve_forever()")
        with subprocess.Popen(service_vrf.command('LOGA', ['python3', '-u', '-c', server]),
                              cwd=directory, stdout=subprocess.PIPE, text=True) as feed_server:
            try:
                port = int(feed_server.stdout.readline())
                config.set('set service-vrf name LOGA firewall group address-group ipv4 TEST '
                           f'from-list FEED source http://127.0.0.1:{port}/LOGA')
                config.commit()
                (Path(directory) / 'LOGA').write_text('192.0.2.42\n')
                owner = 'firewalllists' + service_vrf.identifier('LOGA')
                timer, = Path('/run/systemd/system').glob(f'nvyr-task-{owner}-*.timer')
                cmd(['systemctl', 'start', timer.with_suffix('.service').name])
            finally:
                feed_server.terminate()

        for scope, expected in [('LOGA', '192.0.2.42'), ('LOGB', scopes['LOGB'])]:
            actual = cmd(service_vrf.command(scope, ['nft', 'list', 'set', 'inet', 'nvyr_filter', 'ipv4_address_group_TEST']))
            assert expected in actual
        for scope in scopes:
            config.delete(f'delete service-vrf name {scope}')
        config.commit()
        for scope in scopes:
            assert not (service_vrf.NETNS / service_vrf.namespace(scope)).exists()
            assert not list(Path('/run/systemd/system').glob(f'nvyr-task-firewalllists{service_vrf.identifier(scope)}-*.timer'))


def test_inherited_firewall_tracks_default_edits(config):
    base = 'firewall group address-group ipv4 SVRF_INHERIT'
    config.set(f'set {base} address 192.0.2.70')
    config.set('set service-vrf name COPY firewall inherit-from-default-namespace')
    config.commit()
    multicast = ['sysctl', '-n', 'net.ipv6.icmp.echo_ignore_multicast']
    assert cmd(service_vrf.command('COPY', multicast)).strip() == cmd(multicast).strip()
    query = ['nft', 'list', 'set', 'inet', 'nvyr_filter', 'ipv4_address_group_SVRF_INHERIT']
    assert '192.0.2.70' in cmd(service_vrf.command('COPY', query))
    config.set(f'set {base} address 192.0.2.71')
    config.set('set firewall global-options ipv4 arp cache-timeout 41s')
    config.commit()
    assert cmd(service_vrf.command('COPY', ['sysctl', '-n', 'net.ipv4.neigh.lo.base_reachable_time_ms'])).strip() == '41000'
    lookup = ['nft', 'get', 'element', 'inet', 'nvyr_filter', 'ipv4_address_group_SVRF_INHERIT', '{', '192.0.2.71', '}']
    cmd(service_vrf.command('COPY', lookup))
    config.delete('delete service-vrf name COPY')
    config.commit()
    cmd(lookup)


def test_ethernet_and_vlan_placement(config, request):
    port = spare_ethernet(request)
    with interface_test(config, request, {'ethernet': [port]}, ethernet=port, reserve_vrfs=False):
        name = port + '.3971'
        ready = Path('/run/nvyr-naming/ready') / f'{socket.if_nametoindex(port)}.json'
        assert ready.is_file()
        config.set('set service-vrf name EDGE description Placement')
        config.set(f'set interfaces ethernet {port} vif 3971 address 198.19.243.1/30')
        config.set(f'set interfaces ethernet {port} vif 3971 service-vrf EDGE')
        config.commit()
        assert port in cmd(['ip', '-o', 'link', 'show', 'dev', port])
        assert '198.19.243.1/30' in cmd(service_vrf.command('EDGE', ['ip', '-o', '-4', 'addr', 'show', 'dev', name]))
        config.delete(f'delete interfaces ethernet {port} vif 3971 service-vrf')
        config.set(f'set interfaces ethernet {port} service-vrf EDGE')
        config.commit()
        assert port in cmd(service_vrf.command('EDGE', ['ip', '-o', 'link', 'show', 'dev', port]))
        assert '198.19.243.1/30' in cmd(service_vrf.command('EDGE', ['ip', '-o', '-4', 'addr', 'show', 'dev', name]))
        wait_for(ready.exists, lambda exists: not exists, description=f'{port} leaving the default naming inventory',
                 timeout=70)
        config.delete(f'delete interfaces ethernet {port} service-vrf')
        config.delete('delete service-vrf name EDGE')
        config.commit()
        assert (Path('/run/nvyr-naming/ready') / f'{socket.if_nametoindex(port)}.json').is_file()
        assert '198.19.243.1/30' in cmd(['ip', '-o', '-4', 'addr', 'show', 'dev', name])
