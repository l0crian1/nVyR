"""Exercise BFD-triggered failover while ordinary IP forwarding remains available."""

from contextlib import ExitStack
from hashlib import sha1
from pathlib import Path
import shutil
import uuid

from functionaltests.mpls_peer import processes
from nvyr.config_scripts import protocols_bfd, protocols_bgp
from nvyr.helpers import frr_bfd, frr_bgp, frr_static
from nvyr.helpers.process import cmd, rc_cmd
from smoketests.support import wait_for


def test_static_dual_stack_failover():
    prefix = 'bf' + uuid.uuid4().hex[:8]
    left, right = prefix + 'a', prefix + 'b'
    paths = [('primary', '198.18.11.', '2001:db8:11::'), ('backup', '198.18.12.', '2001:db8:12::')]
    destinations = ['198.18.13.1/32', '2001:db8:13::1/128']
    with ExitStack() as cleanup:
        for node in (left, right):
            cmd(['ip', 'netns', 'add', node])
            cleanup.callback(cmd, ['ip', 'netns', 'del', node])
            cmd(['ip', '-n', node, 'link', 'set', 'lo', 'up'])
        for device, v4, v6 in paths:
            cmd(['ip', '-n', left, 'link', 'add', device, 'type', 'veth', 'peer', 'name', device, 'netns', right])
            for index, node in enumerate((left, right), 1):
                cmd(['ip', '-n', node, 'link', 'set', device, 'up'])
                cmd(['ip', '-n', node, 'address', 'add', f'{v4}{index}/30', 'dev', device])
                cmd(['ip', '-n', node, 'address', 'add', f'{v6}{index}/64', 'dev', device, 'nodad'])
        for dest in destinations:
            cmd(['ip', '-n', right, 'addr', 'add', dest, 'dev', 'lo'])

        advertised = '198.18.14.1/32'
        cmd(['ip', '-n', right, 'addr', 'add', advertised, 'dev', 'lo'])
        profiles = {'TEST': {'transmit-interval': '100', 'receive-interval': '100',
                             'authentication': {'key-chain': 'BFD-TEST', 'meticulous': {}}}}
        peers = {name: {'remote-address': address, 'interface': 'primary', 'profile': 'TEST'}
                 for name, address in [('peer4', '198.18.11.1'), ('peer6', '2001:db8:11::1')]}
        for node in (left, right):
            settings = {'profiles': profiles, 'peers': {'default': peers if node == right else {}}}
            keychain = ('key chain BFD-TEST\n key 1\n  key-string bfd-test-key-20bytes\n'
                        '  cryptographic-algorithm sha-1\n exit\nexit\n')
            native = frr_bfd.adapter.replace('', protocols_bfd.generate(settings, None))
            routes = []
            if node == left:
                for dest, gateway, alternate in zip(destinations, ('198.18.11.2', '2001:db8:11::2'),
                                                    ('198.18.12.2', '2001:db8:12::2')):
                    base = frr_static.route_prefix('ipv6' if ':' in dest else 'ip', dest, None)
                    primary = {'interface': 'primary', 'bfd': {'profile': 'TEST'}}
                    routes.append(base + ' ' + frr_static.route_path('next-hop', gateway, primary, 'default'))
                    routes.append(base + ' ' + frr_static.route_path('next-hop', alternate, {'distance': '150'}, 'default'))
            native = frr_static.adapter.replace(native, {'default': routes})
            remote = '198.18.11.2' if node == left else '198.18.11.1'
            peer = {'remote-as': '65001', 'update-source': 'primary', 'timers': {'connect': '1'},
                    'bfd': {'profile': 'TEST', 'strict': {}}, 'address-family': {'ipv4-unicast': {}}}
            bgp = {'local-as': '65001', 'parameters': {'router-id': '192.0.2.1' if node == left else '192.0.2.2'},
                   'neighbor': {remote: peer}}
            if node == right:
                bgp['address-family'] = {'ipv4-unicast': {'network': {advertised: {}}}}
            native = frr_bgp.adapter.replace(native, protocols_bgp.generate({'instances': {'default': bgp}}, None))
            directory = Path('/run/frr') / node
            cleanup.callback(shutil.rmtree, directory, ignore_errors=True)
            # nVyR commits policy keychains before BFD resolves their references.
            cleanup.enter_context(processes(directory, node, keychain, daemons=('mgmtd', 'zebra', 'bfdd', 'staticd', 'bgpd')))
            routing = directory / 'bfd.conf'
            routing.write_text(native)
            cmd(['vtysh', '--vty_socket', str(directory), '-f', str(routing)])

        def check(device):
            for dest in destinations:
                family = '-6' if ':' in dest else '-4'
                wait_for(lambda: cmd(['ip', '-n', left, family, 'route', 'show', dest]),
                         lambda route: f'dev {device} ' in route + ' ', timeout=30,
                         description=f'{dest} installed through {device}')
                wait_for(lambda: rc_cmd(['ip', 'netns', 'exec', left, 'ping', family,
                                         '-c', '1', '-W', '1', dest.split('/')[0]])[0],
                         lambda status: status == 0, timeout=10, description=f'{dest} forwards through {device}')

        def check_bgp(present):
            wait_for(lambda: cmd(['ip', '-n', left, 'route', 'show', advertised, 'proto', 'bgp']),
                     lambda result: bool(result.strip()) == present, timeout=30,
                     description=f'BGP prefix {advertised} present={present}')

        check('primary')
        check_bgp(True)
        # Require an authenticated control packet on the wire as well as successful negotiation.
        packet = cmd(['ip', 'netns', 'exec', right, 'timeout', '5', 'tcpdump', '-xni', 'primary', '-c', '1',
                      'ip and udp dst port 3784 and udp[9] & 4 != 0 and udp[32] = 5'])
        ipv4 = bytes.fromhex(' '.join(line.split(':', 1)[1] for line in packet.splitlines()
                                     if line.lstrip().startswith('0x')))
        udp_offset = (ipv4[0] & 15) * 4
        payload = ipv4[udp_offset + 8:]
        control = payload[:payload[3]]
        # RFC 5880 signs the control packet with the padded key in the 20-byte digest field.
        assert len(control) == 52
        assert sha1(control[:-20] + b'bfd-test-key-20bytes'.ljust(20, b'\0')).digest() == control[-20:]
        nft = ['ip', 'netns', 'exec', right, 'nft']
        cmd([*nft, 'add', 'table', 'inet', 'bfdtest'])
        cmd([*nft, 'add', 'chain', 'inet', 'bfdtest', 'rx', '{ type filter hook input priority 0; }'])
        cmd([*nft, 'add', 'rule', 'inet', 'bfdtest', 'rx', 'udp', 'dport', '3784', 'drop'])
        check('backup')
        check_bgp(False)
        cmd([*nft, 'delete', 'table', 'inet', 'bfdtest'])
        check('primary')
        check_bgp(True)
        def change_key(node, command):
            cmd(['vtysh', '--vty_socket', str(Path('/run/frr') / node), '-c', 'configure terminal',
                 '-c', 'key chain BFD-TEST', '-c', 'key 1', '-c', command])

        change_key(right, 'key-string mismatched-key')
        check('backup')
        check_bgp(False)
        change_key(right, 'key-string bfd-test-key-20bytes')
        check('primary')
        check_bgp(True)

        # Expiry must withdraw routes. Removing the lifetime makes the same key usable again.
        for lifetime in ('send-lifetime', 'accept-lifetime'):
            for node in (left, right):
                change_key(node, f'{lifetime} 00:00:00 1 Jan 2000 00:00:00 2 Jan 2000')
            check('backup')
            check_bgp(False)
            for node in (left, right):
                change_key(node, 'no ' + lifetime)
            check('primary')
            check_bgp(True)

        # Removing one client must leave the BFD-monitored static route usable.
        cmd(['vtysh', '--vty_socket', str(Path('/run/frr') / left), '-c', 'configure terminal',
             '-c', 'router bgp 65001', '-c', 'no neighbor 198.18.11.2 bfd'])
        check('primary')
