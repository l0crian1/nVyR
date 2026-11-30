"""Fixed-peer IP and MPLS forwarding across an independent transit router."""

from contextlib import ExitStack
import json
from types import SimpleNamespace
from uuid import uuid4

import pytest

from functionaltests.native_network import managed_links
from nvyr.config_scripts import interface_tunnel, protocols_mpls
from nvyr.errors import ValidationError
from nvyr.helpers import interfaces, ip_tunnel
from nvyr.helpers.process import cmd
from nvyr.netlink_daemon import dispatch
from nvyr.op_scripts import tunnel


def configure_tunnel(profile):
    tree = {'interfaces': {'tunnel': {'tun1': profile}}, 'vrf': {'name': {'WAN': {}}}}
    context = SimpleNamespace(effective=tree, recovery=False)
    config = interface_tunnel.get_config(context)
    interface_tunnel.verify(config, context)
    interface_tunnel.apply(interface_tunnel.generate(config, context), context)


def transit_links(core, peer, ipv6):
    transit = ['ip', '-n', core]
    far = ['ip', '-n', peer]
    cmd(['ip', 'link', 'add', 'WAN', 'type', 'vrf', 'table', '101'])
    cmd(['ip', 'link', 'set', 'WAN', 'up'])
    for endpoint, port, name in [(['ip'], 'left', 'upl'), (far, 'right', 'wan')]:
        cmd([*endpoint, 'link', 'add', name, 'type', 'veth', 'peer', 'name', port, 'netns', core])
        cmd([*endpoint, 'link', 'set', name, 'up'])
        cmd([*transit, 'link', 'set', port, 'up'])
    cmd(['ip', 'link', 'set', 'upl', 'master', 'WAN'])
    if ipv6:
        left, left_gw = '2001:db8:1::1', '2001:db8:1::2'
        right, right_gw = '2001:db8:2::1', '2001:db8:2::2'
        prefix, flags = '/64', ['nodad']
        forwarding = 'net.ipv6.conf.all.forwarding=1'
    else:
        left, left_gw = '192.0.2.1', '192.0.2.2'
        right, right_gw = '198.51.100.1', '198.51.100.2'
        prefix, flags = '/30', []
        forwarding = 'net.ipv4.ip_forward=1'

    cmd(['ip', 'netns', 'exec', core, 'sysctl', '-qw', forwarding])
    for endpoint, port, address in [(['ip'], 'upl', left), (transit, 'left', left_gw),
                                    (far, 'wan', right), (transit, 'right', right_gw)]:
        cmd([*endpoint, 'addr', 'add', address + prefix, 'dev', port, *flags])
    cmd(['ip', 'route', 'add', right, 'via', left_gw, 'dev', 'upl', 'table', '101'])
    cmd(['ip', 'route', 'add', 'unreachable', right])
    cmd([*far, 'route', 'add', left, 'via', right_gw])
    return left, right


def ping_both(peer, left, right):
    cmd(['ping', '-n', '-c', '2', '-w', '4', '-I', left, right])
    cmd(['ip', 'netns', 'exec', peer, 'ping', '-n', '-c', '2', '-w', '4', '-I', right, left])


def labeled_traffic(manager, core, peer):
    far = ['ip', '-n', peer]
    assert cmd(['ip', 'netns', 'exec', core, 'sysctl', '-n', 'net.mpls.platform_labels']).strip() == '0'
    settings = protocols_mpls.generate({'interface': ['tun1'], 'default-ttl': '255'}, None)
    manager.replace_mpls(settings['kernel'])
    cmd(['ip', 'netns', 'exec', peer, 'sysctl', '-qw', 'net.mpls.platform_labels=20000', 'net.mpls.conf.tun2.input=1'])
    for endpoint, local, remote, outbound, inbound, dev in [
        (['ip'], '203.0.113.1', '203.0.113.2', '16002', '16001', 'tun1'),
        (far, '203.0.113.2', '203.0.113.1', '16001', '16002', 'tun2'),
    ]:
        cmd([*endpoint, 'link', 'set', 'lo', 'up'])
        cmd([*endpoint, 'addr', 'add', local + '/32', 'dev', 'lo'])
        cmd([*endpoint, 'route', 'add', remote + '/32', 'encap', 'mpls', outbound, 'dev', dev, 'src', local])
        cmd([*endpoint, '-f', 'mpls', 'route', 'add', inbound, 'dev', 'lo'])

    # Count the outer IPv4 protocol and the top 20-bit label on the transit hop.
    nft = ['ip', 'netns', 'exec', core, 'nft']
    cmd([*nft, 'add', 'table', 'ip', 'observe'])
    cmd([*nft, 'add', 'chain', 'ip', 'observe', 'forward', '{ type filter hook forward priority 0; }'])
    for ingress, label in [('left', '16002'), ('right', '16001')]:
        cmd([*nft, 'add', 'rule', 'ip', 'observe', 'forward', 'iifname', ingress, 'ip', 'protocol', '137',
             '@th,0,20', label, 'counter'])

    ping_both(peer, '203.0.113.1', '203.0.113.2')
    listing = json.loads(cmd([*nft, '-j', 'list', 'chain', 'ip', 'observe', 'forward']))
    counters = [expr['counter']['packets'] for row in listing['nftables'] if 'rule' in row
                for expr in row['rule']['expr'] if 'counter' in expr]
    assert len(counters) == 2 and min(counters) >= 4, counters


@pytest.mark.parametrize('kind,mode', [
    ('ipip', 'ipip'), ('ipip', 'mplsip'), ('ipip', 'any'), ('sit', 'ip6ip'),
    ('ip6tnl', 'ipip6'), ('ip6tnl', 'ip6ip6'), ('ip6tnl', 'any'),
])
def test_payload_forwarding(kind, mode, tmp_path, monkeypatch):
    suffix = uuid4().hex[:8]
    local, core, peer = [f'tnl-{node}-{suffix}' for node in ('local', 'core', 'peer')]
    with ExitStack() as stack:
        for name in (local, core, peer):
            cmd(['ip', 'netns', 'add', name])
            stack.callback(cmd, ['ip', 'netns', 'del', name])
        manager = stack.enter_context(managed_links(local, tmp_path))
        monkeypatch.setattr(interfaces.manager, 'request',
                            lambda operation, **kw: dispatch(manager, dict(version=1, operation=operation, **kw)))

        left, right = transit_links(core, peer, kind == 'ip6tnl')
        far = ['ip', '-n', peer]
        cmd([*far, 'link', 'add', 'tun2', 'type', kind, 'mode', mode, 'local', right, 'remote', left])
        cmd([*far, 'link', 'set', 'tun2', 'up'])
        profile = {'encapsulation': {kind: True if kind == 'sit' else {'mode': mode}},
                   'source-address': left, 'remote-address': right, 'source-vrf': 'WAN'}
        ipv4 = mode in ('ipip', 'ipip6', 'any')
        ipv6 = mode in ('ip6ip', 'ip6ip6') or (kind, mode) == ('ip6tnl', 'any')
        profile['address'] = []
        if ipv4:
            profile['address'].append('10.0.0.1/30')
            cmd([*far, 'addr', 'add', '10.0.0.2/30', 'dev', 'tun2'])
        if ipv6:
            profile['ipv6'] = {'duplicate-address-detection': {'disable': True}}
            profile['address'].append('2001:db8:3::1/64')
            cmd([*far, 'addr', 'add', '2001:db8:3::2/64', 'dev', 'tun2', 'nodad'])

        configure_tunnel(profile)
        if ipv4:
            ping_both(peer, '10.0.0.1', '10.0.0.2')
        if ipv6:
            ping_both(peer, '2001:db8:3::1', '2001:db8:3::2')
        if kind == 'ipip' and mode in ('mplsip', 'any'):
            labeled_traffic(manager, core, peer)

        initial, = json.loads(tunnel.show(interface='tun1', raw=True))
        assert ip_tunnel.observed(kind, initial['linkinfo']['info_data']) == ip_tunnel.settings(profile)
        del profile['source-vrf']
        profile['firewall-mark'] = '0x23'
        if kind == 'ip6tnl':
            profile['outer'] = {'ipv6': {'traffic-class': 'inherit', 'flow-label': '42', 'hop-limit': '48',
                                         'encapsulation-limit': 'none', 'allow-local-remote': {}}}
            profile['encapsulation'][kind]['mode'] = 'ipip6' if mode == 'any' else 'any'
        else:
            profile['outer'] = {'ipv4': {'tos': 'inherit', 'disable-path-mtu-discovery': {}}}
        configure_tunnel(profile)
        changed, = json.loads(tunnel.show(interface='tun1', raw=True))
        assert initial['ifindex'] == changed['ifindex']
        assert ip_tunnel.observed(kind, changed['linkinfo']['info_data']) == ip_tunnel.settings(profile)
        if kind == 'ipip':
            next_mode = 'mplsip' if mode == 'any' else 'any'
            profile['encapsulation'][kind]['mode'] = next_mode
            with pytest.raises(ValidationError, match='IPIP mode cannot change in place'):
                configure_tunnel(profile)
            manager.replace('tunnel', {})
            configure_tunnel(profile)
            recreated, = json.loads(tunnel.show(interface='tun1', raw=True))
            assert recreated['linkinfo']['info_data']['proto'] == next_mode
        manager.replace('tunnel', {})
        assert manager.kernel.device('tun1') is None
