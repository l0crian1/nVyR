"""GRE interface schema, ownership, header options and verification."""

import pytest

from nvyr.config_scripts import interface_tunnel
from nvyr.errors import ValidationError
from nvyr.helpers import interfaces
from nvyr.config_session import CommitError


@pytest.mark.parametrize('settings,message', [
    ({'encapsulation': {}}, 'select one'),
    ({'encapsulation': {'gre': {}, 'gretap': {}}}, 'select one'),
    ({'remote-address': ''}, 'remote-address is required'),
    ({'remote-address': '::1'}, 'IPv4'),
    ({'source-address': '224.1.2.3'}, 'unicast'),
    ({'source-interface': 'dum0', 'source-vrf': 'WAN'}, 'choose source-interface'),
    ({'source-interface': 'tun1'}, 'different configured'),
    ({'source-vrf': 'MISSING'}, 'not configured'),
    ({'outer': {'ipv6': {'hop-limit': '4'}}}, 'outer ipv4'),
    ({'outer': {'ipv4': {'ttl': '64', 'disable-path-mtu-discovery': {}}}}, 'fixed TTL'),
    ({'outer': {'ipv4': {'ignore-df': {}}}}, 'ignore-df'),
    ({'encapsulation': {'sit': True}, 'outer': {'ipv4': {'ignore-df': {}, 'disable-path-mtu-discovery': {}}}},
     'ignore-df requires GRE'),
    ({'encapsulation': {'gre': {'key': '0', 'output': {'key': '1'}}}}, 'shared key'),
])
def test_verify(settings, message):
    profile = {'encapsulation': {'gre': {}}, 'remote-address': '192.0.2.2'} | settings
    with pytest.raises(ValidationError, match=message):
        interface_tunnel.verify_profile('tun1', profile, {'inventory': {'tun1', 'dum0'}, 'vrfs': {'WAN'},
                                                         'bridge_members': set(), 'bond_members': set()})


def test_schema_and_commit(local_session, monkeypatch):
    applied = {}
    monkeypatch.setattr(interfaces.manager, 'replace', lambda owner, links, **kwargs: applied.update(links))
    local_session.set('set interfaces dummy dum0')
    local_session.set('set interfaces tunnel tun0 encapsulation ip6gre input key 0.0.0.42 checksum')
    local_session.set('set interfaces tunnel tun0 encapsulation ip6gre output key 0 sequence')
    local_session.set('set interfaces tunnel tun0 remote-address 2001:db8::2 source-interface dum0')
    local_session.set('set interfaces tunnel tun0 outer ipv6 traffic-class inherit flow-label 99')
    local_session.commit()

    attrs = applied['tun0']['attributes']['tunnel']
    assert applied['tun0']['kind'] == 'ip6gre'
    assert (attrs['ikey'], attrs['okey']) == ('0.0.0.42', '0.0.0.0')
    assert attrs['icsum'] and attrs['oseq']
    assert (attrs['tclass'], attrs['flowlabel'], attrs['dev']) == ('inherit', 99, 'dum0')


@pytest.mark.parametrize('command,remote,kind,mode', [
    ('ipip', '192.0.2.2', 'ipip', 'ipip'),
    ('ipip mode mplsip', '192.0.2.2', 'ipip', 'mplsip'),
    ('ipip mode any', '192.0.2.2', 'ipip', 'any'),
    ('sit', '192.0.2.2', 'sit', 'ip6ip'),
    ('ip6tnl', '2001:db8::2', 'ip6tnl', 'any'),
    ('ip6tnl mode ipip6', '2001:db8::2', 'ip6tnl', 'ipip6'),
    ('ip6tnl mode ip6ip6', '2001:db8::2', 'ip6tnl', 'ip6ip6'),
])
def test_payload_mode_commit(local_session, monkeypatch, command, remote, kind, mode):
    applied = {}
    monkeypatch.setattr(interfaces.manager, 'replace', lambda owner, links, **kwargs: applied.update(links))
    local_session.set(f'set interfaces tunnel tun1 encapsulation {command}')
    local_session.set(f'set interfaces tunnel tun1 remote-address {remote}')
    local_session.commit()

    assert applied['tun1']['kind'] == kind
    assert applied['tun1']['attributes']['tunnel']['mode'] == mode


@pytest.mark.parametrize('suffix,arguments', [('', []), (' tun11', ['--interface', 'tun11'])])
def test_dispatch(controller, monkeypatch, suffix, arguments):
    calls = []
    monkeypatch.setattr('nvyr.controller.cmd', lambda argv, **kwargs: calls.append(argv) or '')
    controller.execute('show interfaces tunnel' + suffix)
    assert calls == [['tunnel.nvyr.op', 'show', *arguments]]


def test_unkeyed_gre_and_later_bridge_membership(local_session):
    local_session.set('set interfaces tunnel tun0 encapsulation gre')
    local_session.set('set interfaces tunnel tun0 remote-address 192.0.2.2')
    local_session.commit()

    local_session.set('set interfaces bridge br0 member interface tun0')
    with pytest.raises(CommitError, match='use GRETAP'):
        local_session.commit()


def test_underlay_owner_runs_before_tunnel_and_ports_after(local_session):
    local_session.set('set interfaces vxlan vxlan1 vni 100')
    local_session.set('set interfaces tunnel tun1 encapsulation gretap')
    local_session.set('set interfaces tunnel tun1 source-interface vxlan1 remote-address 192.0.2.2')
    local_session.set('set interfaces bridge br1 member interface tun1')
    result = local_session.commit()['results']
    order = list(result)
    assert order.index('vxlan') < order.index('tunnel') < order.index('bridge-ports')
