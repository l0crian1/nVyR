"""Geneve configuration, ownership and operational dispatch."""

import pytest

from nvyr.config_session import CommitError
from nvyr.errors import ValidationError
from nvyr.helpers import geneve


@pytest.mark.parametrize('extra,message', [
    ({'remote-address': '224.0.0.1'}, 'unicast'),
    ({'remote-address': 'fe80::2'}, 'unicast'),
    ({'source-port': {'minimum': '41000'}}, 'minimum and maximum'),
    ({'source-port': {'minimum': '9', 'maximum': '9'}}, 'below maximum'),
    ({'flow-label': '7'}, 'IPv6 remote'),
    ({'checksum': {'ipv6-zero-transmit': {}}}, 'IPv6 remote'),
    ({'remote-address': '2001:db8::2', 'dont-fragment': 'set'}, 'IPv4 remote'),
    ({'tos': '1'}, 'inherit'),
])
def test_preflight(extra, message):
    with pytest.raises(ValidationError, match=message):
        geneve.settings('geneve0', {'remote-address': '192.0.2.2', 'vni': '0', **extra})


@pytest.mark.parametrize('checksum,reason', [
    ({}, None),
    ({'ipv6-zero-receive': {}}, 'IPv6 remote-address with zero-checksum options'),
    ({'ipv6-zero-transmit': {}}, 'IPv6 remote-address with zero-checksum options'),
])
def test_ipv6_peer_edit_preserves_checksum_policy(checksum, reason):
    profile = {'remote-address': '2001:db8::1', 'vni': '9', 'checksum': checksum}
    old = geneve.settings('geneve0', profile)
    assert geneve.immutable_change(old, dict(old, REMOTE6='2001:db8::2')) == reason


def test_inherit_to_numeric_ttl():
    assert geneve.changes({'TTL': 0, 'TTL_INHERIT': 1}, {'TTL': 0}) == {'TTL': 0}


def test_required_selector_and_conflicting_tunnels(local_session):
    local_session.set('set interfaces geneve geneve0 vni 42')
    with pytest.raises(CommitError, match='requires vni and remote-address'):
        local_session.commit()
    local_session.set('set interfaces geneve geneve0 remote-address 192.0.2.2')
    local_session.set('set interfaces geneve geneve1 vni 42 remote-address 192.0.2.2')
    with pytest.raises(CommitError, match='already belong'):
        local_session.commit()
    local_session.set('set interfaces geneve geneve1 remote-address 192.0.2.3')
    local_session.commit()


@pytest.mark.parametrize('suffix,args', [('', []), (' geneve7', ['--interface', 'geneve7'])])
def test_operational_dispatch(controller, monkeypatch, suffix, args):
    calls = []
    monkeypatch.setattr('nvyr.controller.cmd', lambda argv, **kwargs: calls.append(argv) or '')
    controller.execute('show interfaces geneve' + suffix)
    assert calls == [['geneve.nvyr.op', 'show', *args]]


def test_ipv6_receive_policy_is_shared_per_udp_port(local_session):
    local_session.set('set interfaces geneve geneve0 remote-address 2001:db8::1 vni 1 checksum ipv6-zero-receive')
    local_session.set('set interfaces geneve geneve1 remote-address 2001:db8::2 vni 1')
    with pytest.raises(CommitError, match='agree on checksum'):
        local_session.commit()
    local_session.set('set interfaces geneve geneve1 destination-port 6082')
    local_session.commit()
