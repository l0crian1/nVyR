"""BFD session identity, native configuration ownership, and operational syntax."""

from types import SimpleNamespace

import pytest

from nvyr.config_scripts import protocols_bfd
from nvyr.errors import ValidationError
from nvyr.helpers import frr_bfd, frr_reload, vtysh


def test_profile_and_peer_commit(controller, engine, session, monkeypatch):
    calls = []
    monkeypatch.setattr(frr_reload, 'manager', SimpleNamespace(apply=lambda *args, **kw: calls.append(args)))
    for tail in ('profile FAST transmit-interval 100', 'profile FAST receive-interval 125',
                 'peer spine remote-address 192.0.2.9', 'peer spine profile FAST',
                 'peer spine local-address 192.0.2.1', 'peer spine multihop', 'peer spine minimum-ttl 248'):
        controller.execute('set protocols bfd ' + tail, session)
    result = engine.commit(session)
    assert result['results']['bfd']['success'], result
    desired = calls[0][1]
    before = 'hostname router\nbfd\n profile foreign\n exit\nexit\nend\n'
    target = frr_bfd.adapter.replace(before, desired)
    assert '  transmit-interval 100' in target and '  receive-interval 125' in target
    assert ' peer 192.0.2.9 multihop local-address 192.0.2.1\n  minimum-ttl 248\n  profile FAST' in target
    assert frr_bfd.adapter.select(target, desired) == desired
    assert frr_bfd.adapter.replace(target, dict.fromkeys(desired, [])) == before


@pytest.mark.parametrize('peers,reason', [
    ({'a': {}}, 'remote-address'),
    ({'a': {'remote-address': '2001:db8::1', 'local-address': '192.0.2.1'}}, 'same address family'),
    ({'a': {'remote-address': 'fe80::1'}}, 'require an interface'),
    ({'a': {'remote-address': '192.0.2.1', 'multihop': {}}}, 'requires local-address'),
    ({'a': {'remote-address': '192.0.2.1'}, 'b': {'remote-address': '192.0.2.1',
                                                   'local-address': '192.0.2.2'}}, 'same BFD session'),
    ({'a': {'remote-address': '192.0.2.1', 'local-address': '192.0.2.2',
            'multihop': {}, 'profile': 'ECHO'}}, 'single-hop'),
])
def test_invalid_peer(peers, reason):
    with pytest.raises(ValidationError, match=reason):
        protocols_bfd.verify({'profiles': {'ECHO': {'echo': {}}}, 'peers': {'default': peers},
                              'interfaces': {}}, None)


def test_distinct_scopes_for_link_local_peers():
    peers = {name: {'remote-address': 'fe80::1', 'interface': name} for name in ('eth1', 'eth2')}
    protocols_bfd.verify({'profiles': {}, 'peers': {'default': peers}, 'interfaces': {}}, None)


@pytest.mark.parametrize('line', [
    'show bfd peers brief', 'show bfd vrf RED peers counters', 'show bfd static route',
    'show bfd peer fe80::1 interface eth1 counters',
    'clear bfd vrf RED peer 192.0.2.2 local-address 192.0.2.1 multihop counters',
])
def test_op_mode(line):
    assert list(vtysh.command_words(line, 'bfd.nvyr.op', line.split()[0])) == line.split()


@pytest.mark.parametrize('identifier,algorithm,secret,valid', [
    ('255', 'sha-1', 'x' * 20, True),
    ('1', 'hmac-sha-1', 'shared-key', True),
    ('256', 'sha-1', 'shared-key', False),
    ('1', 'sha-1', 'x' * 21, False),
    ('1', 'hmac-sha-256', 'shared-key', False),
])
def test_keychain_validation(identifier, algorithm, secret, valid):
    chains = {'AUTH': {'key': {identifier: {'algorithm': algorithm, 'secret': secret}}}}
    if valid:
        protocols_bfd.verify_authentication('AUTH', chains, 'BFD profile')
    else:
        with pytest.raises(ValidationError):
            protocols_bfd.verify_authentication('AUTH', chains, 'BFD profile')
