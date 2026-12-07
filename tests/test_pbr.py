"""Configuration paths, verification and FRR readback for policy routing."""

from types import SimpleNamespace

import pytest

from nvyr.config_scripts import policy_pbr
from nvyr.errors import ValidationError
from nvyr.helpers import frr_pbr, frr_reload, vtysh


def test_commit_and_shared_interface(controller, engine, session, monkeypatch):
    calls = {}
    monkeypatch.setattr(frr_reload, 'manager', SimpleNamespace(
        apply=lambda owner, desired, *args, **kwargs: calls.update({owner: desired})))
    for command in (
        'set policy next-hop-group WAN member 1 address 192.0.2.1 interface eth2 onlink weight 2',
        'set policy pbr CLIENTS interface eth1',
        'set policy pbr CLIENTS rule 10 match source-address 198.51.100.0/24 protocol tcp packet-mark 20',
        'set policy pbr CLIENTS rule 10 set next-hop-group WAN',
        'set policy pbr CLIENTS rule 20 disable',
    ):
        controller.execute(command, session)
    result = engine.commit(session)
    assert result['results']['pbr']['success'], result

    desired = calls['pbr']
    assert set(desired) == {'nexthop-group WAN', 'pbr-map CLIENTS seq 10', 'interface eth1'}
    assert ' nexthop 192.0.2.1 eth2 onlink weight 2' in desired['nexthop-group WAN'][0]
    assert desired['pbr-map CLIENTS seq 10'][0].splitlines()[1:-1] == [
        ' match ip-protocol tcp', ' match mark 20', ' match src-ip 198.51.100.0/24', ' set nexthop-group WAN']

    before = 'interface eth1\n ip ospf cost 15\nexit\nend\n'
    running = frr_pbr.adapter.replace(before, desired)
    assert frr_pbr.adapter.select(running, desired) == desired
    removed = frr_pbr.adapter.replace(running, dict.fromkeys(desired, []))
    assert ' ip ospf cost 15\n' in removed
    assert 'pbr-' not in removed and 'nexthop' not in removed


@pytest.mark.parametrize('rule,reason', [
    ({'set': {}}, 'exactly one'),
    ({'set': {'vrf': 'default', 'blackhole': {}}}, 'exactly one'),
    ({'set': {'vrf': 'missing'}}, 'not configured'),
    ({'set': {'next-hop-group': 'missing'}}, 'not configured'),
    ({'match': {'protocol': 'ip'}, 'set': {'blackhole': {}}}, 'protocol zero'),
    ({'match': {'source-address': '::/0', 'destination-address': '0.0.0.0/0'},
      'set': {'blackhole': {}}}, 'address families'),
    ({'set': {'next-hop': {'fe80::1': {}}}}, 'requires an interface'),
])
def test_invalid_rule(rule, reason):
    with pytest.raises(ValidationError, match=reason):
        policy_pbr.verify_rule(rule, {}, {}, 'rule 10')


def test_multiple_attachments_and_duplicate_member():
    policies = {'A': {'interface': ['eth1', 'eth2']}, 'B': {'interface': ['eth2']}}
    with pytest.raises(ValidationError, match='already attached'):
        policy_pbr.verify({'policies': policies, 'groups': {}, 'vrfs': {}}, None)
    with pytest.raises(ValidationError, match='duplicate next hop'):
        policy_pbr.verify_groups({'WAN': {'member': {'1': {'address': '2001:db8::1'},
                                                     '2': {'address': '2001:db8:0::1', 'weight': '2'}}}}, {})


@pytest.mark.parametrize('command', [
    'show pbr', 'show pbr interface eth1 json', 'show pbr map detail json',
    'show pbr map CLIENTS detail json', 'show pbr nexthop-groups WAN json',
])
def test_opmode(command):
    assert vtysh.command_words(command, 'pbr.nvyr.op', 'show') == tuple(command.split())
