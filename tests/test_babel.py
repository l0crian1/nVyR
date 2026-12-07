"""Babel candidate validation, FRR ownership, and native operational paths."""

from types import SimpleNamespace

import pytest

from nvyr.config_scripts import protocols_babel
from nvyr.errors import ValidationError
from nvyr.helpers import frr_babel, frr_reload, vtysh


def test_babel_commit(controller, engine, session, monkeypatch):
    calls = []
    monkeypatch.setattr(frr_reload, 'manager', SimpleNamespace(apply=lambda *args, **kw: calls.append(args)))
    for tail in ('interface dum1', 'interface dum2 type wired receive-cost 110',
                 'interface dum2 split-horizon disable', 'interface dum2 rtt timestamps',
                 'options diversity factor 128', 'options resend-delay 400',
                 'redistribute ipv4 static', 'redistribute ipv6 ospfv3'):
        controller.execute('set protocols babel ' + tail, session)
    result = engine.commit(session)
    assert result['results']['babel']['success'], result
    assert len(calls) == 1
    desired = calls[0][1]
    assert set(desired) == {'router babel', 'interface dum2'}
    assert set(desired['router babel'][0].splitlines()[1:-1]) == {
        ' network dum1', ' network dum2', ' babel diversity', ' babel diversity-factor 128',
        ' babel resend-delay 400', ' redistribute ipv4 static', ' redistribute ipv6 ospf6'}
    assert desired['interface dum2'][0].splitlines()[1:-1] == [
        ' babel wired', ' babel enable-timestamps', ' babel rxcost 110', ' no babel split-horizon']


@pytest.mark.parametrize('settings,interface,reason', [
    ({}, {'vrf': 'BLUE'}, 'default VRF'),
    ({}, {'ipv6': {'no-default-link-local': {}}}, 'link-local'),
    ({'rtt': {'minimum': '30', 'maximum': '15'}}, {}, 'minimum RTT'),
    ({'distribute-list': {'ipv6': {'out': {'prefix-list': 'V4ONLY'}}}}, {}, 'ipv6 prefix-list'),
])
def test_verify_interface(settings, interface, reason):
    with pytest.raises(ValidationError, match=reason):
        protocols_babel.verify({'babel': {'interface': {'eth1': settings}}, 'interfaces': {'eth1': interface},
                                'policy': {'prefix-list': {'ipv4': {'V4ONLY': {}}}}}, None)


def test_filters_and_removal():
    babel = {'interface': {'eth1': {'distribute-list': {'ipv4': {'in': {'access-list': 'A'}}}}},
             'distribute-list': {'ipv6': {'out': {'prefix-list': 'B'}}}}
    desired = protocols_babel.generate({'babel': babel}, None)
    assert ' distribute-list A in eth1\n' in desired['router babel'][0]
    assert ' ipv6 distribute-list prefix B out\n' in desired['router babel'][0]
    assert protocols_babel.generate({'babel': None}, None) == {}
    running = 'interface eth1\n ip ospf cost 5\n babel wired\nexit\n' + desired['router babel'][0] + '\nend\n'
    clean = frr_babel.adapter.replace(running, {'interface eth1': [], 'router babel': []})
    assert ' ip ospf cost 5' in clean
    assert 'babel' not in clean


def test_other_protocols_can_redistribute_babel(controller, engine, session, monkeypatch):
    calls = {}
    monkeypatch.setattr(frr_reload, 'manager', SimpleNamespace(
        apply=lambda owner, desired, *args, **kw: calls.update({owner: desired})))
    for command in (
        'bgp local-as 65001',
        'bgp address-family ipv4-unicast redistribute babel metric 10',
        'bgp address-family ipv6-unicast redistribute babel metric 20',
        'ospf redistribute babel metric 30',
        'ospfv3 redistribute babel metric 40',
        'isis net 49.0001.0000.0000.0001.00',
        'isis address-family ipv4-unicast level level-1 redistribute babel metric 50',
        'isis address-family ipv6-unicast level level-2 redistribute babel metric 60',
        'rip redistribute babel metric 2',
        'ripng redistribute babel metric 3',
    ):
        controller.execute('set protocols ' + command, session)
    result = engine.commit(session)
    assert all(unit['success'] for unit in result['results'].values()), result
    for owner, commands in {
        'bgp': ('redistribute babel metric 10', 'redistribute babel metric 20'),
        'ospf': ('redistribute babel metric 30',),
        'ospfv3': ('redistribute babel metric 40',),
        'isis': ('redistribute ipv4 babel level-1 metric 50', 'redistribute ipv6 babel level-2 metric 60'),
        'rip': ('redistribute babel metric 2',),
        'ripng': ('redistribute babel metric 3',),
    }.items():
        text = '\n'.join(block for blocks in calls[owner].values() for block in blocks)
        for command in commands:
            assert command in text


@pytest.mark.parametrize('tail', ['parameters', 'interface', 'interface eth1', 'neighbor eth1',
                                 'route 192.0.2.1', 'route 2001:db8:1::/64'])
def test_show(tail):
    words = ('show babel ' + tail).split()
    assert list(vtysh.command_words(' '.join(words), 'babel.nvyr.op', 'show')) == words
