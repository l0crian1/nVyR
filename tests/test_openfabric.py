"""OpenFabric command ownership, candidate checks and operational schema."""

from types import SimpleNamespace

import pytest

from nvyr.config_scripts import protocols_openfabric
from nvyr.errors import ValidationError
from nvyr.helpers import frr_openfabric, frr_reload, vtysh


def test_commit_and_scoped_removal(controller, engine, session, monkeypatch):
    calls = []
    monkeypatch.setattr(frr_reload, 'manager', SimpleNamespace(apply=lambda *args, **kw: calls.append(args)))
    for tail in ('net 49.0001.0000.0000.0001.00', 'options fabric-tier 0',
                 'timers triggered-csnp delay 900 always', 'topology ipv6-unicast',
                 'interface eth1 address-family ipv4-unicast address-family ipv6-unicast metric 25',
                 'interface eth1 topology ipv6-unicast disable',
                 'address-family ipv4-unicast redistribute babel metric 50',
                 'address-family ipv6-unicast redistribute ospfv3 metric 60'):
        controller.execute('set protocols openfabric ' + tail, session)
    result = engine.commit(session)
    assert result['results']['openfabric']['success'], result
    desired = calls[0][1]
    assert set(desired) == {'router openfabric nvyr', 'interface eth1'}
    assert set(desired['router openfabric nvyr'][0].splitlines()[1:-1]) == {
        ' net 49.0001.0000.0000.0001.00', ' fabric-tier 0', ' topology ipv6-unicast',
        ' redistribute ipv4 babel metric 50', ' redistribute ipv6 ospf6 metric 60', ' triggered-csnp-delay 900 always'}
    assert set(desired['interface eth1'][0].splitlines()[1:-1]) == {
        ' ip router openfabric nvyr', ' ipv6 router openfabric nvyr', ' openfabric metric 25',
        ' no openfabric topology ipv6-unicast'}

    original = 'router isis nvyr\n net 49.0001.0000.0000.0001.00\nexit\ninterface eth1\n ip ospf cost 5\nexit\nend\n'
    adapter = frr_openfabric.adapter
    current = adapter.replace(original, desired)
    assert adapter.select(current, desired) == desired
    assert adapter.replace(current, {scope: [] for scope in desired}).count('openfabric') == 0
    assert original.removesuffix('end\n') in current
    assert protocols_openfabric.generate({'openfabric': None}, None) == {}


@pytest.mark.parametrize('extra,link,reason', [
    ({'net': []}, {}, 'NET'),
    ({'net': ['49.0001.0000.0000.0001.00', '49.0001.0000.0000.0002.00']}, {}, 'system ID'),
    ({'timers': {'lsp-lifetime': '600'}}, {}, 'refresh'),
    ({'interface': {'lo': {'address-family': ['ipv4-unicast'], 'passive': {'disable': {}}}}}, {}, 'always passive'),
    ({'authentication': {'mode': 'md5'}}, {}, 'password'),
    ({'spf': {'delay': {'short': '2'}}}, {}, 'initial'),
    ({'address-family': {'ipv6-unicast': {'redistribute': {'babel': {'route-map': 'MISSING'}}}}}, {}, 'MISSING'),
    ({'interface': {'eth1': {}}}, {}, 'address-family'),
    ({'interface': {'eth1': {'address-family': ['ipv4-unicast']}}}, {'vrf': 'red'}, 'default VRF'),
    ({'interface': {'eth1': {'address-family': ['ipv6-unicast']}}}, {'ipv6': {'disable': {}}}, 'IPv6 disabled'),
])
def test_verify(extra, link, reason):
    settings = {'net': ['49.0001.0000.0000.0001.00'], **extra}
    with pytest.raises(ValidationError, match=reason):
        protocols_openfabric.verify({'openfabric': settings, 'interfaces': {'eth1': link}, 'route_maps': {}}, None)


@pytest.mark.parametrize('command', ['show openfabric neighbor detail json', 'show openfabric database detail foo.00-00 json',
                                     'show openfabric flooding foo.00-00', 'show openfabric interface eth1 json',
                                     'show openfabric spf-delay-ietf', 'clear openfabric neighbor 0000.0000.0001'])
def test_operational_command(command):
    assert list(vtysh.command_words(command, 'openfabric.nvyr.op', command.split()[0])) == command.split()


def test_openfabric_as_route_source(controller, engine, session, monkeypatch):
    owners = {}
    monkeypatch.setattr(frr_reload, 'manager', SimpleNamespace(
        apply=lambda owner, desired, *args, **kw: owners.update({owner: desired})))
    for command in (
        'policy route-map FROM-FABRIC rule 10 action permit match source-protocol openfabric',
        'protocols bgp local-as 65001',
        'protocols bgp address-family ipv4-unicast redistribute openfabric route-map FROM-FABRIC',
        'protocols bgp address-family ipv6-unicast redistribute openfabric metric 20',
        'protocols ospf redistribute openfabric metric 25',
        'protocols ospfv3 redistribute openfabric metric 30',
        'protocols isis net 49.0001.0000.0000.0001.00',
        'protocols isis address-family ipv4-unicast level level-2 redistribute openfabric metric 40',
        'protocols isis address-family ipv6-unicast level level-2 redistribute openfabric metric 50',
    ):
        controller.execute('set ' + command, session)
    result = engine.commit(session)
    assert all(unit['success'] for unit in result['results'].values()), result
    for owner, commands in {
        'policy': ('match source-protocol openfabric',),
        'bgp': ('redistribute openfabric route-map FROM-FABRIC', 'redistribute openfabric metric 20'),
        'ospf': ('redistribute openfabric metric 25',),
        'ospfv3': ('redistribute openfabric metric 30',),
        'isis': ('redistribute ipv4 openfabric level-2 metric 40', 'redistribute ipv6 openfabric level-2 metric 50'),
    }.items():
        snapshot = '\n'.join(block for blocks in owners[owner].values() for block in blocks)
        for command in commands:
            assert command in snapshot


@pytest.mark.parametrize('protocol,settings', [
    ('openfabric', ['net 49.0001.0000.0000.0001.00', 'address-family ipv4-unicast redistribute babel route-map PARENT']),
    ('isis', ['net 49.0001.0000.0000.0001.00', 'address-family ipv6-unicast level level-2 redistribute babel route-map PARENT']),
    ('ospf', ['redistribute static route-map PARENT']),
    ('ospfv3', ['default-information originate route-map PARENT']),
    ('rip', ['interface dum1 route-map in PARENT']),
    ('ripng', ['redistribute connected route-map PARENT']),
])
def test_igp_rechecks_a_called_map_when_only_policy_changes(controller, engine, session, monkeypatch, protocol, settings):
    applied = []
    monkeypatch.setattr(frr_reload, 'manager', SimpleNamespace(apply=lambda owner, *args, **kwargs: applied.append(owner)))
    prefix = 'protocols '
    if protocol == 'ripng':
        controller.execute('set vrf name BLUE table 101', session)
        prefix = 'vrf name BLUE protocols '

    controller.execute('set policy route-map CHILD rule 10 action permit', session)
    controller.execute('set policy route-map PARENT rule 10 action permit call CHILD', session)
    for setting in settings:
        controller.execute(f'set {prefix}{protocol} {setting}', session)
    initial = engine.commit(session)
    assert all(unit['success'] for unit in initial['results'].values()), initial

    applied.clear()
    controller.execute('set policy route-map CHILD rule 10 match source-protocol openfabric', session)
    changed = engine.commit(session)
    assert not changed['results'][protocol]['success'], changed
    assert "route-map 'CHILD' rule 10 uses match source-protocol" in changed['results'][protocol]['error'], changed
    assert not applied
