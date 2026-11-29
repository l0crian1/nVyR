"""IPvlan CLI, parent sharing and attachment contracts."""

import pytest

from nvyr.config_session import CommitError
from nvyr.errors import ValidationError
from nvyr.helpers.container_config import interface_owners
from tests.container_harness import verify_container
from tests.test_engine import set_


def test_ipvlan_cli_and_inventory(engine, session):
    for command in (
        'container network LAN driver ipvlan source-interface eth1',
        'container network LAN driver ipvlan mode l3s',
        'container network LAN subnet 192.0.2.0/24',
        'container name WEB image alpine',
        'container name WEB network LAN address 192.0.2.20',
    ):
        set_(engine, session, command)
    assert engine.commit(session)['results']['container']['success']
    configuration = engine.running['container']
    assert configuration['network']['LAN']['driver']['ipvlan']['mode'] == 'l3s'
    assert 'mac-address' not in configuration['name']['WEB']['network']['LAN']
    assert interface_owners(configuration) == {}


IPVLAN = {'driver': {'ipvlan': {'source-interface': 'eth1'}}, 'subnet': {'192.0.2.0/24': {}}}


@pytest.mark.parametrize('network,attachment,workload,message', [
    ({'driver': {'ipvlan': {}}}, {}, {}, 'source-interface'),
    ({'ipam': 'dhcp'}, {}, {}, 'requires the macvlan or host-bridge driver'),
    ({'vrf': 'BLUE'}, {}, {}, 'require the bridge driver'),
    ({}, {'mac-address': '02:00:00:00:00:01'}, {}, 'uses the parent MAC'),
    ({}, {'alias': ['web']}, {}, 'DNS aliases require a bridge'),
    ({}, {}, {'port': {'HTTP': {}}}, 'port publishing requires a managed bridge'),
])
def test_incompatible_options(network, attachment, workload, message):
    desired = {'network': {'LAN': IPVLAN | network}, 'pod': {'POD': {'network': {'LAN': attachment}} | workload}}
    with pytest.raises(ValidationError, match=message):
        verify_container(desired)


@pytest.mark.parametrize('driver,mode,error', [
    ('ipvlan', 'l2', None),
    ('ipvlan', 'l3', 'must use the same mode'),
    ('macvlan', 'bridge', 'cannot share parent'),
])
def test_lower_device_sharing(driver, mode, error):
    settings = {'source-interface': 'eth1', 'mode': mode}
    networks = {'LAN': IPVLAN, 'OTHER': {'driver': {driver: settings}, 'subnet': {'203.0.113.0/24': {}}}}
    desired = {'network': networks, 'pod': {'POD': {'network': {'LAN': {}}}},
               'name': {'WEB': {'image': 'alpine', 'network': {'OTHER': {}}}}}
    if error:
        with pytest.raises(ValidationError, match=error):
            verify_container(desired)
        desired['name']['WEB']['disable'] = {}
        verify_container(desired)
        del desired['name']['WEB']['disable']
    else:
        verify_container(desired)

    settings['source-interface'] = 'eth1.95'
    verify_container(desired)


@pytest.mark.parametrize('first', ['macvlan', 'ipvlan'])
def test_router_macvlan_cannot_use_same_lower_device(local_session, first):
    local_session.set('set interfaces dummy dum1')
    macvlan = ['set interfaces macvlan macvlan0 source-interface dum1']
    ipvlan = ['set container network LAN driver ipvlan source-interface dum1',
              'set container network LAN subnet 192.0.2.0/24',
              'set container pod POD network LAN']
    initial, subsequent = (macvlan, ipvlan) if first == 'macvlan' else (ipvlan, macvlan)
    for command in initial:
        local_session.set(command)
    local_session.commit()

    for command in subsequent:
        local_session.set(command)
    with pytest.raises(CommitError, match='cannot share parent dum1'):
        local_session.commit()
