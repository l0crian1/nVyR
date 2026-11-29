"""Container macvlan configuration, identity and driver-specific verification."""

import pytest

from nvyr.engine import Engine
from nvyr.errors import ValidationError
from nvyr.helpers.container_config import interface_owners
from nvyr.tree import lookup
from tests.container_harness import verify_container
from tests.test_engine import set_


def test_generated_attachment_macs_survive_save_and_boot(engine, session):
    for command in (
        'container network LAN driver macvlan source-interface eth1',
        'container network LAN ipam dhcp',
        'container pod POD network LAN',
        'container name APP image alpine',
        'container name APP network LAN',
        'container name MANUAL image alpine',
        'container name MANUAL network LAN mac-address 02:aa:bb:cc:dd:ef',
        'container name MEMBER image alpine',
        'container name MEMBER pod POD',
    ):
        set_(engine, session, command)
    assert engine.commit(session)['results']['container']['success']
    paths = [('container', kind, name, 'network', 'LAN', 'mac-address')
             for kind, name in [('pod', 'POD'), ('name', 'APP')]]
    macs = [lookup(engine.running, path) for path in paths]
    assert len(set(macs)) == 2
    assert all(int(mac[:2], 16) & 3 == 2 for mac in macs)
    assert 'network' not in engine.running['container']['name']['MEMBER']
    assert interface_owners(engine.running['container']) == {}
    engine.save(session)
    boot = Engine(engine.schema, engine.modules, engine.store, boot_id='next')
    assert [lookup(boot.running, path) for path in paths] == macs
    assert lookup(boot.running, ('container', 'name', 'MANUAL', 'network', 'LAN', 'mac-address')) == '02:aa:bb:cc:dd:ef'
    assert not boot.startup_errors


MACVLAN = {'driver': {'macvlan': {'source-interface': 'eth1'}}, 'ipam': 'dhcp'}


@pytest.mark.parametrize('definition,attachment,message', [
    ({'driver': {'macvlan': {}}}, {}, 'source-interface'),
    ({'driver': {'bridge': {}, 'macvlan': {}}}, {}, 'one network driver'),
    ({'ipam': 'dhcp'}, {}, 'requires the macvlan or host-bridge driver'),
    (MACVLAN | {'subnet': {'192.0.2.0/24': {}}}, {}, 'DHCP conflicts'),
    (MACVLAN | {'no-default-route': {}}, {}, 'DHCP conflicts'),
    (MACVLAN, {'address': ['192.0.2.10']}, 'static addresses conflict'),
    ({'driver': {'macvlan': {'source-interface': 'eth1', 'mode': 'passthru'}}, 'ipam': 'dhcp'},
     {'mac-address': '02:00:00:00:00:04'}, 'uses the parent MAC'),
])
def test_incompatible_macvlan_settings(definition, attachment, message):
    config = {'network': {'LAN': definition}, 'pod': {'APP': {'network': {'LAN': attachment}}}}
    with pytest.raises(ValidationError, match=message):
        verify_container(config)


def test_mixed_attachments_only_claim_bridge_devices():
    config = {'network': {'UPLINK': MACVLAN, 'LAN': {'subnet': {'192.0.2.0/24': {}}}},
              'pod': {'APP': {'network': {'UPLINK': {}, 'LAN': {}}}}}
    verify_container(config)
    assert interface_owners(config) == {'pd-LAN': ('network', 'LAN'), 'pd-APP-0': ('pod', 'APP')}
