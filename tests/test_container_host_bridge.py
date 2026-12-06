"""Host bridge dependencies, VLAN checks and native interface ownership."""

import pytest

from nvyr.config_session import CommitError
from nvyr.errors import ValidationError
from nvyr.helpers.container_config import interface_owners
from tests.container_harness import verify_container


def test_referenced_bridge_requires_filtering_while_access_vlan_exists(local_session):
    local_session.set('set interfaces bridge br0 vlan-filtering')
    local_session.set('set container network LAN driver host-bridge source-interface br0')
    local_session.set('set container network LAN driver host-bridge access-vlan 95')
    local_session.set('set container network LAN ipam dhcp')
    local_session.commit()

    with pytest.raises(ValidationError, match='referenced'):
        local_session.delete('delete interfaces bridge br0')
    local_session.delete('delete interfaces bridge br0 vlan-filtering')
    with pytest.raises(CommitError) as rejected:
        local_session.commit()
    assert 'access-vlan requires vlan-filtering on br0' in rejected.value.result['results']['bridge']['error']

    local_session.delete('delete container network LAN driver host-bridge access-vlan')
    local_session.commit()


def test_host_bridge_requires_bridge_and_owns_only_workload_veths():
    desired = {'network': {'LAN': {'driver': {'host-bridge': {'source-interface': 'br0'}}, 'ipam': 'dhcp'}},
               'pod': {'POD': {'network': {'LAN': {'id': '2'}}}},
               'name': {'MEMBER': {'image': 'alpine', 'pod': 'POD'}}}
    with pytest.raises(ValidationError, match='configured bridge'):
        verify_container(desired)
    verify_container(desired, bridges={'br0': {}})
    assert interface_owners(desired) == {'pc-POD-2': ('pod', 'POD')}

    desired['pod']['POD']['port'] = {'HTTP': {}}
    with pytest.raises(ValidationError, match='managed bridge network attachment'):
        verify_container(desired, bridges={'br0': {}})


def test_implicit_and_explicit_access_vlan_share_an_address_space():
    bridges = {'br0': {'vlan-filtering': {}, 'default-pvid': '20'}}
    tagged = {'source-interface': 'br0', 'access-vlan': '95'}
    networks = {
        'NATIVE': {'driver': {'host-bridge': {'source-interface': 'br0'}}, 'subnet': {'192.0.2.0/24': {}}},
        'TAGGED': {'driver': {'host-bridge': tagged}, 'subnet': {'192.0.2.0/24': {}}},
    }
    verify_container({'network': networks}, bridges=bridges)
    tagged['access-vlan'] = '20'
    with pytest.raises(ValidationError, match='overlaps'):
        verify_container({'network': networks}, bridges=bridges)
