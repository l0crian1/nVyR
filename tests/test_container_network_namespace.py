"""Configuration contracts for workloads sharing a managed container's network."""

import pytest

from nvyr.errors import RouterError, ValidationError
from tests.container_harness import verify_container


def test_network_container_reference(controller, engine, session):
    controller.execute('set container name VPN image alpine', session)
    controller.execute('set container name APP image alpine network-container VPN', session)
    assert 'VPN' in dict(controller.completion('set container name APP network-container ', session)['candidates'])
    verify_container(engine.schema.defaults(engine.view(session))['container'])
    engine.commit(session)
    with pytest.raises(RouterError, match='referenced by'):
        controller.execute('delete container name VPN', session)


@pytest.mark.parametrize('setting', ['network', 'pod', 'port', 'allow-host-networking', 'name-server', 'disable-dns'])
def test_network_container_conflicts(setting):
    containers = {'VPN': {'image': 'alpine'}, 'APP': {'image': 'alpine', 'network-container': 'VPN', setting: {}}}
    with pytest.raises(ValidationError, match='network-container conflicts'):
        verify_container({'name': containers})


@pytest.mark.parametrize('parent,error', [('MISSING', 'not configured'), ('APP', 'cycle'), ('VPN', 'cycle')])
def test_network_container_requires_resolvable_chain(parent, error):
    containers = {'APP': {'image': 'alpine', 'network-container': parent},
                  'VPN': {'image': 'alpine', 'network-container': 'APP'}}
    with pytest.raises(ValidationError, match=error):
        verify_container({'name': containers})


def test_network_container_outside_pod_cannot_depend_on_pod_member():
    containers = {'VPN': {'image': 'alpine', 'pod': 'SERVICES'},
                  'APP': {'image': 'alpine', 'network-container': 'VPN'}}
    with pytest.raises(ValidationError, match='configure pod SERVICES'):
        verify_container({'name': containers, 'pod': {'SERVICES': {}}})
