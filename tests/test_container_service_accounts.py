from types import SimpleNamespace

import pytest

from nvyr.config_scripts import container
from nvyr.errors import ValidationError
from nvyr.helpers import container_config, container_accounts


def verify(tree):
    container.verify({'container': tree, 'accounts': {'apps': {}, 'dns': {}},
                      'vrfs': [], 'bridges': {'br0': {}}, 'macvlans': {}}, SimpleNamespace())


def test_private_bridge_is_scoped_to_the_account_and_pod_members_inherit():
    tree = {'network': {'appsnet': {'service-account': 'apps', 'subnet': {'10.0.1.0/24': {}}}},
            'pod': {'webpod': {'service-account': 'apps', 'network': {'appsnet': {}}}},
            'name': {'web': {'pod': 'webpod', 'image': 'alpine'}}}
    verify(tree)
    assert container_config.by_owner(tree, 'apps') == tree
    assert container_config.by_owner(tree, None) == {}
    assert container_config.interface_owners(tree) == {}
    tree['pod']['webpod']['service-account'] = 'dns'
    with pytest.raises(ValidationError, match='same Podman account'):
        verify(tree)
    tree['pod']['webpod']['service-account'] = 'apps'
    tree['name']['web']['service-account'] = 'apps'
    with pytest.raises(ValidationError, match='set service-account on the pod'):
        verify(tree)


def test_rootless_bridge_cannot_borrow_host_bridge_or_vrf():
    network = {'service-account': 'apps', 'subnet': {'10.0.1.0/24': {}}}
    for options in ({'driver': {'host-bridge': {'source-interface': 'br0'}}}, {'vrf': 'red'}):
        with pytest.raises(ValidationError, match='private managed bridge'):
            verify({'network': {'webnet': network | options}})


def test_nested_uid_mapping():
    owner = container_accounts.Owner('apps', 60001)
    assert container_accounts.mapped_id(0, owner, 16777216) == 60001
    assert container_accounts.mapped_id(123, owner, 16777216) == 16777338


def test_boot_continues_after_a_different_account_fails(monkeypatch):
    applied = []
    warnings = []

    def apply_account(item, report):
        applied.append(item['account'])
        if item['account'] == 'broken':
            raise ValidationError('user manager unavailable')

    monkeypatch.setattr(container, 'apply_account', apply_account)
    container.apply_accounts({'recovery': True, 'owners': [
        {'account': None}, {'account': 'broken'}, {'account': 'working'}
    ]}, warnings.append)
    assert applied == [None, 'broken', 'working']
    assert len(warnings) == 1
    assert 'broken' in str(warnings[0])
