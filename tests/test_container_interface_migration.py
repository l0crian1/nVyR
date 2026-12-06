"""Exercise the real saved-image migration for Podman host interface names."""

import pytest

from nvyr.storage import saved_document
from nvyr.upgrades.__main__ import migrate


def test_host_interface_references_follow_their_owner():
    rule = {'description': 'pd-LAN', 'action': 'accept', 'inbound-bridge': ['pd-LAN'],
            'not': {'outbound-interface': ['pd-APP-1', 'eth0']}}
    old = {'container': {'network': {'LAN': {}, 'EDGE': {'driver': {'host-bridge': {'source-interface': 'br0'}}},
                                     'DIRECT': {'driver': {'macvlan': {'source-interface': 'eth1'}}}},
                         'name': {'APP': {'disable': True, 'network': {'EDGE': {'id': '1'}, 'DIRECT': {}}}},
                         'pod': {'POD': {'network': {'LAN': {}}}}},
           'firewall': {'bridge': {'forward': {'filter': {'rule': {'10': rule}}}}},
           'service': {'lldp': {'interface': {'pd-POD-0': {}, 'pd-EDGE': {}, 'pd-APP-0': {}}}},
           'system': {'name-server': ['192.0.2.1', 'pd-LAN']}}
    saved = saved_document(old, metadata={'dependencies': {}})
    result = migrate(saved)
    config = result['saved']
    assert result['migrated'] == {'container': [1, 2]}
    new_rule = config['firewall']['bridge']['forward']['filter']['rule']['10']
    assert new_rule['inbound-bridge'] == ['pn-LAN']
    assert new_rule['not']['outbound-interface'] == ['pc-APP-1', 'eth0']
    assert new_rule['description'] == 'pd-LAN'
    assert config['system']['name-server'] == ['192.0.2.1', 'pn-LAN']
    assert set(config['service']['lldp']['interface']) == {'pc-POD-0', 'pd-EDGE', 'pd-APP-0'}
    assert 'pc-POD-0' in config['_nvyr']['dependencies']['interface']
    assert rule['inbound-bridge'] == ['pd-LAN']
    assert migrate(config) == dict(result, migrated={})


@pytest.mark.parametrize('selector', ['pd-*', 'pd*', 'pd-LAN*'])
def test_old_wildcard_requires_an_operator_decision(selector):
    config = {'firewall': {'group': {'interface-group': {'PODS': {'interface': ['eth1', selector]}}}}}
    with pytest.raises(ValueError, match=r'firewall group interface-group PODS interface: review pd'):
        migrate(saved_document(config))


def test_conflicting_tag_keys_are_never_overwritten():
    config = {'container': {'network': {'LAN': {}}},
              'service': {'lldp': {'interface': {'pd-LAN': {}, 'pn-LAN': {}}}}}
    with pytest.raises(ValueError, match='pn-LAN already has configuration'):
        migrate(saved_document(config))

def test_nested_tag_and_leaf_and_operator_owned_names():
    config = {'container': {'network': {'LAN': {}}},
              'service': {'lldp': {'chassis-interface': ['pd-LAN', 'pd-custom', 'p*']}},
              'protocols': {'bgp': {'neighbor': {'pd-LAN': {'update-source': 'pd-LAN'}}}}}
    result = migrate(saved_document(config))['saved']
    assert result['protocols']['bgp']['neighbor'] == {'pn-LAN': {'update-source': 'pn-LAN'}}
    assert result['service']['lldp']['chassis-interface'] == ['pn-LAN', 'pd-custom', 'p*']


def test_generated_name_conflicts_with_existing_vrf():
    config = {'container': {'network': {'LAN': {}}}, 'vrf': {'name': {'pn-LAN': {'table': '500'}}}}
    with pytest.raises(ValueError, match='vrf name pn-LAN: pn-LAN will be used by Podman'):
        migrate(saved_document(config))
