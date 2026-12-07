"""Check namespace isolation at the config verifier before applying any native state."""

from types import SimpleNamespace

import pytest

from nvyr.config_scripts import service_vrf_static
from nvyr.errors import ValidationError
from nvyr.helpers import interfaces, service_firewall


@pytest.mark.parametrize('options', [
    {'address': ['dhcp']},
    {'address': ['dhcpv6']},
    {'dhcpv6-pd': {'0': {}}},
    {'ipv6': {'autoconf': {}}},
])
def test_dynamic_addressing_rejected_on_inherited_vlan(options):
    config = {'service-vrfs': {'BLUE': {}}, 'bridge_members': set(), 'bond_members': set(),
              'inventory': {'eth1': {'service-vrf': 'BLUE'}, 'eth1.20': options}}
    with pytest.raises(ValidationError, match='eth1.20: service VRF interfaces support static addressing only'):
        interfaces.verify_service_placement(config)


def test_delegating_to_a_service_vlan_is_rejected():
    config = {'service-vrfs': {'BLUE': {}}, 'bridge_members': set(), 'bond_members': set(),
              'inventory': {'eth0': {'dhcpv6-pd': {'0': {'interface': {'eth1.20': {}}}}},
                            'eth1': {'service-vrf': 'BLUE'}, 'eth1.20': {}}}
    with pytest.raises(ValidationError, match='cannot delegate a prefix'):
        interfaces.verify_service_placement(config)


def test_firewall_inheritance_is_exclusive_and_nat_stays_local():
    global_policy = {'group': {'interface-group': {'INSIDE': {'interface': ['veth4']}}}}
    local = {'firewall': {service_firewall.INHERIT: {}}, 'nat': {'source': {}}}
    config = {'firewall': global_policy, 'nat66': {'source': {}}, 'service-vrf': {'name': {'BLUE': local}}}
    assert service_firewall.policy(config, 'BLUE') == {'firewall': global_policy, 'nat': {'source': {}}}
    local['firewall']['ipv4'] = {}
    with pytest.raises(ValidationError, match='exclusive'):
        service_firewall.policy(config, 'BLUE')


def test_static_next_hop_follows_vlan_placement():
    ethernet = {'eth1': {'service-vrf': 'BLUE', 'vif': {'20': {}}}}
    context = SimpleNamespace(effective={'interfaces': {'ethernet': ethernet}})
    routes = {('BLUE', 6, '2001:db8::/64'): {'fe80::1': {'interface': 'eth1.20'}}}
    service_vrf_static.verify((routes, {}), context)

    ethernet['eth1']['vif']['20']['service-vrf'] = 'RED'
    with pytest.raises(ValidationError, match='next-hop interface eth1.20 is outside this namespace'):
        service_vrf_static.verify((routes, {}), context)
