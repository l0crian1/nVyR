"""Configuration boundaries for the independent mirroring table."""

from types import SimpleNamespace

import pytest

from nvyr.config_scripts import port_mirroring
from nvyr.errors import ValidationError
from nvyr.helpers import port_mirroring as mirror, service_firewall


@pytest.mark.parametrize('rule,message', [
    ({'action': 'fwd'}, 'configure action fwd and fwd-target together'),
    ({'action': 'accept', 'fwd-target': {'interface': 'eth2'}}, 'configure action fwd'),
    ({'dup': {}}, 'select one destination'),
    ({'dup': {'interface': 'eth1', 'erspan': 'A'}}, 'select one destination'),
    ({'action': 'continue', 'sample': {}}, 'specify sample every'),
    ({'action': 'continue', 'limit': {'rate': {'packets': '2/s'}, 'per': 'outbound-interface'}}, 'require egress'),
    ({'dup': {'erspan-map': 'A'}}, 'unknown ERSPAN map'),
    ({'dup': {'erspan': 'A'}}, 'configured tunnel and matching'),
])
def test_invalid_rules_fail_before_native_install(rule, message):
    cfg = {'interface': {'eth1': {'ingress': {'rule': {'10': rule}}}}}
    with pytest.raises(ValidationError, match=message):
        port_mirroring.verify(cfg, SimpleNamespace(recovery=False))


def test_tunnel_map_requires_a_single_transmit_family():
    cfg = {'erspan': {'A': {'remote-address': '192.0.2.1'}, 'B': {'remote-address': '2001:db8::1'}},
           'erspan-map': {'SELECT': {'match': {'packet-mark': {}},
                                    'entry': {'one': {'packet-mark': '1', 'result': {'erspan': 'A'}}},
                                    'default-result': {'erspan': 'B'}}}}
    with pytest.raises(ValidationError, match='same outer family'):
        port_mirroring.verify_maps(cfg)


def test_sampler_precedes_rate_bucket_and_counter():
    rule = {'dup': {'interface': 'eth2'}, 'sample': {'every': '3'}, 'counter': {},
            'limit': {'rate': {'packets': '10/s'}}}
    cfg = {'interface': {'eth1': {'ingress': {'rule': {'10': rule}}}}}
    assert 'numgen inc mod 3 == 2 limit rate 10/second counter dup to 9' in mirror.render(cfg, {'eth2': 9})
    assert mirror.render({}, {}) == 'destroy table netdev nvyr_mirror\n'


def test_empty_map_fallback_still_extracts_the_key():
    cfg = {'erspan-map': {'V': {'match': {'vlan': {'id': {}}}, 'default-result': {'erspan': 'A'}}}}
    assert mirror.tunnel_lookup(cfg, {'erspan-map': 'V'}, 'inet') == ['tunnel name vlan id map { * : "er_41" }']


def test_inherited_firewall_excludes_default_namespace_mirroring():
    cfg = {'firewall': {'ipv4': {}, 'port-mirroring': {'interface': {'eth0': {}}}},
           'service-vrf': {'name': {'blue': {'firewall': {service_firewall.INHERIT: {}}}}}}
    assert service_firewall.policy(cfg, 'blue') == {'firewall': {'ipv4': {}}}
