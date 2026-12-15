"""VRRP configuration relationships and native rendering."""

from types import SimpleNamespace

import pytest

from nvyr.config_scripts import keepalived
from nvyr.errors import ValidationError
from nvyr.helpers import vrrp


def group(**options):
    return {'interface': 'eth1', 'address': ['192.0.2.254/24'], 'vrid': '51', 'version': '3',
            'priority': '100', 'advertisement-interval': '1000', **options}


@pytest.mark.parametrize('options,message', [
    ({'address': []}, 'required'),
    ({'address': ['2001:db8::fe/64']}, 'link-local'),
    ({'address': ['fe80::fe/64'], 'version': '2'}, 'version 3'),
    ({'address': ['fe80::fe/64', '192.0.2.254/24']}, 'one address family'),
    ({'advertisement-interval': '1001'}, '10 ms'),
    ({'version': '2', 'advertisement-interval': '500'}, 'whole seconds'),
    ({'preempt': {'disable': {}, 'delay': '1'}}, 'mutually exclusive'),
    ({'priority': '255', 'track': {'interface': {'eth2': {'decrement': '10'}}}}, 'priority 255'),
    ({'unicast': {'source-address': '192.0.2.1'}}, 'requires a peer'),
    ({'unicast': {'peer': ['2001:db8::2']}}, 'IPv4 unicast'),
])
def test_invalid_group(options, message):
    with pytest.raises(ValidationError, match=message):
        keepalived.verify({'group': {'LAN': group(**options)}}, SimpleNamespace(effective={}))


def test_sync_and_family_collisions():
    settings = {'group': {'LAN': group(), 'LAN2': group()}}
    context = SimpleNamespace(effective={})
    with pytest.raises(ValidationError, match='duplicate VRID'):
        keepalived.verify(settings, context)
    settings['group']['LAN2']['address'] = ['2001:db8::fe/64', 'fe80::fe/64']
    settings['sync-group'] = {'PAIR': {'member': ['LAN', 'LAN2'], 'track': {'interface': {'eth2': {'decrement': '50'}}}}}
    keepalived.verify(settings, context)
    rendered = keepalived.generate(settings, context)
    assert rendered.index('fe80::fe/64') < rendered.index('2001:db8::fe/64')
    assert 'eth2 weight -50' in rendered
    assert 'vrrp_sync_group PAIR' in rendered

    settings['group']['LAN2']['disable'] = {}
    rendered = keepalived.generate(settings, context)
    assert 'vrrp_sync_group' not in rendered and 'eth2 weight -50' in rendered
    settings['group']['LAN']['disable'] = {}
    assert keepalived.generate(settings, context) is None


def test_standalone_settings_and_scope():
    settings = {'group': {'LAN': group(version='2', **{'virtual-mac': {}, 'preempt': {'disable': {}},
                           'unicast': {'peer': ['192.0.2.2'], 'source-address': '192.0.2.1'}})}}
    context = SimpleNamespace(effective={'interfaces': {'ethernet': {'eth1': {'service-vrf': 'red'}}}})
    with pytest.raises(ValidationError, match='service VRF'):
        keepalived.verify(settings, context)
    context.effective = {}
    keepalived.verify(settings, context)
    rendered = keepalived.generate(settings, context)
    for directive in ('use_vmac vrrp-LAN', 'vmac_xmit_base', 'nopreempt', 'unicast_src_ip 192.0.2.1', 'version 2'):
        assert directive in rendered


def test_long_virtual_mac_names_and_device_collision():
    name = 'core-anycast-gateway'
    device = vrrp.vmac_name(name)
    assert len(device) <= 15 and device != vrrp.vmac_name(name + '2')
    context = SimpleNamespace(effective={'vrf': {'name': {device: {'table': '100'}}}})
    with pytest.raises(ValidationError, match=device):
        keepalived.verify({'group': {name: group(**{'virtual-mac': {}})}}, context)
