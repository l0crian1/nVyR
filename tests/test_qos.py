"""QoS class graph, direction and namespace checks before kernel application."""

from types import SimpleNamespace

import pytest

from nvyr.config_scripts import qos as qos_config
from nvyr.errors import ValidationError
from nvyr.helpers import qos
from nvyr.helpers import vrf_conntrack


def configuration():
    return {'interfaces': {'input': {'ifb8': {}}, 'dummy': {'dum8': {}}},
            'qos': {'policy': {'shaper': {'UP': {'bandwidth': '10mbit', 'default-class': '20',
                                                 'class': {'10': {'bandwidth': '5mbit'},
                                                           '20': {'bandwidth': '5mbit'}}}},
                               'policer': {'IN': {'bandwidth': '1mbit', 'burst': '8kbyte'}}},
                    'interface': {'dum8': {'egress': 'UP', 'ingress': {'redirect': 'ifb8'}}}}}


@pytest.mark.parametrize(('change', 'message'), [
    ({'default-class': '30'}, 'leaf class'),
    ({'class': {'20': {'parent': '40', 'bandwidth': '2mbit'}}}, 'unknown parent'),
    ({'class': {'10': {'parent': '10', 'bandwidth': '1bit'}, '20': {'bandwidth': '1mbit'}}}, 'cycle'),
    ({'class': {'20': {'bandwidth': '11mbit'}}}, 'parent ceiling'),
    ({'class': {'10': {'bandwidth': '6mbit'}, '20': {'bandwidth': '6mbit'}}}, 'guarantees'),
    ({'class': {'10': {'bandwidth': '5mbit', 'queue': {'fq-codel': {}}},
                '20': {'parent': '10', 'bandwidth': '5mbit'}}}, 'queue on a leaf'),
    ({'rule': {'1': {'class': '30', 'match': {'dscp': ['ef']}}}}, 'leaf class'),
    ({'rule': {'1': {'class': '10', 'match': {'packet-mark': {'0x3f': {'mask': '0xf0'}}}}}}, 'outside its mask'),
])
def test_invalid_class_graph(change, message):
    config = configuration()
    config['qos']['policy']['shaper']['UP'].update(change)
    with pytest.raises(ValidationError, match=message):
        qos.verify(config)


@pytest.mark.parametrize(('attachment', 'message'), [
    ({'egress': 'IN'}, 'egress requires'),
    ({'ingress': {'policer': 'UP'}}, 'requires a policer'),
    ({'ingress': {'policer': 'IN', 'redirect': 'ifb8'}}, 'one ingress action'),
    ({'ingress': {'redirect': 'ifb9'}}, 'input interface'),
])
def test_invalid_attachment(attachment, message):
    config = configuration()
    config['qos']['interface']['dum8'] = attachment
    with pytest.raises(ValidationError, match=message):
        qos.verify(config)


def test_redirect_same_namespace():
    config = configuration()
    config['interfaces']['input']['ifb8']['service-vrf'] = 'blue'
    with pytest.raises(ValidationError, match='same service VRF'):
        qos.verify(config)

    config['interfaces']['dummy']['dum8']['service-vrf'] = 'blue'
    qos.verify(config)
    binding = qos.bindings(config)['dum8']
    assert binding['scope'] == 'blue'
    assert binding['ingress'][0][-3:] == ['redirect', 'dev', 'ifb8']


def test_restore_looks_up_vrf_zone_before_redirect(tmp_path, monkeypatch):
    config = configuration()
    config['vrf'] = {'name': {'BLUE': {'table': '500'}}}
    config['interfaces']['dummy']['dum8']['vrf'] = 'BLUE'
    config['qos']['interface']['dum8']['ingress']['restore-connection-mark'] = {}
    boot_id = tmp_path / 'boot-id'
    boot_id.write_text('test')
    monkeypatch.setattr(vrf_conntrack, 'BOOT_ID', boot_id)
    (tmp_path / 'vrf-conntrack.json').write_text('{"boot":"test","zones":{"BLUE:500":17}}')

    context = SimpleNamespace(effective=config, state_directory=tmp_path)
    bindings = qos_config.generate(qos_config.get_config(context), context)
    command, = bindings['dum8']['ingress']
    assert command[command.index('action'):] == [
        'action', 'ctinfo', 'cpmark', 'zone', '17', 'pipe', 'action', 'mirred', 'egress', 'redirect', 'dev', 'ifb8',
    ]
