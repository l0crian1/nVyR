"""New native header fields share their CLI, tuple and CSV contracts."""

import pytest

from nvyr.errors import ValidationError
from nvyr.helpers import nftables_formatters as nft
from tests.test_firewall_lists import imported
from tests.test_firewall_maps import rendered


def test_kind_completion_and_validation(controller, session):
    command = 'set firewall ipv4 forward filter rule 1 inbound-interface-kind '
    choices = dict(controller.completion(command, session)['candidates'])
    assert {'veth', 'vxlan', 'wireguard', 'bridge'} <= choices.keys()
    assert 'somekind' not in choices
    with pytest.raises(ValidationError):
        controller.execute(command + 'somekind', session)


@pytest.mark.parametrize('hook,field', [('input', 'outbound-interface-kind'), ('output', 'inbound-interface-kind'),
                                       ('forward', 'fragment')])
def test_named_chain_keeps_hook_restrictions(hook, field):
    match = {'offset': {'gt': '0'}} if field == 'fragment' else ['veth']
    tree = {'firewall': {'ipv4': {hook: {'filter': {'rule': {'1': {'action': 'jump', 'jump-target': 'TEST'}}}},
                                 'name': {'TEST': {'rule': {'2': {'action': 'drop', field: match}}}}}}}
    with pytest.raises(ValidationError, match='unavailable'):
        rendered(tree)


@pytest.mark.parametrize('kind', ['map', 'match-group'])
def test_bridge_csv_and_manual_keys(kind):
    mapping = kind == 'map'
    columns = {'inbound-port-pvid': '1', 'inbound-interface-kind': '2', 'ipv6': {'nd-target-address': '3'}}
    entry = {'inbound-port-pvid': '20', 'inbound-interface-kind': 'veth', 'ipv6': {'nd-target-address': '2001:db8::1'}}
    definition = {'match': {'inbound-port-pvid': True, 'inbound-interface-kind': True,
                            'ipv6': {'nd-target-address': True}}, 'entry': {'one': entry}}
    if mapping:
        entry['result'] = {'action': 'accept'}
        definition['result-type'] = 'verdict'
        columns['result'] = {'action': '4'}

    tree = {'firewall': {'group': {kind: {'bridge': {'TEST': definition}}}}}
    rule = {kind: {'bridge': 'TEST'}} if mapping else {'match-group': {'bridge': 'TEST'}, 'action': 'accept'}
    tree['firewall']['bridge'] = {'forward': {'filter': {'rule': {'1': rule}}}}
    text = rendered(tree)
    assert 'ether type ip6' in text and nft.ND_TARGET_GUARD in text
    assert '"veth" . 20 . 2001:db8::1' in text

    del definition['entry']
    definition['from-csv'] = {'A': {'column': columns, 'source': '/tmp/unused'}}
    _, _, record, messages = imported('20,veth,2001:db8::1,accept\n20,somekind,2001:db8::1,accept\n', tree)
    assert len(record['entries']) == 1 and len(messages) == 1
    assert next(iter(record['entries'].values()))['key'] == '"veth" . 20 . 2001:db8::1'


def test_next_header_protocol_alias_duplicate():
    definition = {'match': {'next-header': True}, 'entry': {
        'a': {'next-header': 'ipv6-frag'}, 'b': {'next-header': '44'}}}
    with pytest.raises(ValidationError, match='duplicate'):
        rendered({'firewall': {'group': {'match-group': {'ipv6': {'DUP': definition}}}}})


def test_ipv6_target_with_explicit_advertisement_only():
    rules = {'10': {'action': 'drop', 'icmp-type': ['nd-neighbor-advert'],
                    'nd-target-address': ['2001:db8::/64']}}
    text = rendered({'firewall': {'ipv6': {'input': {'filter': {'rule': rules}}}}})
    assert 'icmpv6 taddr { 2001:db8::/64 }' in text and 'icmpv6 type { nd-neighbor-advert }' in text


@pytest.mark.parametrize('field,value', [('nd-target-address', '2001:db8:1::'), ('next-header', '44'),
                                         ('routing-header-type', '4'), ('ecn', 'ce')])
def test_family_fields_as_csv_columns(field, value):
    definition = {'match': {field: True}, 'from-csv': {'A': {'column': {field: '1'}, 'source': '/tmp/unused'}}}
    tree = {'firewall': {'group': {'match-group': {'ipv6': {'TEST': definition}}}}}
    _, _, record, messages = imported(value + '\n', tree)
    assert not messages and len(record['entries']) == 1
