"""Exercise the bridge CLI, verification, incremental lifecycle and operational references."""

from copy import deepcopy

import pytest

from nvyr.errors import ValidationError
from nvyr.helpers import firewall_trace, nftables_bridge
from nvyr.helpers.log_reader import select
from nvyr.schema import Schema
from tests.test_firewall_maps import rendered


def configuration(rule, hook='forward'):
    return {'firewall': {'bridge': {hook: {'filter': {'rule': {'10': rule}}}}}}


def test_cli_and_hook_specific_completion(controller, session, engine):
    controller.execute('set firewall group map bridge PORTS match inbound-bridge outbound-interface', session)
    controller.execute('set firewall group map bridge PORTS result-type verdict', session)
    controller.execute('set firewall group map bridge PORTS entry 1 inbound-bridge br0 outbound-interface eth1 result action drop', session)
    controller.execute('set firewall bridge forward filter rule 10 map bridge PORTS counter', session)
    text = rendered(engine.view(session))
    assert 'meta ibrname . oifname' in text or 'oifname . meta ibrname' in text
    assert 'vmap @bridge_map_PORTS' in text
    assert 'ether type' not in text
    for hook, present, absent in [('input', 'inbound-bridge', 'outbound-interface'),
                                  ('output', 'outbound-bridge', 'inbound-interface')]:
        start = f'set firewall bridge {hook} filter rule 10 '
        choices = dict(controller.completion(start, session)['candidates'])
        assert present in choices and absent not in choices


@pytest.mark.parametrize('family,guard', [
    ('bridge', ''), ('inet', 'ether type { ip, ip6 } '), ('ipv4', 'ether type ip '), ('ipv6', 'ether type ip6 ')])
@pytest.mark.parametrize('negative', [False, True])
def test_group_scope_even_when_only_key_is_a_port_name(family, guard, negative):
    selected = {family: 'PORT'}
    tree = configuration({'action': 'drop', 'match-group': {'not': selected} if negative else selected})
    tree['firewall']['group'] = {'match-group': {family: {'PORT': {'match': {'inbound-interface': True}}}}}
    text = rendered(tree).split('table bridge nvyr_filter {')[-1]
    compare = '!=' if negative else '=='
    assert f'{guard}iifname {compare} @{family}_match_group_PORT drop' in text
    if family == 'bridge':
        assert 'ether type' not in text


def test_mixed_family_rejected_including_learning_target():
    tree = configuration({'action': 'continue', 'ipv6': {'dscp': ['0']},
                          'add-to-group': {'source-address': {'ipv4': 'LEARN'}}})
    tree['firewall']['group'] = {'address-group': {'ipv4': {'LEARN': {'dynamic': {}}}}}
    with pytest.raises(ValidationError, match='only one IP family'):
        rendered(tree)


def test_indirect_hook_restriction():
    tree = configuration({'action': 'jump', 'jump-target': 'POLICY'}, 'prerouting')
    tree['firewall']['bridge']['name'] = {'POLICY': {'rule': {'1': {'map': {'inet': 'OUT'}}}}}
    tree['firewall']['group'] = {'map': {'inet': {'OUT': {'match': {'outbound-interface': True},
                                                        'result-type': 'verdict'}}}}
    with pytest.raises(ValidationError, match='outbound match is unavailable in bridge prerouting'):
        rendered(tree)


def test_state_inheritance_and_reject_warnings():
    global_options = {'flowtable': 'FAST', 'state-policy': {
        'invalid': {'action': 'reject'}, 'related': {'action': 'reject'}, 'established': {'action': 'accept'}}}
    warnings = []
    assert 'reject' in nftables_bridge.state_policy(global_options, 'input', warnings.append)
    assert warnings == []
    output = nftables_bridge.state_policy(global_options, 'output', warnings.append)
    assert 'related counter : drop' in output and 'established counter : accept' in output
    assert 'invalid' not in output and 'flow add' not in output
    assert len(warnings) == 1 and 'related' in str(warnings[0])
    assert nftables_bridge.state_policy(global_options, 'postrouting') == ''


def test_bridge_verification_reports_incomplete_global_state():
    tree = configuration({'action': 'accept'})
    tree['firewall']['global-options'] = {'state-policy': {'related': {}}}
    with pytest.raises(ValidationError, match='state-policy related: action is required'):
        rendered(tree)


def test_learning_preserved_across_rule_edits_and_recovery():
    tree = configuration({'action': 'continue', 'add-to-group': {'source-address': {'ipv4': 'DYN'}}})
    tree['firewall']['group'] = {'address-group': {'ipv4': {'DYN': {'dynamic': {}}}}}
    text = rendered(tree)
    assert 'ether type ip update @ipv4_address_group_DYN { ip saddr }' in text
    after = deepcopy(tree)
    after['firewall']['bridge']['forward']['filter']['rule']['10']['description'] = 'updated'
    delta = rendered(after, tree)
    assert 'flush chain bridge nvyr_filter bridge_forward' in delta
    assert 'destroy set bridge' not in delta
    assert 'destroy table bridge nvyr_filter' in rendered({}, tree)
    assert 'destroy table bridge nvyr_filter' in nftables_bridge.transaction({}, Schema.bundled().defaults(tree), recovery=True)[0]


def test_bridge_trace_and_packet_log_paths():
    assert firewall_trace.rule_path('nvyr_filter', 'bridge_prerouting', '10|test') == 'firewall bridge prerouting filter rule 10'
    _, pattern = select('firewall', family='bridge', hook='postrouting', stage='filter', rule='10')
    assert pattern.search('[bridge-POST-filter-10-D]')
