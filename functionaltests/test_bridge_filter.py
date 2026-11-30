"""Exercise switched frames and routed traffic in an isolated three-endpoint router."""

from contextlib import ExitStack
from copy import deepcopy
import json
import subprocess
from uuid import uuid4

import pytest

from nvyr.config_scripts import firewall
from nvyr.helpers import firewall_lists
from nvyr.helpers.dependencies import Dependencies
from nvyr.helpers.nftables_normalizer import normalize
from nvyr.modules import CommitContext
from nvyr.schema import Schema
from nvyr.tree import ReadOnlyTree


def run(*args, check=True, data=None):
    return subprocess.run(args, input=data, text=True, capture_output=True, check=check)


@pytest.fixture
def lab(monkeypatch, tmp_path):
    monkeypatch.setattr(firewall_lists, 'manager', firewall_lists.Manager(tmp_path / 'lists'))
    prefix = 'bf-' + uuid4().hex[:8]
    router, a, b, c = [prefix + role for role in ('r', 'a', 'b', 'c')]
    with ExitStack() as cleanup:
        for ns in (router, a, b, c):
            run('ip', 'netns', 'add', ns)
            cleanup.callback(run, 'ip', 'netns', 'delete', ns)
        for index in (1, 2):
            br = f'br{index}'
            run('ip', '-n', router, 'link', 'add', br, 'type', 'bridge')
            run('ip', '-n', router, 'link', 'set', br, 'up')
            run('ip', '-n', router, 'addr', 'add', f'192.0.{index}.1/24', 'dev', br)
        run('ip', 'netns', 'exec', router, 'sysctl', '-qw', 'net.ipv4.ip_forward=1')
        for ns, port, lan, host in ((a, 'left', 1, 2), (b, 'right', 1, 3), (c, 'other', 2, 2)):
            run('ip', '-n', router, 'link', 'add', port, 'type', 'veth', 'peer', 'name', 'eth0', 'netns', ns)
            run('ip', '-n', router, 'link', 'set', port, 'master', f'br{lan}', 'up')
            run('ip', '-n', ns, 'link', 'set', 'eth0', 'up')
            run('ip', '-n', ns, 'addr', 'add', f'192.0.{lan}.{host}/24', 'dev', 'eth0')
            run('ip', '-n', ns, '-6', 'addr', 'add', f'2001:db8:{lan}::{host}/64', 'dev', 'eth0', 'nodad')
            run('ip', '-n', ns, 'route', 'add', 'default', 'via', f'192.0.{lan}.1')
        yield router, a, b, c


def apply(router, tree, previous=None):
    schema = Schema.bundled()
    schema.validate_configuration(tree)
    config = ReadOnlyTree(schema.defaults(tree))
    before = ReadOnlyTree(schema.defaults(previous or {}))
    messages = []
    context = CommitContext(config, before, 'firewall', ('firewall',), previous_effective=before, report=messages.append,
                            state_directory=firewall_lists.manager.directory.parent, dependencies=Dependencies(schema))
    firewall.verify(config, context)
    generated = firewall.generate(config, context)
    rules = generated['rules']
    if rules:
        result = run('ip', 'netns', 'exec', router, 'nft', '-f', '-', data=rules, check=False)
        assert not result.returncode, result.stderr + rules
    firewall_lists.manager.publish(generated['list-cache'])
    return [str(message) for message in messages]


def packets(router, chain, number, family='bridge'):
    result = run('ip', 'netns', 'exec', router, 'nft', '-j', 'list', 'chain', family, 'nvyr_filter', chain)
    rule = next(entry['rule'] for entry in json.loads(result.stdout)['nftables']
                if entry.get('rule', {}).get('comment', '').startswith(f'{number}|'))
    return next(expr['counter']['packets'] for expr in rule['expr'] if 'counter' in expr)


def ping(ns, destination, allowed=True):
    result = run('ip', 'netns', 'exec', ns, 'ping', '-n', '-c', '1', '-W', '1', destination, check=False)
    assert result.returncode == (0 if allowed else 1), result.stdout + result.stderr


def test_switched_port_policy_and_routed_forward(lab):
    router, a, _, _ = lab
    peer, routed = '192.0.1.3', '192.0.2.2'
    ping(a, peer)
    ping(a, routed)
    rule = {'action': 'drop', 'counter': {}, 'inbound-bridge': ['br1'], 'outbound-bridge': ['br1'],
            'inbound-interface': ['left'], 'outbound-interface': ['right'],
            'ipv4': {'destination-address': {peer: {}}}}
    bridge = {'firewall': {'bridge': {'forward': {'filter': {'rule': {'10': rule}}}}}}
    apply(router, bridge)
    try:
        ping(a, peer, False)
        assert packets(router, 'bridge_forward', 10) == 1
        ping(a, '2001:db8:1::3')
        ping(a, routed)
        # Inter-subnet delivery traverses inet forward. The same-bridge ping still works after removing its rule.
        tree = {'firewall': {'ipv4': {'forward': {'filter': {'rule': {
            '20': {'action': 'drop', 'counter': {}, 'destination-address': {routed: {}}}}}}}}}
        apply(router, tree, bridge)
        ping(a, peer)
        ping(a, routed, False)
        assert packets(router, 'ipv4_forward', 20, 'inet') == 1
    finally:
        run('ip', 'netns', 'exec', router, 'nft', 'flush', 'ruleset')


def test_arp_and_family_scoped_groups(lab):
    router, a, _, _ = lab
    peer = '192.0.1.3'
    groups = {'match-group': {'ipv4': {'PORT': {'match': {'inbound-interface': True},
                                               'entry': {'1': {'inbound-interface': 'left'}}}}}}
    rules = {'10': {'action': 'drop', 'counter': {}, 'match-group': {'ipv4': 'PORT'}},
             '20': {'action': 'accept', 'counter': {}, 'arp': {'operation': 'request', 'target-address': peer}}}
    tree = {'firewall': {'group': groups, 'bridge': {'forward': {'filter': {'rule': rules}}}}}
    apply(router, tree)
    try:
        run('ip', '-n', a, 'neigh', 'flush', 'dev', 'eth0')
        ping(a, peer, False)
        assert packets(router, 'bridge_forward', 10) == 1
        assert packets(router, 'bridge_forward', 20) >= 1
        ping(a, '2001:db8:1::3')
        arp = {'firewall': {'bridge': {'forward': {'filter': {'rule': {
            '30': {'action': 'drop', 'counter': {}, 'arp': {'operation': 'request', 'target-address': peer}}}}}}}}
        apply(router, arp, tree)
        # Probe ARP itself: an unsolicited neighbor refresh can make ping succeed
        # from cache even while this rule correctly drops every matching request.
        probe = ('ip', 'netns', 'exec', a, 'arping', '-I', 'eth0', '-c', '1', '-w', '1', peer)
        assert run(*probe, check=False).returncode == 1
        assert packets(router, 'bridge_forward', 30) >= 1
        arp_group = {'match': {'inbound-bridge': True, 'arp': {'operation': True, 'target-address': True}},
                     'entry': {'1': {'inbound-bridge': 'br1', 'arp': {'operation': 'request', 'target-address': peer}}}}
        grouped = {'firewall': {'group': {'match-group': {'bridge': {'ARP': arp_group}}},
                   'bridge': {'forward': {'filter': {'rule': {'30': {
                       'action': 'drop', 'counter': {}, 'match-group': {'bridge': 'ARP'}}}}}}}}
        apply(router, grouped, arp)
        assert run(*probe, check=False).returncode == 1
        assert packets(router, 'bridge_forward', 30) >= 1
        listing = run('ip', 'netns', 'exec', router, 'nft', '-j', 'list', 'table', 'bridge', 'nvyr_filter')
        table = normalize(json.loads(listing.stdout), configuration=grouped)['tables']['bridge']['nvyr_filter']
        installed = table['sets']['bridge_match_group_ARP']
        assert installed['match-fields'] == ['inbound-bridge', 'arp-operation', 'arp-target-address'], installed
        apply(router, {}, grouped)
        assert run(*probe, check=False).returncode == 0
    finally:
        run('ip', 'netns', 'exec', router, 'nft', 'flush', 'ruleset')


def test_global_state_and_bridge_output(lab):
    router, a, _, _ = lab
    policy = {'established': {'action': 'accept'}, 'related': {'action': 'accept'}, 'invalid': {'action': 'drop'}}
    ip_drop = {'10': {'action': 'drop', 'ether-type': 'ipv4', 'counter': {}}}
    config = {'firewall': {'global-options': {'state-policy': policy}, 'bridge': {
        'output': {'filter': {'rule': {'30': {'arp': {'operation': 'request'}, 'action': 'accept', 'counter': {}}}}},
        'forward': {'filter': {'rule': {'5': {'action': 'accept', 'inbound-interface': ['left']}, **ip_drop}}}}}}
    apply(router, config)
    try:
        # A new request exits left-to-right through rule 5. Only the inherited
        # established verdict allows the reverse reply past the IPv4 drop.
        ping(a, '192.0.1.3')
        assert packets(router, 'bridge_forward', 10) == 0
        # Locally emitted ARP goes through bridge output even with global invalid drop.
        assert run('ip', 'netns', 'exec', router, 'arping', '-I', 'br1', '-c', '1',
                   '-w', '2', '192.0.1.2', check=False).returncode == 0
        assert packets(router, 'bridge_output', 30) >= 1
        output = run('ip', 'netns', 'exec', router, 'nft', 'list', 'chain', 'bridge',
                     'nvyr_filter', 'bridge_output').stdout
        assert 'established' in output and 'related' in output and 'invalid' not in output
    finally:
        run('ip', 'netns', 'exec', router, 'nft', 'flush', 'ruleset')


def test_global_reject_preserves_bridge_input_and_warns_on_fallback(lab):
    router, a, _, _ = lab
    peer = '192.0.1.3'
    tree = {'firewall': {'global-options': {'state-policy': {'established': {'action': 'reject'}}},
                        'bridge': {hook: {'filter': {}} for hook in ('input', 'forward', 'output')}}}
    warnings = apply(router, tree)
    for hook in ('input', 'forward', 'output'):
        listing = run('ip', 'netns', 'exec', router, 'nft', 'list', 'chain', 'bridge',
                      'nvyr_filter', f'bridge_{hook}').stdout
        assert ('reject' in listing) == (hook == 'input')
        if hook != 'input':
            assert 'drop' in listing
            assert any(f'bridge {hook}' in warning and 'established' in warning for warning in warnings)
    # The request crosses as new. Its established reply hits the fallback drop.
    ping(a, peer, False)
    apply(router, {}, tree)
    ping(a, peer)


def test_verdict_map_bridge_and_inet_on_same_ports(lab):
    router, a, b, _ = lab
    peer = '192.0.1.3'
    entry = {'inbound-interface': 'left', 'result': {'action': 'jump', 'jump-target': 'DENY'}}
    definition = {'match': {'inbound-interface': True}, 'result-type': 'verdict', 'entry': {'1': entry}}
    deny = {'rule': {'20': {'action': 'drop', 'counter': {}}}}
    previous = {}
    probe = ('ip', 'netns', 'exec', a, 'arping', '-I', 'eth0', '-c', '1', '-w', '1', peer)
    for family in ('inet', 'bridge'):
        # The same lookup key and verdict have different ARP behavior depending
        # on whether the operator explicitly selected both IP families or all frames.
        tree = {'firewall': {'group': {'map': {family: {'PORT': definition}}},
                'bridge': {'name': {'DENY': deny},
                           'forward': {'filter': {'rule': {'10': {'map': {family: 'PORT'}}}}}}}}
        if family == 'inet':
            tree['firewall']['inet'] = {'name': {'DENY': deny}}
        apply(router, tree, previous)
        assert run(*probe, check=False).returncode == (0 if family == 'inet' else 1)
        if family == 'inet':
            ping(a, peer, False)
            # Populate neighbor state before testing the IPv6 data packet, since
            # IPv6 neighbor discovery is itself IPv6 and also subject to policy.
            mac = json.loads(run('ip', '-n', b, '-j', 'link', 'show', 'eth0').stdout)[0]['address']
            run('ip', '-n', a, '-6', 'neigh', 'replace', '2001:db8:1::3', 'lladdr', mac, 'dev', 'eth0')
            ping(a, '2001:db8:1::3', False)
        assert packets(router, 'bridge_name_DENY', 20) >= 1
        previous = tree
    apply(router, {}, previous)
    ping(a, peer)


def test_list_replacement_and_atomic_rollback(lab, tmp_path):
    router, a, _, _ = lab
    source = tmp_path / 'members'
    source.write_text('192.0.1.3\n')
    tree = {'firewall': {'group': {'address-group': {'ipv4': {'DENIED': {
            'from-list': {'BLOCK': {'source': str(source)}}}}}},
            'bridge': {'forward': {'filter': {'rule': {'10': {'action': 'drop', 'counter': {},
                        'ipv4': {'destination-address-group': 'DENIED'}}}}}}}}
    apply(router, tree)
    ping(a, '192.0.1.3', False)
    for family in ('inet', 'bridge'):
        assert '192.0.1.3' in run('ip', 'netns', 'exec', router, 'nft', 'list', 'set',
                                  family, 'nvyr_filter', 'ipv4_address_group_DENIED').stdout
    # An error in the inet half must roll back an earlier bridge flush in the same transaction.
    failure = run('ip', 'netns', 'exec', router, 'nft', '-f', '-', check=False,
                  data='flush chain bridge nvyr_filter bridge_forward\nflush chain inet nvyr_filter does_not_exist\n')
    assert failure.returncode
    ping(a, '192.0.1.3', False)
    assert packets(router, 'bridge_forward', 10) == 2
    other = tmp_path / 'replacement'
    other.write_text('192.0.1.99\n')
    after = deepcopy(tree)
    after['firewall']['group']['address-group']['ipv4']['DENIED']['from-list']['BLOCK']['source'] = str(other)
    apply(router, after, tree)
    ping(a, '192.0.1.3')
    for family in ('inet', 'bridge'):
        listing = run('ip', 'netns', 'exec', router, 'nft', 'list', 'set', family,
                      'nvyr_filter', 'ipv4_address_group_DENIED').stdout
        assert '192.0.1.99' in listing and '192.0.1.3' not in listing
    apply(router, tree, after)
    ping(a, '192.0.1.3', False)


def test_csv_jump_target_is_local_to_each_table(lab, tmp_path):
    router, a, _, _ = lab
    source = tmp_path / 'policy.csv'
    source.write_text('192.0.1.2,jump,DENY\n')
    definition = {'match': {'source-address': True}, 'result-type': 'verdict', 'from-csv': {
        'POLICY': {'source': str(source), 'column': {
            'source-address': '1', 'result': {'action': '2', 'jump-target': '3'}}}}}
    target = {'DENY': {'rule': {'20': {'action': 'drop', 'counter': {}}}}}
    tree = {'firewall': {'group': {'map': {'ipv4': {'CLIENTS': definition}}},
                         'ipv4': {'name': target, 'forward': {'filter': {'rule': {'10': {'map': 'CLIENTS'}}}}},
                         'bridge': {'name': target, 'forward': {'filter': {'rule': {
                             '10': {'map': {'ipv4': 'CLIENTS'}}}}}}}}
    apply(router, tree)
    ping(a, '192.0.1.3', False)
    ping(a, '192.0.2.2', False)

    after = deepcopy(tree)
    del after['firewall']['bridge']['name']
    messages = apply(router, after, tree)
    assert any('skipping bridge entries jumping to DENY' in message for message in messages)
    ping(a, '192.0.1.3')
    ping(a, '192.0.2.2', False)
    assert packets(router, 'ipv4_name_DENY', 20, 'inet') >= 1


def test_vlan_selectivity_and_recreated_port(lab):
    router, a, b, _ = lab
    # Install the rule before either VLAN exists. Keep both VLANs on the same
    # pair of physical bridge ports so the VLAN field is the distinguishing match.
    rule = {'action': 'drop', 'counter': {}, 'outbound-interface': ['right'],
            'vlan': {'id': '20'}, 'ipv4': {'dscp': ['0']}}
    tree = {'firewall': {'bridge': {'forward': {'filter': {'rule': {'10': rule}}}}}}
    apply(router, tree)
    try:
        for ns, host in ((a, 2), (b, 3)):
            for vid in (10, 20):
                device = f'vlan{vid}'
                run('ip', '-n', ns, 'link', 'add', 'link', 'eth0', 'name', device, 'type', 'vlan', 'id', str(vid))
                run('ip', '-n', ns, 'link', 'set', device, 'up')
                run('ip', '-n', ns, 'addr', 'add', f'198.18.{vid}.{host}/24', 'dev', device)
        ping(a, '198.18.10.3')
        ping(a, '198.18.20.3', False)
        assert packets(router, 'bridge_forward', 10) == 1
        ping(a, '192.0.1.3')
        # Recreate the right port with a new ifindex, as when Podman recreates
        # a container. The installed policy should immediately cover that port.
        run('ip', '-n', router, 'link', 'delete', 'right')
        run('ip', '-n', router, 'link', 'add', 'right', 'type', 'veth', 'peer', 'name', 'eth0', 'netns', b)
        run('ip', '-n', router, 'link', 'set', 'right', 'master', 'br1', 'up')
        run('ip', '-n', b, 'link', 'set', 'eth0', 'up')
        run('ip', '-n', b, 'link', 'add', 'link', 'eth0', 'name', 'vlan20', 'type', 'vlan', 'id', '20')
        run('ip', '-n', b, 'link', 'set', 'vlan20', 'up')
        run('ip', '-n', b, 'addr', 'add', '198.18.20.3/24', 'dev', 'vlan20')
        run('ip', '-n', a, 'neigh', 'flush', 'dev', 'vlan20')
        ping(a, '198.18.20.3', False)
        assert packets(router, 'bridge_forward', 10) == 2
        # Selecting the VLAN through an IPv4 group's key must inspect the
        # encapsulated EtherType just as an inline VLAN match does.
        grouped = {'firewall': {'group': {'match-group': {'ipv4': {'TAG': {
            'match': {'vlan': {'id': True}}, 'entry': {'1': {'vlan': {'id': '20'}}}}}}},
            'bridge': {'forward': {'filter': {'rule': {'10': {
                'counter': {}, 'action': 'drop', 'match-group': {'ipv4': 'TAG'}}}}}}}}
        apply(router, grouped, tree)
        ping(a, '198.18.20.3', False)
        assert packets(router, 'bridge_forward', 10) == 1
        listing = run('ip', 'netns', 'exec', router, 'nft', '-j', 'list', 'table', 'bridge', 'nvyr_filter')
        table = normalize(json.loads(listing.stdout), configuration=grouped)['tables']['bridge']['nvyr_filter']
        installed = next(rule for rule in table['chains']['bridge_forward']['rules'] if rule.get('number') == '10')
        assert installed['match-group'] == 'TAG' and 'unsupported' not in installed, installed
        apply(router, {}, grouped)
        ping(a, '198.18.20.3')
    finally:
        run('ip', 'netns', 'exec', router, 'nft', 'flush', 'ruleset')
