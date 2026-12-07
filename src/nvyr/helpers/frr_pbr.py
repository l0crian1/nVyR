"""Policy-routing commands and ownership in the integrated FRR configuration."""

import re
from ipaddress import ip_address, ip_network

from nvyr.helpers.frr_interface_protocol import InterfaceProtocol


def member_command(member):
    words = ['nexthop']
    if 'address' in member:
        words.append(str(ip_address(member['address'])))
    if 'interface' in member:
        words.append(member['interface'])
    if 'onlink' in member:
        words.append('onlink')
    if 'next-hop-vrf' in member:
        words.extend(('nexthop-vrf', member['next-hop-vrf']))
    if 'weight' in member:
        words.extend(('weight', str(int(member['weight']))))
    return ' '.join(words)


def rule_commands(rule):
    match = rule.get('match', {})
    for field, native in (('source-address', 'src-ip'), ('destination-address', 'dst-ip')):
        if field in match:
            yield f'match {native} {ip_network(match[field])}'
    if 'protocol' in match:
        yield 'match ip-protocol ' + match['protocol']
    if 'packet-mark' in match:
        yield f'match mark {int(match["packet-mark"])}'

    action, value = next(iter(rule['set'].items()))
    if action in ('vrf', 'next-hop-group'):
        native = 'nexthop-group' if action == 'next-hop-group' else 'vrf'
        yield f'set {native} {value}'
    elif action == 'blackhole':
        yield 'set nexthop blackhole'
    else:
        target, options = next(iter(value.items()))
        words = ['set', 'nexthop', str(ip_address(target)) if action == 'next-hop' else target]
        if 'interface' in options:
            words.append(options['interface'])
        if options.get('next-hop-vrf', 'default') != 'default':
            words.extend(('nexthop-vrf', options['next-hop-vrf']))
        yield ' '.join(words)


class Pbr(InterfaceProtocol):
    process = re.compile(r'(?:pbr-map \S+ seq \d+|nexthop-group \S+)')
    interface_prefix = 'pbr-policy '

    def normalize(self, commands, interface):
        return sorted(commands)


adapter = Pbr()
