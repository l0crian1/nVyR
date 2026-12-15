"""nftables netdev port mirroring. Tunnel objects belong to the source rule."""

import ipaddress
import subprocess

from nvyr.errors import RouterError, ValidationError
from nvyr.helpers import nftables_formatters as nft
from nvyr.tree import lookup


TABLE = 'netdev nvyr_mirror'
OWNER = 'port-mirroring'


def chains(configuration):
    for interface, hooks in configuration.get('interface', {}).items():
        for direction, chain in hooks.items():
            numbered = sorted(chain.get('rule', {}).items(), key=lambda item: int(item[0]))
            yield interface, direction, chain_name(interface, direction), numbered


def rules(configuration):
    for interface, direction, _, numbered in chains(configuration):
        for number, rule in numbered:
            yield interface, direction, number, rule


def chain_name(interface, direction):
    return f'{direction}_{interface.encode().hex()}'


def object_name(name):
    return 'er_' + name.encode().hex()


def family(values, *, keyed=(), fallback='inet'):
    """Resolve the IP header used by address, DSCP and per-address lookups."""
    families = set()
    for row in values:
        for key in ('source-address', 'destination-address'):
            addresses = row.get(key, ())
            for value in ((addresses,) if isinstance(addresses, str) else addresses):
                families.add('ipv' + str(ipaddress.ip_interface(value).version))
        ether = lookup(row, ('vlan', 'ether-type'), row.get('ether-type', ''))
        literal = {'ipv4': 'ipv4', 'ipv6': 'ipv6', '0x0800': 'ipv4', '0x86dd': 'ipv6'}.get(ether.lower())
        if literal:
            families.add(literal)
    # One typed expression cannot extract both the IPv4 and IPv6 version of a key.
    if len(families) > 1:
        raise ValidationError('Conflicting IP families in port-mirroring match')
    # A typed lookup needs an unambiguous packet header even without literal addresses.
    if not families and fallback == 'inet' and set(keyed) & {'source-address', 'destination-address', 'dscp'}:
        raise ValidationError('Specify an IP address or IP EtherType for a family-specific port-mirroring lookup')
    return next(iter(families), fallback)


def rules_family(rule):
    fields = set(rule.get('limit', {}).get('per', '').split(','))
    return family([rule], keyed=fields | rule.keys())


def map_family(mapping, fallback='inet'):
    fields = set(nft.nft_group_fields(mapping))
    if not fields & {'source-address', 'destination-address', 'dscp'}:
        return 'inet'
    return family(mapping.get('entry', {}).values(), keyed=fields, fallback=fallback)


def tunnel_family(tunnel):
    return 'ipv' + str(ipaddress.ip_address(tunnel['remote-address']).version)


def map_tunnels(mapping):
    return [result['erspan'] for result in nft.nft_map_results(mapping)]


def transmitter(configuration, target):
    if 'interface' in target:
        return target['interface']
    if 'erspan-map' in target:
        names = map_tunnels(configuration['erspan-map'][target['erspan-map']])
        if not names:
            return None
        name = names[0]
    else:
        name = target['erspan']
    outer = tunnel_family(configuration['erspan'][name])
    return next(dev for dev, options in configuration['erspan-interface'].items() if options['outer-family'] == outer)


def destinations(configuration):
    names = set()
    for _, _, _, rule in rules(configuration):
        if 'disable' in rule:
            continue
        for key in ('dup', 'fwd-target'):
            if key in rule:
                name = transmitter(configuration, rule[key])
                if name:
                    names.add(name)
    return names


def links(configuration):
    result = {}
    for name, profile in configuration.get('erspan-interface', {}).items():
        kind = 'erspan' if profile['outer-family'] == 'ipv4' else 'ip6erspan'
        attrs = {'mtu': int(profile['mtu'])} if 'mtu' in profile else {}
        result[name] = {'kind': kind, 'attributes': attrs}
    return result


def tunnel_definition(name, profile):
    header = 'ip' if tunnel_family(profile) == 'ipv4' else 'ip6'
    lines = [f'tunnel {object_name(name)} {{', f' id {profile["session-id"]};',
             f' {header} daddr {profile["remote-address"]};']
    if 'source-address' in profile:
        lines.append(f' {header} saddr {profile["source-address"]};')
    if 'ttl' in profile:
        lines.append(f' ttl {profile["ttl"]};')
    if 'type-ii' in profile:
        lines.append(f' erspan {{ version 1; index {profile["type-ii"]["index"]}; }};')
    else:
        options = profile['type-iii']
        lines.append(f' erspan {{ version 2; direction {options["direction"]}; id {options["hardware-id"]}; }};')
    return '\n'.join([*lines, '}'])


def entry_key(fields, entry):
    return nft.nft_learned_member(fields, {field: nft.nft_field_value(entry, field) for field in fields})


def tunnel_lookup(configuration, target, scope):
    if 'erspan' in target:
        return [f'tunnel name "{object_name(target["erspan"])}"']
    if 'erspan-map' not in target:
        return []
    mapping = configuration['erspan-map'][target['erspan-map']]
    fields = nft.nft_group_fields(mapping)
    entries = []
    for entry in mapping.get('entry', {}).values():
        key = entry_key(fields, entry)
        entries.append(f'{key} : "{object_name(entry["result"]["erspan"])}"')
    default = mapping.get('default-result')
    if default:
        entries.append(f'* : "{object_name(default["erspan"])}"')
    family_name = map_family(mapping, scope)
    guard = nft.nft_group_guard(family_name, fields).strip()
    expression = nft.nft_group_lookup(family_name, mapping)
    return ([guard] if guard else []) + [f'tunnel name {expression} map {{ {", ".join(entries)} }}']


def rule_expression(configuration, indices, hook, number, rule):
    family_name = rules_family(rule)
    selectors = []
    if 'sample' in rule:
        interval = int(rule['sample']['every'])
        selectors.append(f'numgen inc mod {interval} == {interval - 1}')
    selectors.extend(nft.nft_rule_limits(family_name, hook, number, rule))
    matches = {key: value for key, value in rule.items() if key != 'counter'}
    parts = nft.nft_match_statements(family_name, matches, '', limits=selectors)
    count = 'counter' in rule
    for key, operation in (('dup', 'dup'), ('fwd-target', 'fwd')):
        if key not in rule:
            continue
        target = rule[key]
        dev = transmitter(configuration, target)
        if not dev:
            # An empty map ends evaluation here. A preceding dup still took effect.
            if key == 'fwd-target' and 'dup' in rule:
                break
            return ''
        parts.extend(tunnel_lookup(configuration, target, family_name))
        if count:
            parts.append('counter')
            count = False
        # Zero cannot refer to a Linux device. As for an unplugged destination,
        # dup leaves the original alone and fwd consumes it.
        parts.append(f'{operation} to {indices.get(dev) or 0}')
    if count:
        parts.append('counter')
    if rule.get('action') in ('drop', 'accept'):
        parts.append(rule['action'])
    if not parts:
        parts.append('continue')
    parts.append(f'comment "rule {number}"')
    return ' '.join(parts)


def meters(configuration):
    for interface, direction, number, rule in rules(configuration):
        options = rule.get('limit', {})
        if 'per' in options and 'disable' not in rule:
            chain = chain_name(interface, direction)
            scope = rules_family(rule)
            name = nft.nft_limit_name(f'{scope}_{chain}', number, 'limit')
            yield nft.nft_limit_set(name, scope, options)


def render(configuration, indices):
    from nvyr.helpers import template

    return template.render('firewall/port-mirroring.nft.j2', {'configuration': configuration, 'indices': indices,
                                                             'table': TABLE}).rstrip() + '\n'


def install(configuration, indices, *, check=False):
    argv = ['nft', *(['-c'] if check else []), '-f', '-']
    result = subprocess.run(argv, input=render(configuration, indices), text=True, capture_output=True)
    if result.returncode:
        raise RouterError(result.stderr.strip())
