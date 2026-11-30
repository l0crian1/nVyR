"""Bridge hook policy and table-local objects, including copies of referenced IP groups."""

from collections import defaultdict

from nvyr.errors import ValidationError, Warning
from nvyr.helpers import nftables_formatters as nft
from nvyr.tree import lookup


HOOKS = ('prerouting', 'input', 'forward', 'output', 'postrouting')
REJECT_HOOKS = {'prerouting', 'input'}
GROUP_NAMES = {'map': nft.nft_map_name, 'match-group': nft.nft_match_group_name}


def chains(configuration):
    bridge = lookup(configuration, ('firewall', 'bridge'), {})
    for hook in HOOKS:
        if 'filter' in bridge.get(hook, {}):
            yield hook, (hook, 'filter'), bridge[hook]['filter']
    for name, chain in bridge.get('name', {}).items():
        yield 'name_' + name, ('name', name), chain


def rule_view(rule, path, groups):
    """Resolve the packet family separately from the table that owns each lookup."""
    flat = dict(rule)
    excluded = dict(flat.pop('not', {}))
    scopes = set()
    references = []
    for family in ('ipv4', 'ipv6'):
        if family in flat:
            scopes.add(family)
            matches = dict(flat.pop(family))
            excluded.update(matches.pop('not', {}))
            if 'hop-limit' in matches:
                matches['ttl'] = matches.pop('hop-limit')
            flat.update(matches)
    update = dict(flat.get('add-to-group', {}))
    for kind, location in (('map', flat), ('match-group', flat), ('match-group', update)):
        if kind not in location:
            continue
        values = dict(location[kind])
        negative = values.pop('not', {})
        # A qualified reference without a family and name would silently match everything.
        if not values and not negative:
            raise ValidationError(f'{path}: {kind} requires a family and group name')
        location.pop(kind)
        for options, target in ((values, location), (negative, excluded)):
            # One lookup per polarity, with the family selected explicitly in the CLI.
            if len(options) > 1:
                raise ValidationError(f'{path}: select one {kind} family per lookup')
            if not options:
                continue
            family, name = next(iter(options.items()))
            scopes.add(family)
            references.append((kind, family, name))
            if family == 'bridge':
                match = group_definition(groups, kind, family, name).get('match', {})
                scopes.update(scope for scope in ('ipv4', 'ipv6') if scope in match)
            target[kind] = GROUP_NAMES[kind](family, name)
    if 'add-to-group' in flat:
        for field in ('source-address', 'destination-address'):
            if field in update:
                # Each packet address can be learned into one family-specific target.
                if len(update[field]) != 1:
                    raise ValidationError(f'{path}: select one address group for {field}')
                family, name = next(iter(update[field].items()))
                scopes.add(family)
                references.append(('address-group', family, name))
                update[field] = name
        flat['add-to-group'] = update
    if excluded:
        flat['not'] = excluded

    concrete = scopes & {'ipv4', 'ipv6'}
    # A frame cannot satisfy a mixture of IPv4 and IPv6 references.
    if len(concrete) > 1:
        raise ValidationError(f'{path}: a bridge rule can select only one IP family')
    family = next(iter(concrete), 'inet' if 'inet' in scopes else 'bridge')
    guards = {'ipv4': 'ip', 'ipv6': 'ip6', 'inet': '{ ip, ip6 }'}
    tagged = ('vlan' in flat or flat.get('ether-type', '').lower() in ('vlan', '802.1ad', '0x8100', '0x88a8')
              or any('vlan' in group_definition(groups, *ref).get('match', {}) for ref in references if ref[0] in GROUP_NAMES))
    header = 'vlan type ' if tagged else 'ether type '
    guard = header + guards[family] if family in guards else ''
    for matches in (flat, excluded):
        for reference, (kind, _) in nft.NFT_SINGLETON_REFERENCES.items():
            if reference in matches:
                scope = family if kind in ('address-group', 'domain-group') else None
                references.append((kind, scope, matches[reference]))
        if 'icmp-group' in matches:
            references.append(('icmp-group', family, matches['icmp-group']))
    for kind, field in (('limit-group', 'limit'), ('quota-group', 'quota'), ('counter-group', 'counter')):
        if 'group' in flat.get(field, {}):
            references.append((kind, 'inet' if kind == 'limit-group' else None, flat[field]['group']))
    return flat, family, guard, references


def group_key(kind, family, name, definition):
    if kind in GROUP_NAMES:
        return ('map' if kind == 'map' else 'set', GROUP_NAMES[kind](family, name))
    if kind == 'icmp-group':
        return 'set', nft.nft_icmp_group_name(family, name)
    if kind == 'limit-group':
        return ('set' if 'per' in definition else 'limit', nft.nft_limit_group_name(family, name))
    if kind == 'counter-group':
        return 'counter', nft.nft_counter_group_name(name)
    if kind == 'quota-group':
        return 'quota', nft.nft_quota_group_name(name)
    return 'set', nft.nft_singleton_name(kind, family, name)


def table_families(key, inet_rebuild, bridge_rebuild):
    """External membership is table-local. None selects every installed inet copy."""
    if not key[1].startswith(('bridge_map_', 'bridge_match_group_')) and (inet_rebuild is None or key in inet_rebuild):
        yield 'inet'
    if key in bridge_rebuild:
        yield 'bridge'


def group_definition(groups, kind, family, name):
    definitions = groups.get(kind, {})
    if family:
        definitions = definitions.get(family, {})
    return definitions.get(name, {})


def references(configuration):
    groups = lookup(configuration, ('firewall', 'group'), {})
    refs = {(kind, 'bridge', name) for kind in GROUP_NAMES for name in groups.get(kind, {}).get('bridge', {})}
    for _, path, chain in chains(configuration):
        for number, rule in chain.get('rule', {}).items():
            if 'disable' not in rule:
                refs.update(rule_view(rule, ' '.join((*path, 'rule', number)), groups)[3])
    return {group_key(*ref, group_definition(groups, *ref)): ref for ref in refs}


def objects(configuration, log_groups, consumers):
    """Render objects separately so unrelated commits preserve counters and learned sets."""
    groups = lookup(configuration, ('firewall', 'group'), {})
    options = lookup(configuration, ('firewall', 'global-options'), {})
    result = {}
    refs = references(configuration)
    if not refs and not lookup(configuration, ('firewall', 'bridge'), {}):
        return result
    for key, (kind, family, name) in refs.items():
        definition = group_definition(groups, kind, family, name)
        if kind == 'map':
            result[key] = nft.nft_map(family, name, definition, options, chain_family='bridge')
        elif kind == 'match-group':
            result[key] = nft.nft_match_group(family, name, definition, options)
        elif kind == 'icmp-group':
            result[key] = nft.nft_icmp_group(family, name, definition, options)
        elif kind in ('counter-group', 'quota-group', 'limit-group'):
            result[key] = nft.nft_named_state(groups, {key}, options)
        else:
            result[key] = nft.nft_singleton_group(kind, family, name, definition, options, groups)

    sets = group_catalog(groups, 'match-group')
    maps = group_catalog(groups, 'map')
    for hook, path, chain in chains(configuration):
        name = 'bridge_' + hook
        lines = [f'chain {name} {{']
        if path[0] != 'name':
            lines.append(f'    type filter hook {hook} priority 0; policy accept;')
            policy = state_policy(options, hook)
            if policy:
                lines.append(policy)
        for number, raw in sorted(chain.get('rule', {}).items(), key=lambda item: int(item[0])):
            if 'disable' in raw:
                continue
            rule, family, guard, rule_refs = rule_view(raw, ' '.join((*path, 'rule', number)), groups)
            for ref in rule_refs:
                kind, scope, group = ref
                key = group_key(kind, scope, group, group_definition(groups, *ref))
                consumers[key].add(('chain', name))
            for kind, suffix in nft.NFT_RULE_LIMIT_PATHS.items():
                limit = lookup(rule, suffix, {})
                if 'per' in limit:
                    native = nft.nft_limit_name(name, number, kind)
                    result['set', native] = nft.nft_limit_set(native, family, limit, timed=kind == 'limit')
                    consumers['set', native].add(('chain', name))
            lines.append('    ' + nft.nft_rule(family, hook, number, rule, options, maps, sets,
                         lookup(groups, ('limit-group', 'inet'), {}), lookup(groups, ('icmp-group', family), {}),
                         log_groups=log_groups, chain_family='bridge', guard=guard))
        lines.extend(('    ' + nft.nft_default_rule('bridge', hook, chain, options), '}'))
        result['chain', name] = '\n'.join(lines)
    return result


def transaction(before, after, *, recovery=False, log_groups=None, old_logs=None, table='nvyr_filter'):
    """Release rules before replacing referenced objects in the same nft batch."""
    consumers = defaultdict(set)
    old = {} if recovery else objects(before, old_logs, consumers)
    new = objects(after, log_groups, consumers)
    header = f'bridge {table}'
    if not new:
        return (f'\ndestroy table {header}\n' if old or recovery else ''), set()
    if recovery:
        remove, rebuild = set(), set(new)
    else:
        changed = {key for key in old.keys() | new.keys() if old.get(key) != new.get(key)}
        remove, rebuild = changed & old.keys(), changed & new.keys()
        # Imported map elements can hold jump references absent from saved config.
        if any(kind == 'chain' and name.startswith('bridge_name_') for kind, name in old.keys() - new.keys()):
            for name, definition in group_catalog(lookup(before, ('firewall', 'group'), {}), 'map').items():
                key = ('map', name)
                if key in old and 'from-csv' in definition:
                    remove.add(key)
                    if key in new:
                        rebuild.add(key)
        # Chains keep their identity when flushed, so only consumers of replaced
        # sets, maps or state objects need to release and reacquire references.
        dependent = {chain for key in remove for chain in consumers[key]}
        remove.update(dependent & old.keys())
        rebuild.update(dependent & new.keys())
    if not (remove or rebuild):
        return '', set()
    lines = [f'destroy table {header}'] if recovery else []
    lines.append(f'add table {header}')
    lines.extend(f'flush chain {header} {name}' for kind, name in sorted(remove) if kind == 'chain')
    lines.extend(f'destroy {kind} {header} {name}' for kind, name in sorted(remove)
                 if kind != 'chain')
    lines.extend(f'destroy chain {header} {name}' for kind, name in sorted(remove - new.keys()) if kind == 'chain')
    lines.extend(f'add chain {header} {name}' for kind, name in sorted(rebuild)
                 if kind == 'chain' and name.startswith('bridge_name_'))
    lines.append(f'table {header} {{')
    for key in sorted(rebuild, key=lambda key: (key[0] == 'chain', key)):
        lines.append(new[key])
    lines.append('}')
    return '\n' + '\n'.join(lines) + '\n', rebuild


def group_catalog(groups, kind):
    return {GROUP_NAMES[kind](family, name): definition for family, definitions in groups.get(kind, {}).items()
            for name, definition in definitions.items()}


def state_policy(options, hook, report=None):
    if hook not in ('input', 'forward', 'output'):
        return ''
    policies = dict(options.get('state-policy', {}))
    if hook == 'output':
        policies.pop('invalid', None)
    for state, policy in policies.items():
        if policy['action'] == 'reject' and hook not in REJECT_HOOKS:
            policies[state] = {'action': 'drop'}
            if report:
                report(Warning(f'firewall bridge {hook}: using drop for global {state} action reject; '
                               'this hook cannot send a rejection'))
    return nft.nft_state_policy(policies, options)


def verify(configuration, context, *, map_target=None):
    from nvyr.config_scripts.firewall import verify_rule
    from nvyr.helpers.nftables_connection import verify_connection

    groups = lookup(configuration, ('firewall', 'group'), {})
    named = lookup(configuration, ('firewall', 'bridge', 'name'), {})
    options = lookup(configuration, ('firewall', 'global-options'), {})
    maps = group_catalog(groups, 'map')
    sets = group_catalog(groups, 'match-group')
    scoped_groups = {family: {**groups, 'match-group': {family: sets},
                              'limit-group': {family: lookup(groups, ('limit-group', 'inet'), {})}}
                     for family in ('bridge', 'inet', 'ipv4', 'ipv6')}
    children = defaultdict(set)
    restrictions = defaultdict(list)
    for owner, suffix, chain in chains(configuration):
        path = ('firewall', 'bridge', *suffix)
        if suffix[0] != 'name':
            state_policy(options, owner, getattr(context, 'report', None))
        if chain.get('default-action') == 'reject':
            restrictions[owner].append((REJECT_HOOKS, ' '.join(path) + ' default-action reject'))
        for number, raw in chain.get('rule', {}).items():
            # Disabled rules do not consume any packet fields or group objects.
            if 'disable' in raw:
                continue
            label = ' '.join((*path, 'rule', number))
            rule, family, guard, _ = rule_view(raw, label, groups)
            # ARP fields and IP headers cannot both match one payload.
            if 'arp' in rule and (guard or not rule['arp']):
                raise ValidationError(f'{label}: arp requires ARP fields and an ARP payload')
            # An explicit EtherType must agree with the implied payload.
            ether = rule.get('ether-type')
            expected = {'ipv4': {'ipv4', '0x0800'}, 'ipv6': {'ipv6', '0x86dd'},
                        'inet': {'ipv4', 'ipv6', '0x0800', '0x86dd'}}.get(family)
            if 'arp' in rule:
                expected = {'arp', '0x0806'}
            if ether and expected and ether.lower() not in expected | {'vlan', '802.1ad', '0x8100', '0x88a8'}:
                raise ValidationError(f'{label}: ether-type conflicts with the selected payload')

            # Existing address/transport checks resolve qualified names in this rule's packet family.
            validation_path = ('firewall', family, *suffix, 'rule', number)
            verify_rule(rule, validation_path, named, maps=maps, match_groups=sets, groups=scoped_groups[family])
            selected = maps.get(rule.get('map'))
            positive = sets.get(rule.get('match-group'))
            negative = sets.get(rule.get('not', {}).get('match-group'))
            update = sets.get(rule.get('add-to-group', {}).get('match-group'))
            verify_connection(rule, validation_path, mapping=selected, match_group=positive, excluded_group=negative,
                              update_group=update, accounting='connection-accounting' in options)
            fields = nft.nft_present_fields(rule) | nft.nft_present_fields(rule, negative=True)
            for field in ('inbound-interface', 'outbound-interface'):
                if any(field + '-group' in match for match in (rule, rule.get('not', {}))):
                    fields.add(field)
            for definition in (selected, positive, negative, update):
                fields.update(nft.nft_group_fields(definition or {}))
            # Group keys can imply an ARP header just as a direct match can.
            if guard and any(field.startswith('arp-') for field in fields):
                raise ValidationError(f'{label}: ARP lookup fields conflict with the selected IP payload')
            for limit in (rule.get('connection', {}).get('limit', {}), rule.get('limit', {})):
                if 'group' in limit:
                    limit = groups['limit-group']['inet'][limit['group']]
                fields.update(limit.get('per', '').split(','))
            # Input and output metadata must be available in every calling hook.
            if any(field.startswith('outbound-') for field in fields):
                restrictions[owner].append(({'forward', 'output', 'postrouting'}, label + ' outbound match'))
            if any(field.startswith('inbound-') for field in fields):
                restrictions[owner].append(({'forward', 'input', 'prerouting'}, label + ' inbound match'))
            if rule.get('action') == 'reject':
                restrictions[owner].append((REJECT_HOOKS, label + ' reject'))
            if 'jump-target' in rule:
                children[owner].add(rule['jump-target'])
            if selected:
                for result in nft.nft_map_results(selected):
                    if 'jump-target' in result:
                        children[owner].add(result['jump-target'])
                # Validate each distinct external jump against its actual callers.
                if map_target and rule['map'] == map_target[0]:
                    children[owner].add(map_target[1])
        # A map copied from another family must have the same jump target in the bridge table.
        if children[owner] - named.keys():
            raise ValidationError(f'{" ".join(path)}: missing bridge chain ' + ', '.join(sorted(children[owner] - named.keys())))

    for hook in HOOKS:
        seen = set()
        pending = [hook]
        while pending:
            chain = pending.pop()
            if chain in seen:
                continue
            seen.add(chain)
            for allowed, label in restrictions[chain]:
                # Named chains inherit the hook of each reachable caller.
                if hook not in allowed:
                    raise ValidationError(f'{label} is unavailable in bridge {hook}')
            pending.extend('name_' + name for name in children[chain])
