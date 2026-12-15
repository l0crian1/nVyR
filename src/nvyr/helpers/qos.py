"""Compile nVyR QoS policies to Linux traffic-control operations."""

from collections import defaultdict
from graphlib import CycleError, TopologicalSorter
import re

from nvyr.errors import ValidationError
from nvyr.helpers import interfaces
from nvyr.helpers.validators import DSCP_VALUES


MAJOR = '7a01:'
ROOT = MAJOR + 'ffff'
INGRESS_PREF = '31600'


def quantity(value):
    digits, unit = re.fullmatch(r'(\d+)([a-z]+)', value).groups()
    scale = {'bit': 1, 'kbit': 1000, 'mbit': 1000000, 'gbit': 1000000000,
             'byte': 1, 'kbyte': 1024, 'mbyte': 1048576}
    return int(digits) * scale[unit]


def mark_number(value):
    return int(value, 16 if value.lower().startswith('0x') else 10)


def classid(number):
    return MAJOR + format(int(number), 'x')


def verify_units(path, options):
    # tc converts bit rates to whole bytes per second; a smaller rate becomes zero.
    for field in ('bandwidth', 'ceiling'):
        if field in options and quantity(options[field]) < 8:
            raise ValidationError(f'{path}: {field} must be at least 8bit')

    # TC represents bucket sizes as unsigned 32-bit byte counts.
    for field in ('burst', 'ceiling-burst'):
        if field in options and quantity(options[field]) > 0xffffffff:
            raise ValidationError(f'{path}: {field} exceeds 4294967295 bytes')


def class_order(classes):
    graph = {}
    for number in sorted(classes, key=int):
        entry = classes[number]
        graph[number] = [entry['parent']] if 'parent' in entry else []
    try:
        return tuple(TopologicalSorter(graph).static_order())
    except CycleError as error:
        raise ValidationError('QoS class parents form a cycle: ' + ' -> '.join(error.args[1])) from error


def verify_shaper(name, policy):
    classes = policy.get('class', {})
    parents = {entry['parent'] for entry in classes.values() if 'parent' in entry}
    leaves = classes.keys() - parents
    # Unmatched packets must always have a usable leaf, including on a new policy.
    if policy.get('default-class') not in leaves:
        raise ValidationError(f'{name}: default-class must identify a leaf class')
    # Every parent in the hierarchy must be defined before sorting it.
    if parents - classes.keys():
        raise ValidationError(f'{name}: unknown parent class ' + ', '.join(sorted(parents - classes.keys())))
    totals = defaultdict(int)
    limits = {None: quantity(policy['bandwidth'])}
    rates = limits.copy()
    for number in class_order(classes):
        entry = classes[number]
        parent = entry.get('parent')
        # HTB needs a positive guaranteed rate on every class.
        if 'bandwidth' not in entry:
            raise ValidationError(f'{name} class {number}: bandwidth is required')
        verify_units(f'{name} class {number}', entry)
        rate = quantity(entry['bandwidth'])
        maximum = quantity(entry.get('ceiling', entry['bandwidth']))
        # A class cannot borrow below its guarantee or above its parent's ceiling.
        if not rate <= maximum <= limits[parent]:
            raise ValidationError(f'{name} class {number}: ceiling must be between bandwidth and the parent ceiling')
        rates[number], limits[number] = rate, maximum
        totals[parent] += rate
        queue = entry.get('queue', {})
        # Only leaves enqueue packets, and each leaf has one discipline.
        if queue and (number in parents or len(queue) != 1):
            raise ValidationError(f'{name} class {number}: select one queue on a leaf class')
        # FIFO limits are explicit so a bare FIFO cannot inherit an unexpected device queue length.
        if 'fifo' in queue and 'limit' not in queue['fifo']:
            raise ValidationError(f'{name} class {number}: FIFO requires a limit in packets')
    # All sibling guarantees must be achievable simultaneously.
    for parent, total in totals.items():
        if total > rates[parent]:
            raise ValidationError(f'{name}: class guarantees exceed bandwidth of {parent or "root"}')
    priorities = 0
    for number, rule in policy.get('rule', {}).items():
        match = rule.get('match', {})
        # A classifier selects one leaf using exactly one kind of match.
        if rule.get('class') not in leaves or len(match) != 1:
            raise ValidationError(f'{name} rule {number}: specify one match and a leaf class')
        # Each DSCP rule needs one Linux classifier priority for each IP family.
        priorities += 2 if 'dscp' in match else 1
        for mark, options in match.get('packet-mark', {}).items():
            mask = mark_number(options.get('mask', '0xffffffff'))
            # Bits outside the comparison mask cannot match any packet.
            if mark_number(mark) & ~mask:
                raise ValidationError(f'{name} rule {number}: packet mark has bits outside its mask')
    # Linux uses unsigned 16-bit classifier priorities, with zero reserved for automatic allocation.
    if priorities > 65535:
        raise ValidationError(f'{name}: classifier requires more than 65535 kernel priorities')


def scope_for(inventory, name):
    return (inventory.get(name, {}).get('service-vrf')
            or inventory.get(name.partition('.')[0], {}).get('service-vrf'))


def verify(configuration):
    qos = configuration.get('qos', {})
    policies = {}
    for kind, entries in qos.get('policy', {}).items():
        for name, entry in entries.items():
            # Attachments identify policies by name, so names must be unique across types.
            if name in policies:
                raise ValidationError(f'QoS policy {name}: name already used by {policies[name]}')
            policies[name] = kind
            # All supported disciplines need a rate; policing also needs a token bucket.
            if 'bandwidth' not in entry or (kind == 'policer' and 'burst' not in entry):
                raise ValidationError(f'{kind} {name}: bandwidth is required' + (' along with burst' if kind == 'policer' else ''))
            verify_units(f'{kind} {name}', entry)
            if kind == 'shaper':
                verify_shaper(name, entry)
    inventory = dict(interfaces.configured(configuration))
    inputs = configuration.get('interfaces', {}).get('input', {})
    for name, entry in qos.get('interface', {}).items():
        ingress = entry.get('ingress', {})
        # Egress queues support HTB or CAKE; policing is an ingress action.
        if 'egress' in entry and policies.get(entry['egress']) not in ('cake', 'shaper'):
            raise ValidationError(f'{name}: egress requires a shaper or CAKE policy')
        # Policing and redirection each consume the incoming packet.
        if 'policer' in ingress and 'redirect' in ingress:
            raise ValidationError(f'{name}: choose one ingress action')
        # A direct ingress policy must be a policer; shaping requires redirecting to input.
        if 'policer' in ingress and policies.get(ingress['policer']) != 'policer':
            raise ValidationError(f'{name}: ingress policer requires a policer policy')
        target = ingress.get('redirect')
        # Linux can redirect into an explicitly configured IFB in the same namespace only.
        if target and (target not in inputs or name in inputs or scope_for(inventory, name) != scope_for(inventory, target)):
            raise ValidationError(f'{name}: redirect requires an input interface in the same service VRF and a non-input source')


def shaper_commands(policy):
    classes = policy['class']
    parents = {entry.get('parent') for entry in classes.values()}
    commands = [['qdisc', 'root', 'handle', MAJOR, 'htb', 'default', format(int(policy['default-class']), 'x')],
                ['class', 'parent', MAJOR, 'classid', ROOT, 'htb', 'rate', policy['bandwidth']]]
    for number in class_order(classes):
        entry = classes[number]
        handle = classid(number)
        parent = classid(entry['parent']) if 'parent' in entry else ROOT
        command = ['class', 'parent', parent, 'classid', handle, 'htb', 'rate', entry['bandwidth']]
        for field, keyword in [('ceiling', 'ceil'), ('priority', 'prio'), ('burst', 'burst'), ('ceiling-burst', 'cburst')]:
            if field in entry:
                value = entry[field]
                command.extend([keyword, str(quantity(value)) if field.endswith('burst') else value])
        commands.append(command)
        if number not in parents:
            fifo = entry.get('queue', {}).get('fifo')
            queue = ['pfifo', 'limit', fifo['limit']] if fifo is not None else ['fq_codel']
            commands.append(['qdisc', 'parent', handle, *queue])
    priority = 1
    for _, rule in sorted(policy.get('rule', {}).items(), key=lambda item: int(item[0])):
        target = classid(rule['class'])
        match = rule['match']
        if 'dscp' in match:
            codes = {DSCP_VALUES[value] if value in DSCP_VALUES else int(value) for value in match['dscp']}
            for protocol in ('ip', 'ipv6'):
                for code in sorted(codes):
                    commands.append(['filter', 'parent', MAJOR, 'protocol', protocol, 'pref', str(priority),
                                     'flower', 'ip_tos', f'0x{code << 2:02x}/0xfc', 'classid', target])
                priority += 1
        else:
            marks = sorted({(mark_number(value), mark_number(options.get('mask', '0xffffffff')))
                            for value, options in match['packet-mark'].items()})
            if (0, 0) in marks:
                commands.append(['filter', 'parent', MAJOR, 'protocol', 'all', 'pref', str(priority),
                                 'matchall', 'classid', target])
            else:
                for mark, mask in marks:
                    expression = f'meta(nf_mark mask {mask:#x} eq {mark:#x})'
                    commands.append(['filter', 'parent', MAJOR, 'protocol', 'all', 'pref', str(priority),
                                     'basic', 'match', expression, 'classid', target])
            priority += 1
    return commands


def cake_commands(policy):
    command = ['qdisc', 'root', 'handle', MAJOR, 'cake', 'bandwidth', policy['bandwidth']]
    for field in ('diffserv', 'flow-isolation', 'framing'):
        if field in policy:
            command.append(policy[field])
    for field in ('nat', 'wash'):
        if field in policy:
            command.append(field)
    for field, keyword in [('rtt', 'rtt'), ('overhead', 'overhead'), ('minimum-packet-unit', 'mpu')]:
        if field in policy:
            command.extend([keyword, policy[field]])
    return [command]


def ingress_commands(ingress, policies, zone):
    actions = []
    if 'restore-connection-mark' in ingress:
        actions.extend(['action', 'ctinfo', 'cpmark', 'zone', str(zone)])
        actions.append('pipe' if 'redirect' in ingress or 'policer' in ingress else 'continue')

    if 'redirect' in ingress:
        actions.extend(['action', 'mirred', 'egress', 'redirect', 'dev', ingress['redirect']])
    elif 'policer' in ingress:
        policer = policies['policer'][ingress['policer']]
        actions.extend(['action', 'police', 'rate', policer['bandwidth'], 'burst', str(quantity(policer['burst'])),
                        'conform-exceed', 'drop/ok'])

    return [['filter', 'ingress', 'protocol', 'all', 'pref', INGRESS_PREF, 'handle', '1', 'matchall', *actions]]


def bindings(configuration, *, ingress_zones=None):
    qos = configuration.get('qos', {})
    inventory = dict(interfaces.configured(configuration))
    policies = qos.get('policy', {})
    result = {}
    for name, entry in qos.get('interface', {}).items():
        directions = {}
        if policy := entry.get('egress'):
            if policy in policies.get('cake', {}):
                directions['egress'] = cake_commands(policies['cake'][policy])
            else:
                directions['egress'] = shaper_commands(policies['shaper'][policy])
        if ingress := entry.get('ingress'):
            directions['ingress'] = ingress_commands(ingress, policies, (ingress_zones or {}).get(name, 0))
        if directions:
            result[name] = {'scope': scope_for(inventory, name), **directions}
    return result
