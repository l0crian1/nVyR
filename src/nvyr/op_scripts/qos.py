#!/usr/bin/env python3
"""Show installed shapers, CAKE tins and ingress policers."""

import json

from tabulate import tabulate

from nvyr import opmode
from nvyr.helpers import interfaces, qos, qos_runtime, service_vrf
from nvyr.helpers.process import cmd
from nvyr.op_scripts.services import running_configuration


def scaled(value, unit):
    for scale, prefix in ((10**15, 'P'), (10**12, 'T'), (10**9, 'G'), (10**6, 'M'), (1000, 'k')):
        if value >= scale:
            return f'{value / scale:.4g} {prefix}{unit}'
    return f'{value} {unit}'


def vertical(record):
    return tabulate(record.items(), tablefmt='presto', disable_numparse=True)


def shaper(name, policy, class_id, detail, raw):
    qdiscs = qos_runtime.records('qdisc', 'show', 'dev', name)
    leaves = {row.get('parent'): row['kind'] for row in qdiscs}
    default = int(policy['default-class'])
    entries = []
    for row in qos_runtime.records('class', 'show', 'dev', name):
        if row.get('class') != 'htb' or not row['handle'].startswith(qos.MAJOR):
            continue
        number = int(row['handle'].split(':')[1], 16)
        root = row['handle'] == qos.ROOT
        if class_id is not None and not root and number not in (class_id, default):
            continue
        entries.append((0 if root else 2 if number == default else 1, number, row))
    entries.sort()
    if raw:
        return [row for _, _, row in entries]
    records = []
    for order, number, row in entries:
        stats = row['stats']
        label = str(number)
        if order == 0:
            label = 'root'
        elif order == 2:
            label += ' (default)'

        record = {'Class': label, 'Type': leaves.get(row['handle'], 'htb'),
                  'Bandwidth': scaled(row['rate'] * 8, 'bit/s'), 'Max BW': scaled(row['ceil'] * 8, 'bit/s'),
                  'Bytes': scaled(stats['bytes'], 'B'), 'Pkts': stats['packets'], 'Drops': stats['drops'],
                  'Queued': stats['qlen']}
        if detail:
            parent = row.get('parent')
            parent_label = '—'
            if parent:
                parent_label = 'root' if parent == qos.ROOT else str(int(parent.split(':')[1], 16))
            entry = policy.get('class', {}).get(str(number), {})
            record.update({'Description': entry.get('description', '—'), 'Parent': parent_label,
                           'Bandwidth': f"{row['rate'] * 8} bit/s", 'Max BW': f"{row['ceil'] * 8} bit/s",
                           'Bytes': stats['bytes'],
                           'Burst (bytes)': row['burst'], 'Ceiling burst (bytes)': row['cburst'],
                           'Backlog (bytes)': stats['backlog'], 'Overlimits': stats['overlimits'],
                           'Requeues': stats['requeues'], 'Borrowed': stats.get('borrowed', '—'),
                           'Lended': stats.get('lended', '—'), 'Giants': stats.get('giants', '—')})
        records.append(record)
    if detail:
        return '\n\n'.join(vertical(record) for record in records)
    return tabulate(records, headers='keys', tablefmt='simple')


def policer(name, policy, detail, raw):
    rows = qos_runtime.records('filter', 'show', 'dev', name, 'ingress', 'pref', qos.INGRESS_PREF)
    for row in rows:
        for action in row.get('options', {}).get('actions', ()):
            if action['kind'] != 'police':
                continue
            if raw:
                return action
            stats = action['stats']
            record = {'Bandwidth': policy['bandwidth'], 'Burst (bytes)': qos.quantity(policy['burst']),
                      'Bytes': stats['bytes'], 'Pkts': stats['packets'], 'Drops': stats['drops'],
                      'Overlimits': stats['overlimits']}
            if detail:
                return vertical(record | {'Exceed action': action['control_action']['type'],
                                          'Action index': action['index']})
            return tabulate([record], headers='keys')
    return None


@opmode.command
def show(kind: str, interface: str = None, class_id: int = None, detail: bool = False, raw: bool = False):
    configuration = running_configuration()
    section = configuration.get('qos', {})
    policies = section.get('policy', {}).get(kind, {})
    inventory = dict(interfaces.configured(configuration))
    output = {}
    for name, attachment in sorted(section.get('interface', {}).items()):
        policy = attachment.get('ingress', {}).get('policer') if kind == 'policer' else attachment.get('egress')
        if policy not in policies or (interface and name != interface):
            continue
        scope = qos.scope_for(inventory, name)
        with service_vrf.enter(scope):
            data = None
            if qos_runtime.ifindex(name):
                if kind == 'shaper':
                    data = shaper(name, policies[policy], class_id, detail, raw)
                elif kind == 'policer':
                    data = policer(name, policies[policy], detail, raw)
                else:
                    roots = qos_runtime.records('qdisc', 'show', 'dev', name, 'root')
                    if any(row['kind'] == 'cake' and row['handle'] == qos.MAJOR for row in roots):
                        flags = ['-s', '-d'] if detail else ['-s']
                        data = roots if raw else cmd(['tc', *flags, 'qdisc', 'show', 'dev', name, 'root']).strip()
            output[name] = {'policy': policy, 'service-vrf': scope, 'statistics': data}
    if raw:
        return json.dumps(output, indent=2)
    blocks = []
    for name, row in output.items():
        scope = f" (service VRF {row['service-vrf']})" if row['service-vrf'] else ''
        direction = 'ingress' if kind == 'policer' else 'egress'
        blocks.append(f"Interface: {name}{scope} ({direction})\nPolicy: {row['policy']}\n\n"
                      f"{row['statistics'] or 'No installed statistics'}")
    return '\n\n'.join(blocks) or f'No matching {kind} attachment.'


if __name__ == '__main__':
    opmode.run()
