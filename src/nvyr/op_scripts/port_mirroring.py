#!/usr/bin/env python3
"""Show mirror rule counters and current output-device bindings."""

import json
import socket

from tabulate import tabulate

from nvyr import opmode
from nvyr.helpers import port_mirroring as mirror
from nvyr.helpers.process import cmd
from nvyr.op_scripts.services import running_configuration
from nvyr.tree import lookup


@opmode.command
def show(interface: str = None, direction: str = None):
    configuration = lookup(running_configuration(), ('firewall', 'port-mirroring'), {})
    if not configuration:
        return 'No port mirroring configured.'
    chains = json.loads(cmd(['nft', '-j', 'list', 'chains', 'netdev']))['nftables']
    installed = {row['chain']['name'] for row in chains if row.get('chain', {}).get('table') == 'nvyr_mirror'}
    records = {}
    # Read the requested chains. Serializing unrelated ERSPAN objects is unnecessary
    # and the packaged nft JSON writer cannot print all tunnel object definitions.
    for source, hook, chain, _ in mirror.chains(configuration):
        if chain not in installed or (interface and source != interface) or (direction and hook != direction):
            continue
        data = json.loads(cmd(['nft', '-j', 'list', 'chain', 'netdev', 'nvyr_mirror', chain]))
        for item in data['nftables']:
            rule = item.get('rule', {})
            if rule.get('comment', '').startswith('rule '):
                records[rule['chain'], rule['comment'][5:]] = rule['expr']

    devices = {name: index for index, name in socket.if_nameindex()}
    rows = []
    for source, hook, number, rule in mirror.rules(configuration):
        if (interface and interface != source) or (direction and direction != hook):
            continue
        expr = records.get((mirror.chain_name(source, hook), number), [])
        counts = next((item['counter'] for item in expr if 'counter' in item), {})
        actions = []
        status = 'Installed' if expr else 'Inactive'
        for key, operation in (('dup', 'dup'), ('fwd-target', 'fwd')):
            if key not in rule:
                continue
            target = rule[key]
            kind, value = next(iter(target.items()))
            actions.append(f'{operation} {kind} {value}')
            dest = mirror.transmitter(configuration, target)
            actual = next((item[operation] for item in expr if operation in item), {})
            bound = actual.get('addr') if operation == 'dup' else actual.get('dev')
            if dest and (dest not in devices or str(bound) not in (dest, str(devices[dest]))):
                status = f'Unbound: {dest}'
        if rule.get('action') and rule['action'] != 'fwd':
            actions.append(rule['action'])
        if source not in devices:
            status = 'Source absent'
        if 'disable' in rule:
            status = 'Disabled'
        rows.append([source, hook, number, ', '.join(actions), status, counts.get('packets', '—'), counts.get('bytes', '—')])
    return tabulate(rows, headers=['Interface', 'Hook', 'Rule', 'Action', 'Binding', 'Packets', 'Bytes'])


if __name__ == '__main__':
    opmode.run()
