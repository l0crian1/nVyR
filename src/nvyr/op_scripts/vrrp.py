#!/usr/bin/env python3
"""Show virtual router elections using Keepalived's current state."""

from datetime import datetime
from ipaddress import ip_interface
from pathlib import Path

from tabulate import tabulate

from nvyr import opmode
from nvyr.helpers import interfaces, vrrp
from nvyr.op_scripts.services import running_configuration
from nvyr.tree import lookup


STATES = {0: 'Init', 1: 'Backup', 2: 'Active', 3: 'Fault'}


def tracking_rows(settings):
    rows = []
    for link, options in vrrp.tracking(settings).items():
        try:
            state = 'Up' if (Path('/sys/class/net') / link / 'carrier').read_text().strip() == '1' else 'Down'
        except OSError:
            state = 'Down'
        action = 'Fault' if 'decrement' not in options else 'Decrement ' + options['decrement']
        rows.append([link, state, action])
    return rows


@opmode.command
def show(group: str = None, sync_group: str = None):
    configuration = running_configuration()
    section = lookup(configuration, ('protocols', 'vrrp'), {})
    groups = section.get('group', {})
    syncs = section.get('sync-group', {})
    if group and group not in groups:
        return f'Unknown VRRP group {group}.'
    if sync_group and sync_group not in syncs:
        return f'Unknown VRRP sync-group {sync_group}.'
    if not groups:
        return 'No VRRP groups configured.'

    observed = vrrp.snapshot()
    inventory = dict(interfaces.configured(configuration))
    rows = []
    for name, settings in sorted(groups.items()):
        if (group and group != name) or (sync_group and name not in syncs[sync_group].get('member', [])):
            continue
        data = observed.get(name, {})
        link = settings.get('interface', '—')
        addresses = settings.get('address', [])
        family = f'IPv{ip_interface(addresses[0]).version}' if addresses else '—'
        state = 'Disabled' if 'disable' in settings else STATES.get(data.get('state'), 'Unavailable')
        rows.append([name, link, inventory.get(link, {}).get('vrf', 'default'), family, settings.get('vrid', '—'),
                     state, settings.get('priority', '100'), data.get('effective_priority', '—')])

    headers = ['Group', 'Interface', 'VRF', 'Family', 'VRID', 'State', 'Priority', 'Effective']
    if group:
        data = observed.get(group, {})
        settings = groups[group]
        details = list(zip(headers, rows[0]))
        transition = data.get('last_transition')
        details.extend([('Description', settings.get('description', '—')),
                        ('Addresses', ', '.join(settings.get('address', [])) or '—'),
                        ('Active router', vrrp.active_router(group) if data.get('state') in (1, 2) else '—'),
                        ('Active priority', data.get('master_priority') if data.get('state') == 1
                         else data.get('effective_priority') if data.get('state') == 2 else '—'),
                        ('Last transition', datetime.fromtimestamp(transition).astimezone().isoformat(timespec='seconds')
                         if transition else '—')])
        output = tabulate(details, tablefmt='plain')
        tracked = tracking_rows(settings)
    else:
        output = tabulate(rows, headers=headers)
        tracked = tracking_rows(syncs[sync_group]) if sync_group else []

    if tracked:
        output += '\n\n' + tabulate(tracked, headers=['Tracked interface', 'Carrier', 'On loss'])
    return output


if __name__ == '__main__':
    opmode.run()
