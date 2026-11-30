#!/usr/bin/env python3
"""Inspect fixed-peer tunnel interfaces and their effective kernel settings."""

import json

from tabulate import tabulate

from nvyr import opmode
from nvyr.errors import OperationalError
from nvyr.helpers import ip_tunnel
from nvyr.helpers.bridge_netlink import query
from nvyr.helpers.interfaces import visible_link


@opmode.command
def show(interface: str = None, raw: bool = False):
    devices = [dev for dev in query('ip', '-j', '-d', '-s', 'link', 'show')
               if dev.get('linkinfo', {}).get('info_kind') in ip_tunnel.KINDS and visible_link(dev)
               and (not interface or interface == dev['ifname'])]
    if interface and not devices:
        raise OperationalError(f'Tunnel {interface} does not exist')
    if raw:
        return json.dumps(devices)

    headers = ('Interface', 'Encapsulation', 'Mode', 'Source', 'Remote', 'Underlay', 'Admin state')
    rows = []
    for dev in devices:
        info = dev['linkinfo']
        options = ip_tunnel.observed(info['info_kind'], info['info_data'])
        summary = (dev['ifname'], info['info_kind'], options.get('mode', '—'), options['local'], options['remote'],
                   options['dev'] or '—', 'up' if 'UP' in dev['flags'] else 'down')
        if interface:
            rows = list(zip(headers, summary))
            rows.extend([('Master', dev.get('master', '—')), ('MTU', dev['mtu']),
                         ('Firewall mark', hex(options['fwmark']))])
            for prefix, direction in [('i', 'Input'), ('o', 'Output')]:
                if prefix + 'key' not in options:
                    continue
                rows.extend([(direction + ' key', options[prefix + 'key'] or '—'),
                             (direction + ' checksum', options[prefix + 'csum']),
                             (direction + ' sequence', options[prefix + 'seq'])])
            rows.append(('Hop limit' if info['info_kind'].startswith('ip6') else 'TTL', options['ttl'] or 'inherit'))
            for field, label in [('tos', 'TOS'), ('pmtudisc', 'Path MTU discovery'), ('ignore-df', 'Ignore DF'),
                                 ('tclass', 'Traffic class'), ('flowlabel', 'Flow label'),
                                 ('encaplimit', 'Encapsulation limit'), ('allow-localremote', 'Allow local remote')]:
                if field in options:
                    rows.append((label, 'inherit' if field == 'tos' and options[field] == 1 else options[field]))
            for direction, counters in dev['stats64'].items():
                rows.append((direction.upper() + ' packets / bytes', f"{counters['packets']} / {counters['bytes']}"))
            headers = ('Setting', 'Value')
        else:
            rows.append(summary)
    print(tabulate(rows, headers=headers, disable_numparse=True) if rows else 'No tunnels.')


if __name__ == '__main__':
    opmode.run()
