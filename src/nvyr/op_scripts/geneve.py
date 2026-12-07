#!/usr/bin/env python3
"""Display live Geneve tunnel settings and traffic counters."""

import json

from pyroute2 import IPRoute
from tabulate import tabulate

from nvyr import opmode
from nvyr.errors import OperationalError
from nvyr.helpers import geneve, geneve_netlink


def records(interface):
    rows = []
    with IPRoute() as ipr:
        for link in ipr.get_links():
            info = link.get_attr('IFLA_LINKINFO')
            name = link.get_attr('IFLA_IFNAME')
            if not info or info.get_attr('IFLA_INFO_KIND') != 'geneve' or interface and name != interface:
                continue
            data = geneve_netlink.attributes(link)
            stats = link.get_attr('IFLA_STATS64')
            rows.append({'name': name, 'up': bool(link['flags'] & 1), 'mtu': link.get_attr('IFLA_MTU'),
                         'options': data, 'rx_packets': stats['rx_packets'], 'rx_bytes': stats['rx_bytes'],
                         'tx_packets': stats['tx_packets'], 'tx_bytes': stats['tx_bytes']})
    return rows


@opmode.command
def show(interface: str = None, raw: bool = False):
    devices = records(interface)
    if interface and not devices:
        raise OperationalError(f'Geneve interface {interface} does not exist')
    if raw:
        return json.dumps(devices)
    headers = ('Interface', 'State', 'Remote', 'VNI', 'UDP port', 'MTU')
    rows = []
    for device in devices:
        data = device['options']
        remote = data.get('REMOTE') or data.get('REMOTE6')
        values = (device['name'], 'up' if device['up'] else 'down', remote, data['ID'], data['PORT'], device['mtu'])
        if not interface:
            rows.append(values)
            continue
        rows = list(zip(headers, values))
        headers = ('Setting', 'Value')
        low, high = data['PORT_RANGE']
        rows.extend([('Source ports', f'{low}–{high}' if high else 'auto'),
                     ('TTL', 'inherit' if data.get('TTL_INHERIT') else data['TTL'] or 'auto'),
                     ('TOS', 'inherit' if data['TOS'] == 1 else data['TOS'])])
        if 'REMOTE' in data:
            rows.extend([('DF', geneve.DF[data['DF']]), ('IPv4 UDP checksum', bool(data.get('UDP_CSUM')))])
        else:
            rows.extend([('IPv6 flow label', data['LABEL']),
                         ('IPv6 zero-checksum transmit', bool(data.get('UDP_ZERO_CSUM6_TX'))),
                         ('IPv6 zero-checksum receive', bool(data.get('UDP_ZERO_CSUM6_RX')))])
        rows.extend([('RX packets', device['rx_packets']), ('RX bytes', device['rx_bytes']),
                     ('TX packets', device['tx_packets']), ('TX bytes', device['tx_bytes'])])
    print(tabulate(rows, headers=headers) if rows else 'No Geneve interfaces.')


if __name__ == '__main__':
    opmode.run()
