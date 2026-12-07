#!/usr/bin/env python3
"""Display service namespaces and their kernel routing tables."""

import json
from tabulate import tabulate

from nvyr import opmode
from nvyr.errors import OperationalError
from nvyr.helpers import service_vrf
from nvyr.helpers.interfaces import visible_link
from nvyr.helpers.process import cmd


@opmode.command
def show(name: str | None = None):
    names = [name] if name else service_vrf.active_names()
    rows = []
    for scope in names:
        devices = json.loads(cmd(service_vrf.command(scope, ['ip', '-d', '-j', 'link', 'show'])))
        rows.append([scope, ', '.join(sorted(item['ifname'] for item in devices if visible_link(item)))])
    return tabulate(rows, headers=['Service VRF', 'Interfaces']) if rows else 'No active service VRFs.'


@opmode.command
def routes(family: str, name: str):
    if family not in ('ip', 'ipv6'):
        raise OperationalError(f'Unknown routing family {family}')
    return cmd(service_vrf.command(name, ['ip', '-4' if family == 'ip' else '-6', 'route', 'show']))


if __name__ == '__main__':
    opmode.run()
