"""IPv4 local delivery, independent of the FRR static route used for redistribution."""

import ipaddress
import json

from nvyr.helpers.process import cmd


# Private routing protocol for nVyR local-delivery entries. Never replace a
# kernel-generated address route or remove someone else's local delivery.
PROTOCOL = '245'


def installed():
    rows = json.loads(cmd(['ip', '-4', '-N', '-j', 'route', 'show', 'table', 'all',
                           'type', 'local', 'proto', PROTOCOL]))
    result = {}
    for row in rows:
        prefix = '0.0.0.0/0' if row['dst'] == 'default' else str(ipaddress.ip_network(row['dst']))
        result[int(row.get('table', 254)), prefix] = row['dev']
    return result


def update(action, key, interface):
    table, prefix = key
    cmd(['ip', '-4', 'route', action, 'local', prefix, 'dev', interface, 'table', str(table),
         'scope', 'host', 'proto', PROTOCOL])


def install(desired, current):
    for key, interface in desired.items():
        if current.get(key) != interface:
            update('replace' if key in current else 'add', key, interface)


def withdraw(desired, current):
    for key in current.keys() - desired.keys():
        update('del', key, current[key])
