"""Read a workload's kernel routes using host iproute2 and only its network namespace."""

import json
import os
from pathlib import Path

from tabulate import tabulate

from nvyr.errors import OperationalError


def inspect_pod(execute, identifier):
    data = json.loads(execute(['podman', 'pod', 'inspect', '--', identifier]))
    return data[0] if isinstance(data, list) else data


def route_view(execute, name, *, pod, raw):
    kind = 'Pod' if pod else 'Container'
    target = name
    if pod:
        info = inspect_pod(execute, name)
        target = info.get('InfraContainerID')
        if not target:
            raise OperationalError(f'Pod {name} has no active network namespace.')

    def inspect(identifier):
        return json.loads(execute(['podman', 'container', 'inspect', '--', identifier]))[0]

    item = inspect(target)
    state = item['State']
    if not state['Running'] or not state.get('Pid'):
        raise OperationalError(f'{kind} {name} is not running.')

    mode = item['HostConfig']['NetworkMode']
    owner = f'{kind.lower()} {name}'
    if mode == 'host':
        owner = 'host'
    elif not pod and item.get('Pod'):
        owner = 'pod ' + inspect_pod(execute, item['Pod'])['Name']
    elif mode.startswith('container:'):
        owner = 'container ' + inspect(mode.removeprefix('container:'))['Name']

    # Keep both dumps in the same namespace even if the workload restarts.
    namespace = Path('/proc', str(state['Pid']), 'ns/net')
    try:
        handle = namespace.open('rb', buffering=0)
    except FileNotFoundError:
        raise OperationalError(f'{kind} {name} stopped during route lookup.') from None
    with handle:
        current = inspect(item['Id'])['State']
        if not current['Running'] or current['Pid'] != state['Pid']:
            raise OperationalError(f'{kind} {name} restarted during route lookup. Retry the command.')

        # Use host iproute2 and enter only the workload's network namespace.
        command = ['nsenter', f'--net=/proc/{os.getpid()}/fd/{handle.fileno()}', '--', '/usr/sbin/ip', '-j']
        routes = []
        for flag, family in [('-4', 'IPv4'), ('-6', 'IPv6')]:
            entries = json.loads(execute([*command, flag, 'route', 'show', 'table', 'all']))
            for entry in entries:
                for hop in entry.get('nexthops') or [entry]:
                    routes.append({'family': family, 'table': entry.get('table', 'main'), 'type': entry.get('type', 'unicast'),
                                   'destination': entry['dst'], 'next_hop': hop.get('gateway') or (hop.get('via') or {}).get('host'),
                                   'interface': hop.get('dev'), 'metric': entry.get('metric', 0)})

    if raw:
        return json.dumps({'namespace': owner, 'routes': routes})
    rows = [[r['family'], r['table'], r['type'], r['destination'], r['next_hop'] or '—', r['interface'] or '—',
             r['metric']] for r in routes]
    heading = f'Network namespace: {owner}\n'
    if not rows:
        return heading + 'No IPv4 or IPv6 routes.\n'
    return heading + tabulate(rows, headers=['Family', 'Table', 'Type', 'Destination', 'Next hop', 'Interface', 'Metric'],
                              disable_numparse=True) + '\n'
