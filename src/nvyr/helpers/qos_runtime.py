"""Install traffic-control attachments and restore them when their links return."""

import json
import socket

from nvyr.errors import RouterError
from nvyr.helpers import qos, service_vrf
from nvyr.helpers.process import cli_cmd, cmd


def records(*arguments):
    result = cli_cmd(['tc', '-j', '-s', *arguments])
    if result.returncode:
        raise RouterError(result.stderr.strip() or 'Cannot read traffic control state')
    return json.loads(result.stdout)


def ifindex(name):
    try:
        return socket.if_nametoindex(name)
    except OSError:
        return None


def remove(name, direction):
    if direction == 'egress':
        roots = records('qdisc', 'show', 'dev', name, 'root')
        if any(row['handle'] == qos.MAJOR and row['kind'] in ('htb', 'cake') for row in roots):
            cmd(['tc', 'qdisc', 'del', 'dev', name, 'root', 'handle', qos.MAJOR])
        return
    qdiscs = records('qdisc', 'show', 'dev', name)
    if not any(row['kind'] in ('clsact', 'ingress') for row in qdiscs):
        return
    filters = records('filter', 'show', 'dev', name, 'ingress', 'pref', qos.INGRESS_PREF)
    if any(row.get('kind') == 'matchall' and row.get('options', {}).get('handle') == 1 for row in filters):
        cmd(['tc', 'filter', 'del', 'dev', name, 'ingress', 'protocol', 'all', 'pref', qos.INGRESS_PREF,
             'handle', '1', 'matchall'])
        if any(row['kind'] == 'ingress' for row in qdiscs) and not records('filter', 'show', 'dev', name, 'ingress'):
            cmd(['tc', 'qdisc', 'del', 'dev', name, 'ingress'])


def install(name, direction, commands):
    remove(name, direction)
    if direction == 'ingress':
        qdiscs = records('qdisc', 'show', 'dev', name)
        if not any(row['kind'] in ('clsact', 'ingress') for row in qdiscs):
            cmd(['tc', 'qdisc', 'add', 'dev', name, 'ingress'])
    for kind, *arguments in commands:
        cmd(['tc', kind, 'add', 'dev', name, *arguments])


def reconcile(desired, previous, observed, *, changed=None, require=False):
    for name in sorted(previous.keys() | desired.keys()):
        before = previous.get(name, {})
        after = desired.get(name, {})
        for direction in ('egress', 'ingress'):
            old = before.get(direction)
            commands = after.get(direction)
            if not old and not commands:
                continue
            moved = before.get('scope') != after.get('scope')
            if old and (moved or not commands):
                scope = before.get('scope')
                if not scope or (service_vrf.NETNS / service_vrf.namespace(scope)).exists():
                    with service_vrf.enter(scope):
                        if ifindex(name):
                            remove(name, direction)
                observed.pop((name, direction), None)
            if not commands:
                continue
            redirect = None
            if direction == 'ingress' and 'mirred' in commands[0]:
                redirect = commands[0][-1]
            if changed is not None and name not in changed and redirect not in changed:
                continue
            scope = after.get('scope')
            with service_vrf.enter(scope):
                indices = (ifindex(name), ifindex(redirect) if redirect else 0)
                key = (name, direction)
                if None in indices:
                    observed.pop(key, None)
                    if require:
                        raise RouterError(f'{name}: QoS attachment or redirect target is absent')
                    continue
                signature = (scope, indices, commands)
                if observed.get(key) != signature:
                    observed.pop(key, None)
                    install(name, direction, commands)
                    observed[key] = signature
