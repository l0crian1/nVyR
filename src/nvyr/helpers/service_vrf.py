"""Named service network namespaces shared by interface, service and op scripts."""

from contextlib import contextmanager
from pathlib import Path
import os
import json
import re

from nvyr.errors import ParseError, ValidationError


NETNS = Path('/run/netns')
PREFIX = 'nvyr-svrf-'
MANAGEMENT = Path('/run/nvyr/management-vrf.json')


def identifier(name):
    if not isinstance(name, str) or name == 'default' or not re.fullmatch(r'[a-zA-Z][a-zA-Z0-9_.-]{0,14}', name):
        raise ValidationError(f'Invalid service VRF name {name!r}')
    return name.encode('ascii').hex()


def namespace(name):
    return PREFIX + identifier(name)


@contextmanager
def enter(name):
    """Switch only the calling thread and restore its original namespace on exit."""
    if not name:
        yield
        return
    target = NETNS / namespace(name)
    with open('/proc/thread-self/ns/net', 'rb', buffering=0) as before, target.open('rb', buffering=0) as after:
        os.setns(after.fileno(), os.CLONE_NEWNET)
        try:
            yield
        finally:
            os.setns(before.fileno(), os.CLONE_NEWNET)


def command(name, argv):
    """Enter only the network namespace; keep configd's existing mount restrictions."""
    return ['nsenter', f'--net={NETNS / namespace(name)}', '--', *argv]


def management_name():
    if not MANAGEMENT.is_file():
        raise ValidationError('No management service VRF is configured')
    return json.loads(MANAGEMENT.read_text())


def probe_command(selectors):
    if len(selectors) > 1:
        raise ParseError('Select only one of vrf, service-vrf and mgmt-vrf')
    if 'vrf' in selectors:
        return ['ip', 'vrf', 'exec', selectors['vrf']]
    if 'service-vrf' in selectors:
        return command(selectors['service-vrf'], [])
    if 'mgmt-vrf' in selectors:
        return command(management_name(), [])
    return []


def active_names():
    names = []
    for path in NETNS.glob(PREFIX + '*'):
        suffix = path.name[len(PREFIX):]
        if re.fullmatch(r'(?:[0-9a-f]{2}){1,15}', suffix):
            name = bytes.fromhex(suffix).decode('ascii', errors='replace')
            if re.fullmatch(r'[a-zA-Z][a-zA-Z0-9_.-]{0,14}', name) and name != 'default':
                names.append(name)
    return sorted(names)
