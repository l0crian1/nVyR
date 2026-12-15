"""Stable VRF conntrack identities and an independent, atomic nftables table."""

from dataclasses import dataclass
import json
from pathlib import Path

from nvyr.errors import RouterError
from nvyr.helpers import interfaces
from nvyr.helpers.container_config import bridge_name
from nvyr.storage import atomic_json

BOOT_ID = Path('/proc/sys/kernel/random/boot_id')


def members(vrfs, devices, networks):
    """Map L3 interfaces, container bridges and VRF masters to their conntrack domains."""
    result = {name: name for name in vrfs}
    for name, options in interfaces.configured({'interfaces': devices}):
        if options.get('vrf') in vrfs:
            result[name] = options['vrf']

    for name, options in networks.items():
        if options.get('vrf') in vrfs:
            result[bridge_name(name)] = options['vrf']
    return result


def map_elements(members, zones):
    """Format the shared interface lookup using the allocated VRF identities."""
    elements = []
    for interface, vrf in sorted(members.items()):
        elements.append(f'{json.dumps(interface)} : {zones[vrf]}')

    return ', '.join(elements)


@dataclass(frozen=True)
class Allocation:
    """Stable zone assignment plus the ledger to reserve before native apply."""

    path: Path
    ledger: dict
    zones: dict


def read_ledger(directory):
    """Read one allocation snapshot without reserving or recycling any IDs."""
    path = Path(directory) / 'vrf-conntrack.json'
    boot = BOOT_ID.read_text().strip()
    ledger = json.loads(path.read_text()) if path.exists() else {}
    return path, boot, ledger


def installed_zones(vrfs, names, directory):
    """Look up the zones installed for named network VRFs in this boot."""
    if not names:
        return {}

    _, boot, ledger = read_ledger(directory)
    if ledger.get('boot') != boot:
        raise RouterError('Install the current VRF conntrack allocations first')

    result = {}
    for name in names:
        identity = f'{name}:{int(vrfs[name]["table"])}'
        if identity not in ledger['zones']:
            raise RouterError(f'Missing conntrack zone for VRF {name}')
        result[name] = ledger['zones'][identity]
    return result


def reserve(allocation):
    """Persist before native apply; failed transactions must not recycle IDs.

    Deleted identities also retain their reservation until reboot. Configd
    serializes application and recovery, and nftables loads its table atomically.
    """
    atomic_json(allocation.path, allocation.ledger)
