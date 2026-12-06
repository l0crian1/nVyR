"""Shared container object names and filesystem paths."""

from pathlib import Path

from nvyr.errors import ValidationError
from nvyr.helpers import container_accounts


RUNTIME = Path('/run/nvyr-containers')
VOLUME_ROOT = '/config/containers'


def bridge_name(network):
    return 'pn-' + network


def network_driver(network):
    return next(iter(network.get('driver', {})), 'bridge')


def host_bridge_segment(options, bridges):
    parent = options['source-interface']
    vlan = options.get('access-vlan', bridges[parent].get('default-pvid', 1))
    return parent, int(vlan)


def verify_host_bridge_access_vlans(networks, unfiltered_bridges):
    for name, network in networks.items():
        options = network.get('driver', {}).get('host-bridge', {})
        parent = options.get('source-interface')
        # An access VLAN needs filtering on the router-owned bridge to isolate its ports.
        if 'access-vlan' in options and parent in unfiltered_bridges:
            raise ValidationError(f'container network {name}: access-vlan requires vlan-filtering on {parent}')


def verify_ipvlan_parents(configuration, macvlans):
    """Catch router MACVLAN conflicts whichever side of the configuration changed."""
    parents = {profile.get('source-interface') for profile in macvlans.values()}
    networks = configuration.get('network', {})
    for kind in ('name', 'pod'):
        for workload in configuration.get(kind, {}).values():
            # Disabled workloads leave the parent available for other endpoints.
            if 'disable' in workload:
                continue
            for name in workload.get('network', {}):
                driver = networks.get(name, {}).get('driver', {})
                parent = driver.get('ipvlan', {}).get('source-interface')
                # A router macvlan already owns the receive handler required by ipvlan.
                if parent and parent in parents:
                    raise ValidationError(f'container network {name}: macvlan and ipvlan cannot share parent {parent}')


def veth_name(container, attachment):
    return f'pc-{container}-{int(attachment.get("id", "0"))}'


def service_owner(configuration, kind, name):
    section = configuration.get(kind, {}).get(name, {})
    if kind == 'name' and 'pod' in section:
        section = configuration.get('pod', {}).get(section['pod'], {})
    return section.get('service-account')


def by_owner(configuration, owner):
    result = {key: value for key, value in configuration.items() if key not in ('network', 'pod', 'name')}
    for kind in ('network', 'pod', 'name'):
        items = {name: section for name, section in configuration.get(kind, {}).items()
                 if service_owner(configuration, kind, name) == owner}
        if items:
            result[kind] = items
    return result


def interface_owners(configuration):
    """Map generated host interfaces to their owning native object."""
    networks = configuration.get('network', {})
    owners = {bridge_name(name): ('network', name) for name, network in networks.items() if network_driver(network) == 'bridge' and 'service-account' not in network}
    for section, kind in (('name', 'container'), ('pod', 'pod')):
        for name, owner in configuration.get(section, {}).items():
            if 'disable' not in owner and not service_owner(configuration, section, name):
                for network, attachment in owner.get('network', {}).items():
                    if network_driver(networks.get(network, {})) not in ('bridge', 'host-bridge'):
                        continue
                    owners[veth_name(name, attachment)] = (kind, name)
    return owners


def unit_name(name):
    return 'nvyr-container-' + name.encode().hex()


def pod_unit_name(name):
    return 'nvyr-pod-' + name.encode().hex()


def network_unit_name(name):
    return 'nvyr-network-' + name.encode().hex()


def network_chain(container, configuration):
    """Walk a verified container's namespace providers, including its pod if present."""
    yield container
    while 'network-container' in container:
        container = configuration['name'][container['network-container']]
        yield container
    if 'pod' in container:
        yield configuration['pod'][container['pod']]


def enabled(container, configuration):
    return all('disable' not in section for section in network_chain(container, configuration))


def with_dependents(names, *configurations):
    """Find containers that share an affected network namespace, including nested consumers."""
    children = {}
    for configuration in configurations:
        for name, section in configuration.get('name', {}).items():
            if 'network-container' in section:
                children.setdefault(section['network-container'], set()).add(name)

    affected = set(names)
    pending = list(affected)
    while pending:
        added = children.get(pending.pop(), set()) - affected
        affected.update(added)
        pending.extend(added)
    return sorted(affected)


def volume_source(source):
    owner = container_accounts.current.get()
    return (owner.volumes if owner else Path(VOLUME_ROOT)) / source


def environment_path(name):
    owner = container_accounts.current.get()
    if owner:
        return str(owner.directory / (name.encode().hex() + '.env'))
    return f'/run/nvyr-containers/environment/{name.encode().hex()}.env'
