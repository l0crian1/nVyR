"""Shared container object names and filesystem paths."""

from pathlib import Path


RUNTIME = Path('/run/nvyr-containers')
VOLUME_ROOT = '/config/containers'


def bridge_name(network):
    return 'pd-' + network


def is_macvlan(network):
    return 'macvlan' in network.get('driver', {})


def veth_name(container, attachment):
    return f'pd-{container}-{int(attachment.get("id", "0"))}'


def interface_owners(configuration):
    """Map generated host interfaces to their owning native object."""
    networks = configuration.get('network', {})
    owners = {bridge_name(name): ('network', name) for name, network in networks.items() if not is_macvlan(network)}
    for section, kind in (('name', 'container'), ('pod', 'pod')):
        for name, owner in configuration.get(section, {}).items():
            if 'disable' not in owner:
                for network, attachment in owner.get('network', {}).items():
                    if is_macvlan(networks.get(network, {})):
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
    return Path(VOLUME_ROOT) / source


def environment_path(name):
    return f'/run/nvyr-containers/environment/{name.encode().hex()}.env'
