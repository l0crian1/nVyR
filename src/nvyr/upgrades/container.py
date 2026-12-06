"""Container format 1 -> 2: separate the host bridge and attachment prefixes."""

from nvyr.tree import lookup


def host_names(configuration):
    """Reconstruct the names from the saved 0.6.0 definitions, including disabled workloads."""
    networks = configuration.get('network', {})
    drivers = {name: next(iter(network.get('driver', {})), 'bridge') for name, network in networks.items()}
    names = {'pd-' + name: 'pn-' + name for name, driver in drivers.items() if driver == 'bridge'}

    for section in ('name', 'pod'):
        for owner, options in configuration.get(section, {}).items():
            for network, attachment in options.get('network', {}).items():
                if drivers.get(network) in ('bridge', 'host-bridge'):
                    suffix = f'{owner}-{int(attachment.get("id", "0"))}'
                    names['pd-' + suffix] = 'pc-' + suffix
    return names


def rename_host_interfaces(configuration):
    from nvyr.helpers.dependencies import Dependencies
    from nvyr.schema import Schema
    from nvyr.upgrades.migration import ManualChange

    names = host_names(configuration.get('container', {}))
    registrar = Dependencies(Schema.bundled())
    providers = registrar.from_tree(configuration, 'dependency')
    destinations = set(names.values())
    for kind, name, path in sorted(providers):
        if kind in ('interface', 'vrf') and name in destinations:
            raise ManualChange(path, f'{name} will be used by Podman; choose a different interface name')
    owned = {name for kind, name, _ in providers if kind in ('interface', 'vrf')}
    peer_groups = {name for bgp in (configuration, *lookup(configuration, ('vrf', 'name'), {}).values())
                   for name in lookup(bgp, ('protocols', 'bgp', 'peer-group'), {})}

    # Children can also reference a link. Update those before renaming their parent tag.
    references = registrar.from_tree(configuration, 'depends')
    for kind, old, path in sorted(references, key=lambda record: (-len(record[2]), record[2], record[1])):
        if kind not in ('interface', 'bgp-policy-peer'):
            continue
        if old.endswith('*') and (old.startswith('pd-') or old == 'pd*'):
            raise ManualChange(path, f'review {old}: choose pn-* for Podman bridges, pc-* for host veths, '
                               'or specify the interfaces you want to match, then commit and save')

        new = names.get(old)
        if new is None or old in owned:
            continue
        if kind == 'bgp-policy-peer' and old in peer_groups:
            raise ManualChange(path, f'{old} names both a peer-group and a Podman interface; '
                               f'choose the intended peer or interface {new}')

        parent = lookup(configuration, path[:-1])
        key = path[-1]
        value = parent[key]
        if isinstance(value, dict):
            if new in parent:
                raise ManualChange(path, f'{new} already has configuration here; reconcile the two entries')
            parent[new] = parent.pop(key)
        elif isinstance(value, list):
            parent[key] = list(dict.fromkeys(new if item == old else item for item in value))
        else:
            parent[key] = new
