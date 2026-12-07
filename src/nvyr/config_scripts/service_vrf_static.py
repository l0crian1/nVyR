"""Install static gateway routes in named service namespaces."""

from ipaddress import ip_address
import json

from nvyr.errors import ValidationError, recovery_required
from nvyr.helpers import interfaces, service_vrf
from nvyr.helpers.process import cmd
from nvyr.tree import lookup


def routes(tree):
    result = {}
    for name, config in lookup(tree, ('service-vrf', 'name'), {}).items():
        static = lookup(config, ('protocols', 'static'), {})
        for version, key in ((4, 'route'), (6, 'route6')):
            for prefix, values in static.get(key, {}).items():
                result[name, version, prefix] = values.get('next-hop', {})
    return result


def get_config(context):
    return routes(context.effective), routes(context.previous_effective)


def verify(configuration, context):
    inventory = dict(interfaces.configured(context.effective))
    for (name, version, prefix), hops in configuration[0].items():
        # Static routes in this tree need at least one gateway.
        if not hops:
            raise ValidationError(f'Service VRF {name}: {prefix} requires a next-hop')
        for gateway, settings in hops.items():
            device = settings.get('interface')
            # An IPv6 link-local address only identifies a gateway together with its link.
            if version == 6 and ip_address(gateway).is_link_local and not device:
                raise ValidationError(f'Service VRF {name}: {gateway} requires a next-hop interface')
            # A namespace can only route via its own interfaces, including its private lo.
            if device and device != 'lo':
                parent = device.partition('.')[0]
                scope = inventory.get(device, {}).get('service-vrf') or inventory.get(parent, {}).get('service-vrf')
                if device not in inventory or scope != name:
                    raise ValidationError(f'Service VRF {name}: next-hop interface {device} is outside this namespace')


def generate(configuration, context):
    return configuration


def apply(configuration, context):
    current, previous = configuration
    changed = []
    try:
        for key in sorted(previous.keys() | current.keys()):
            if not context.recovery and current.get(key) == previous.get(key):
                continue
            update(key, current.get(key))
            changed.append(key)
    except Exception:
        with recovery_required('Could not restore static routes in service VRFs'):
            for key in reversed(changed):
                update(key, previous.get(key))
        raise


def update(key, hops):
    name, version, prefix = key
    base = service_vrf.command(name, ['ip', f'-{version}'])
    if hops is None:
        if json.loads(cmd([*base, '-j', 'route', 'show', 'exact', prefix, 'proto', 'static'])):
            cmd([*base, 'route', 'del', prefix, 'proto', 'static'])
        return
    args = [*base, 'route', 'replace', prefix, 'proto', 'static']
    for gateway, options in sorted(hops.items()):
        if len(hops) > 1:
            args.append('nexthop')
        args.extend(['via', gateway])
        if device := options.get('interface'):
            args.extend(['dev', device])
    cmd(args)
