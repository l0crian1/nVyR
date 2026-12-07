"""Configure Linux ingress policy routing through FRR's PBR daemon."""

from ipaddress import ip_address, ip_network

from nvyr.errors import ValidationError
from nvyr.helpers import frr_pbr, frr_reload
from nvyr.helpers.template import render
from nvyr.tree import lookup


def get_config(context):
    policy = lookup(context.effective, ('policy',), {})
    return {'policies': policy.get('pbr', {}), 'groups': policy.get('next-hop-group', {}),
            'vrfs': lookup(context.effective, ('vrf', 'name'), {})}


def verify_path(address, interface, vrf, vrfs, path):
    # FRR resolves the gateway in the named routing instance at configuration time.
    if vrf != 'default' and vrf not in vrfs:
        raise ValidationError(f'{path}: next-hop-vrf {vrf!r} is not configured')
    # A link-local IPv6 gateway needs an interface to identify the link.
    if address and ip_address(address).version == 6 and ip_address(address).is_link_local and not interface:
        raise ValidationError(f'{path}: a link-local gateway requires an interface')


def verify_groups(groups, vrfs):
    families = {}
    for name, group in groups.items():
        versions = set()
        seen = set()
        for number, member in group.get('member', {}).items():
            path = f'policy next-hop-group {name} member {number}'
            address = member.get('address')
            interface = member.get('interface')
            vrf = member.get('next-hop-vrf', 'default')
            # Every forwarding path needs a gateway or an egress device.
            if not address and not interface:
                raise ValidationError(f'{path}: specify an address or interface')
            # Onlink describes a gateway reached directly on a specific link.
            if 'onlink' in member and not (address and interface):
                raise ValidationError(f'{path}: onlink requires both address and interface')
            verify_path(address, interface, vrf, vrfs, path)
            gateway = ip_address(address) if address else None
            key = (gateway, interface, vrf)
            # FRR identifies paths by next hop, not the operator's member number.
            if key in seen:
                raise ValidationError(f'{path}: duplicate next hop')
            seen.add(key)
            if gateway:
                versions.add(gateway.version)
        # pbrd selects one address family for a group's Linux routing table.
        if len(versions) > 1:
            raise ValidationError(f'policy next-hop-group {name}: use one address family per group')
        families[name] = versions
    return families


def verify_rule(rule, families, vrfs, path):
    actions = rule.get('set', {})
    # An enabled FRR sequence has one forwarding decision.
    if len(actions) != 1:
        raise ValidationError(f'{path}: select exactly one routing action')

    match = rule.get('match', {})
    versions = {ip_network(match[key]).version for key in ('source-address', 'destination-address') if key in match}
    # A zero IP protocol is a wildcard in a Linux routing rule.
    if match.get('protocol') == 'ip':
        raise ValidationError(f'{path}: match IP protocol zero in the firewall and set a packet mark')

    action, value = next(iter(actions.items()))
    if action in ('interface', 'next-hop'):
        # Repeating a tagged action cannot express ECMP; an explicit group does.
        if len(value) != 1:
            raise ValidationError(f'{path}: specify one {action} or use a next-hop-group')
        target, options = next(iter(value.items()))
        address = target if action == 'next-hop' else None
        interface = target if action == 'interface' else options.get('interface')
        verify_path(address, interface, options.get('next-hop-vrf', 'default'), vrfs, path)
        if address:
            versions.add(ip_address(address).version)
    elif action == 'next-hop-group':
        # Referencing a missing group leaves the forwarding decision unresolved.
        if value not in families:
            raise ValidationError(f'{path}: next-hop-group {value!r} is not configured')
        versions.update(families[value])
    elif action == 'vrf':
        # Named lookups need a configured table, while unchanged uses the ingress VRF.
        if value not in ('default', 'unchanged') and value not in vrfs:
            raise ValidationError(f'{path}: VRF {value!r} is not configured')

    # The rule and its chosen next hop must describe a single routing family.
    if len(versions) > 1:
        raise ValidationError(f'{path}: conflicting address families')


def verify(configuration, context):
    vrfs = configuration['vrfs']
    families = verify_groups(configuration['groups'], vrfs)
    attached = {}
    for name, policy in configuration['policies'].items():
        for interface in policy.get('interface', ()):
            # Attaching a second map would silently replace the first one in pbrd.
            if interface in attached:
                raise ValidationError(f'{interface}: already attached to PBR policy {attached[interface]}')
            attached[interface] = name
        for sequence, rule in policy.get('rule', {}).items():
            if 'disable' not in rule:
                verify_rule(rule, families, vrfs, f'policy pbr {name} rule {sequence}')


def generate(configuration, context):
    return frr_pbr.adapter.desired(render('frr/pbr.conf.j2', configuration))


def apply(generated, context):
    frr_reload.manager.apply('pbr', generated, context.state_directory, adapter=frr_pbr.adapter,
                             daemons=('zebra', 'pbrd'), recovery=context.recovery)
