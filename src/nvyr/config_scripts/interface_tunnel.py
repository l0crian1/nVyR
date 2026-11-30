"""Fixed-peer GRE and IP-in-IP tunnel interfaces."""

from ipaddress import ip_address

from nvyr.errors import ValidationError
from nvyr.helpers import interfaces, ip_tunnel, netlink
from nvyr.tree import lookup


def apply_after(effective):
    return interfaces.source_interface_owners(effective, 'tunnel')


def get_config(context):
    return {'profiles': lookup(context.effective, ('interfaces', 'tunnel'), {}),
            'inventory': dict(interfaces.configured(context.effective)),
            'vrfs': lookup(context.effective, ('vrf', 'name'), {}),
            'bridge_members': interfaces.bridge_members(context.effective),
            'bond_members': interfaces.bond_members(context.effective)}


def verify_profile(name, profile, configuration):
    encap = profile.get('encapsulation', {})
    # Linux creates one device kind per tunnel.
    if len(encap) != 1 or not encap.keys() <= set(ip_tunnel.KINDS):
        raise ValidationError(f'{name}: select one tunnel encapsulation')
    kind, options = next(iter(encap.items()))
    family = 6 if kind.startswith('ip6') else 4

    # Fixed peers need a unicast remote of the selected outer family.
    if not profile.get('remote-address'):
        raise ValidationError(f'{name}: remote-address is required')
    for field in ('remote-address', 'source-address'):
        if field in profile:
            address = ip_address(profile[field])
            if address.version != family or address.is_multicast or address.is_unspecified:
                raise ValidationError(f'{name}: {field} must be a unicast IPv{family} address')

    source = profile.get('source-interface')
    front = profile.get('source-vrf')
    # Both selectors write the same native underlay link index.
    if source and front:
        raise ValidationError(f'{name}: choose source-interface or source-vrf')
    # Validate underlay references against the proposed topology before links are created.
    if source and (source == name or source not in configuration['inventory']):
        raise ValidationError(f'{name}: source-interface must be a different configured interface')
    if front and front not in configuration['vrfs']:
        raise ValidationError(f'{name}: source-vrf {front} is not configured')

    # Bridge and bond ports must carry Ethernet frames.
    if kind not in ('gretap', 'ip6gretap') and name in configuration['bridge_members'] | configuration['bond_members']:
        raise ValidationError(f'{name}: use GRETAP for an Ethernet member port')
    # A shared key already defines both directions.
    if (kind in ip_tunnel.GRE_KINDS and 'key' in options
            and any('key' in options.get(direction, {}) for direction in ('input', 'output'))):
        raise ValidationError(f'{name}: choose a shared key or directional keys')

    outer = profile.get('outer', {})
    # Each tunnel has only one outer header.
    if set(outer) - {f'ipv{family}'}:
        raise ValidationError(f'{name}: {kind} uses outer ipv{family} options')
    ipv4 = outer.get('ipv4', {})
    # Fixed IPv4 TTL forces PMTU discovery, while ignoring DF requires it disabled.
    disabled = 'disable-path-mtu-discovery' in ipv4
    if disabled and ipv4.get('ttl', 'inherit') != 'inherit':
        raise ValidationError(f'{name}: a fixed TTL requires path MTU discovery')
    # Only the IPv4 GRE drivers implement ignore-df.
    if 'ignore-df' in ipv4 and kind not in ip_tunnel.GRE_KINDS:
        raise ValidationError(f'{name}: ignore-df requires GRE over IPv4')
    if 'ignore-df' in ipv4 and not disabled:
        raise ValidationError(f'{name}: ignore-df requires disable-path-mtu-discovery')


def generate(configuration, context):
    profiles = configuration['profiles']
    links = {}
    for name, values in profiles.items():
        kind = next(iter(values['encapsulation']))
        links.update(interfaces.NetlinkManager.definitions(kind, interfaces.settings({name: values})))
        links[name]['attributes']['tunnel'] = ip_tunnel.settings(values)
    return links


def verify(configuration, context):
    profiles = configuration['profiles']
    # Use the common switched-port, routed-VRF and delegated-LAN checks.
    interfaces.verify_membership(profiles, vrfs=configuration['vrfs'], bridge_members=configuration['bridge_members'],
                                 bond_members=configuration['bond_members'])
    interfaces.verify_pd(configuration['inventory'], configuration['bridge_members'] | configuration['bond_members'])
    for name, profile in profiles.items():
        verify_profile(name, profile, configuration)

    # Check native ownership and conflicts in the same transaction used for apply.
    links = generate(configuration, context)
    netlink.normalize(links)
    interfaces.manager.request('validate', owner='tunnel', links=links, recovery=context.recovery)


def apply(links, context):
    interfaces.manager.replace('tunnel', links, recovery=context.recovery)
