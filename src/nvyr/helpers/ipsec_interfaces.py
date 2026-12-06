"""Routed IPsec link definitions shared by the XFRM and VTI configuration scripts."""

from ipaddress import ip_address

from nvyr.errors import ValidationError
from nvyr.helpers import interfaces
from nvyr.tree import lookup


def configuration(context, kind):
    return {'profiles': lookup(context.effective, ('interfaces', kind), {}),
            'vrfs': lookup(context.effective, ('vrf', 'name'), {}),
            'inventory': dict(interfaces.configured(context.effective)) if kind == 'ipsec' else {},
            'ports': interfaces.bridge_members(context.effective) | interfaces.bond_members(context.effective)}


def definitions(configuration, owner):
    links = {}
    identifiers = set()
    for name, profile in configuration['profiles'].items():
        # These layer-three links cannot switch Ethernet or join a bond.
        if name in configuration['ports']:
            raise ValidationError(f'{name}: routed IPsec interfaces cannot be bridge or bond ports')
        # Resolve the inner routing instance against the candidate before installing links.
        if 'vrf' in profile and profile['vrf'] not in configuration['vrfs']:
            raise ValidationError(f"{name}: unknown VRF {profile['vrf']}")
        if owner == 'ipsec':
            # Linux binds inbound/outbound policy through a unique nonzero local interface ID.
            if 'interface-id' not in profile or int(profile['interface-id']) in identifiers:
                raise ValidationError(f'{name}: configure a unique interface-id')
            interface = profile.get('source-interface')
            vrf = profile.get('source-vrf')
            # The kernel accepts a single lower link index for an XFRM device.
            if interface and vrf:
                raise ValidationError(f'{name}: choose source-interface or source-vrf')
            # The lower link must resolve to another interface in the proposed topology.
            if interface and (interface == name or interface not in configuration['inventory']):
                raise ValidationError(f'{name}: source-interface must be a different configured interface')
            # A front-door VRF uses the routing instance's own kernel device.
            if vrf and vrf not in configuration['vrfs']:
                raise ValidationError(f'{name}: source-vrf {vrf} is not configured')
            kind = 'xfrm'
            options = {'if_id': int(profile['interface-id'])}
            if interface or vrf:
                options['link'] = interface or vrf
            identifiers.add(options['if_id'])
        else:
            # A fixed VTI uses two outer endpoints of the same family.
            if not {'source-address', 'remote-address'} <= profile.keys():
                raise ValidationError(f'{name}: configure source-address and remote-address')
            local, remote = (ip_address(profile[k]) for k in ('source-address', 'remote-address'))
            if local == remote or local.version != remote.version or any(
                    a.is_multicast or a.is_unspecified for a in (local, remote)):
                raise ValidationError(f'{name}: configure distinct unicast endpoints of the same family')
            # Both marks must select the matching local policies.
            keys = profile.get('key', {})
            if 'inbound' not in keys or 'outbound' not in keys:
                raise ValidationError(f'{name}: configure inbound and outbound keys')
            kind = 'vti' if local.version == 4 else 'vti6'
            options = {'local': str(local), 'remote': str(remote),
                       'ikey': int(keys['inbound']), 'okey': int(keys['outbound'])}

        links.update(interfaces.NetlinkManager.definitions(kind, interfaces.settings({name: profile})))
        links[name]['attributes']['ipsec-link'] = options
    return links
