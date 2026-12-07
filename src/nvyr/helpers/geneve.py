"""Translate fixed-peer Geneve settings into kernel attributes."""

from ipaddress import ip_address

from nvyr.errors import ValidationError

DF = ('unset', 'set', 'inherit')
FIXED = {'ID': 'vni', 'PORT': 'destination-port', 'PORT_RANGE': 'source-port',
         'UDP_CSUM': 'checksum ipv4', 'UDP_ZERO_CSUM6_TX': 'checksum ipv6-zero-transmit',
         'UDP_ZERO_CSUM6_RX': 'checksum ipv6-zero-receive'}


def settings(name, profile):
    # Each fixed tunnel needs an explicit selector for its inbound and outbound frames.
    if 'vni' not in profile or 'remote-address' not in profile:
        raise ValidationError(f'{name}: Geneve requires vni and remote-address')

    remote = ip_address(profile['remote-address'])
    # Geneve has no device binding to scope an IPv6 link-local peer.
    if (remote.is_multicast or remote.is_unspecified or str(remote) == '255.255.255.255'
            or remote.version == 6 and (remote.is_link_local or remote.scope_id)):
        raise ValidationError(f'{name}: Geneve requires a unicast remote-address with an unambiguous scope')

    ports = profile.get('source-port', {})
    # An equal range selects automatic ports in Linux; an explicit range must be effective.
    if 'source-port' in profile and (set(ports) != {'minimum', 'maximum'} or int(ports['minimum']) >= int(ports['maximum'])):
        raise ValidationError(f'{name}: source-port requires minimum and maximum, with minimum below maximum')

    ttl = profile.get('ttl', 'auto')
    tos = profile.get('tos', '0')
    # Linux reserves wire setting 1 as the control value for inheriting the inner traffic class.
    if tos != 'inherit' and int(tos) == 1:
        raise ValidationError(f'{name}: Linux encodes tos 1 as inherit; use tos inherit')

    opts = {'ID': int(profile['vni']), 'PORT': int(profile.get('destination-port', 6081)),
            'PORT_RANGE': [int(ports.get('minimum', 0)), int(ports.get('maximum', 0))],
            'TOS': 1 if tos == 'inherit' else int(tos)}
    if ttl == 'inherit':
        opts['TTL_INHERIT'] = 1
    else:
        opts['TTL'] = 0 if ttl == 'auto' else int(ttl)

    checksum = profile.get('checksum', {})
    if remote.version == 4:
        # Flow labels and zero-checksum exceptions apply only to outer IPv6 packets.
        if 'flow-label' in profile or 'ipv6-zero-receive' in checksum or 'ipv6-zero-transmit' in checksum:
            raise ValidationError(f'{name}: flow-label and IPv6 checksum options require an IPv6 remote-address')
        opts.update(REMOTE=str(remote), DF=DF.index(profile.get('dont-fragment', 'unset')),
                    UDP_CSUM=int(checksum.get('ipv4') == 'enable'))
    else:
        # Only an IPv4 outer header carries DF and uses the IPv4 UDP checksum switch.
        if 'dont-fragment' in profile or 'ipv4' in checksum:
            raise ValidationError(f'{name}: dont-fragment and checksum ipv4 require an IPv4 remote-address')
        opts.update(REMOTE6=str(remote), LABEL=int(profile.get('flow-label', 0)),
                    UDP_ZERO_CSUM6_RX=int('ipv6-zero-receive' in checksum),
                    UDP_ZERO_CSUM6_TX=int('ipv6-zero-transmit' in checksum))

    return opts


def immutable_change(before, after):
    if ('REMOTE6' in before) != ('REMOTE6' in after):
        return 'underlay address family'
    for field, option in FIXED.items():
        if before.get(field) != after.get(field):
            return option
    # Writing the IPv6 peer also restores both native checksum defaults.
    if before.get('REMOTE6') != after.get('REMOTE6') and (after['UDP_ZERO_CSUM6_RX'] or after['UDP_ZERO_CSUM6_TX']):
        return 'IPv6 remote-address with zero-checksum options'


def changes(current, desired):
    changed = {key: value for key, value in desired.items() if key not in FIXED and current.get(key) != value}
    if current.get('TTL_INHERIT') and 'TTL' in desired:
        changed['TTL'] = desired['TTL']
    return changed
