"""Configure explicit BFD peers and shared profiles in FRR."""

from ipaddress import ip_address

from nvyr.errors import ValidationError
from nvyr.helpers import frr_bfd, frr_reload, interfaces
from nvyr.helpers.template import render
from nvyr.tree import lookup


def get_config(context):
    tree = context.effective
    default = lookup(tree, ('protocols', 'bfd'), {})
    peers = {'default': default.get('peer', {})}
    for vrf, settings in lookup(tree, ('vrf', 'name'), {}).items():
        peers[vrf] = lookup(settings, ('protocols', 'bfd', 'peer'), {})
    return {'profiles': default.get('profile', {}), 'peers': peers,
            'interfaces': dict(interfaces.configured(tree)), 'keychains': lookup(tree, ('policy', 'key-chain'), {})}


def verify_authentication(name, keychains, where):
    keys = lookup(keychains, (name, 'key'), {})
    # An unresolved or empty native keychain cannot authenticate packets.
    if not keys:
        raise ValidationError(f'{where}: BFD key-chain {name!r} requires a configured key')
    for identifier, key in keys.items():
        # BFD carries an eight-bit key ID and bfdd accepts secrets up to 20 bytes.
        if int(identifier) > 255 or not 1 <= len(key.get('secret', '').encode()) <= 20:
            raise ValidationError(f'{where}: BFD key {identifier} requires ID 0-255 and a 1-20 byte secret')
        # Of the algorithms offered by nVyR keychains, bfdd implements keyed SHA-1.
        if key.get('algorithm') not in ('sha-1', 'hmac-sha-1'):
            raise ValidationError(f'{where}: BFD key {identifier} requires sha-1 or hmac-sha-1')


def verify(configuration, context):
    profiles = configuration['profiles']
    for name, profile in profiles.items():
        auth = profile.get('authentication', {})
        # Meticulous sequence checking requires an authentication key.
        if 'authentication' in profile and 'key-chain' not in auth:
            raise ValidationError(f'BFD profile {name}: authentication requires a key-chain')
        if 'key-chain' in auth:
            verify_authentication(auth['key-chain'], configuration['keychains'], f'BFD profile {name}')
    for vrf, peers in configuration['peers'].items():
        seen = {}
        for name, peer in peers.items():
            where = f'BFD peer {name} in VRF {vrf}'
            # The user-visible name alone does not identify a remote endpoint.
            if 'remote-address' not in peer:
                raise ValidationError(f'{where}: remote-address is required')
            remote = ip_address(peer['remote-address'])
            local = ip_address(peer['local-address']) if 'local-address' in peer else None
            interface = peer.get('interface')
            multihop = 'multihop' in peer
            # Control packets use matching unicast endpoint families.
            if remote.is_multicast or remote.is_unspecified or local and (
                    local.version != remote.version or local.is_multicast or local.is_unspecified):
                raise ValidationError(f'{where}: use unicast endpoints in the same address family')
            # Link-local IPv6 endpoints need a link to identify their scope.
            if remote.version == 6 and (remote.is_link_local or local and local.is_link_local) and not interface:
                raise ValidationError(f'{where}: IPv6 link-local endpoints require an interface')
            # FRR keys a multihop peer by its source and destination, without an interface.
            if multihop and (not local or interface):
                raise ValidationError(f'{where}: multihop requires local-address and excludes interface')
            # The configured interface and the BFD socket must use the same VRF.
            if interface and configuration['interfaces'].get(interface, {}).get('vrf', 'default') != vrf:
                raise ValidationError(f'{where}: interface {interface} is outside the peer VRF')
            # Missing profiles otherwise silently fall back to daemon defaults.
            if 'profile' in peer and peer['profile'] not in profiles:
                raise ValidationError(f"{where}: BFD profile {peer['profile']!r} is not configured")
            profile = profiles.get(peer.get('profile'), {})
            # Echo is single-hop; minimum TTL filtering applies only to multihop peers.
            if multihop and ('echo' in profile or 'echo' in peer):
                raise ValidationError(f'{where}: echo requires a single-hop session')
            if not multihop and 'minimum-ttl' in peer:
                raise ValidationError(f'{where}: minimum-ttl requires multihop')
            # A peer may inherit the authentication keychain from its profile.
            auth = peer.get('authentication', {})
            if 'authentication' in peer and 'key-chain' not in auth and 'key-chain' not in profile.get('authentication', {}):
                raise ValidationError(f'{where}: authentication requires a key-chain')
            if 'key-chain' in auth:
                verify_authentication(auth['key-chain'], configuration['keychains'], where)
            identity = (remote, multihop, local if multihop else interface)
            # Different operator names may not claim the same native session.
            if identity in seen:
                raise ValidationError(f'{where}: same BFD session as {seen[identity]}')
            seen[identity] = name


def generate(configuration, context):
    return frr_bfd.adapter.desired(render('frr/bfd.conf.j2', configuration))


def apply(generated, context):
    frr_reload.manager.apply('bfd', generated, context.state_directory, adapter=frr_bfd.adapter,
                             daemons=('bfdd',), recovery=context.recovery)
