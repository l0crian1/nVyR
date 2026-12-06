"""IKEv2 peers, authentication and ESP child policies."""

from ipaddress import ip_address, ip_network

from nvyr.errors import ValidationError
from nvyr.helpers import ipsec
from nvyr.helpers.validators import duration_seconds
from nvyr.tree import lookup


def get_config(context):
    return {'vpn': lookup(context.effective, ('vpn', 'ipsec'), {}),
            'xfrm': lookup(context.effective, ('interfaces', 'ipsec'), {}),
            'vti': lookup(context.effective, ('interfaces', 'vti'), {})}


def verify_proposals(profiles, ike):
    for name, profile in profiles.items():
        # An explicitly supplied list must contain complete native proposals.
        for number, proposal in profile.get('proposal', {}).items():
            enc = proposal.get('encryption', '')
            if not enc or (ike and not {'prf', 'dh-group'} <= proposal.keys()):
                raise ValidationError(f'{name} proposal {number}: incomplete proposal')
            # AEAD already authenticates data; conventional encryption needs a separate integrity transform.
            aead = 'gcm' in enc or enc == 'chacha20poly1305'
            if aead == ('integrity' in proposal):
                raise ValidationError(f'{name} proposal {number}: integrity must be specified only for non-AEAD encryption')
        # A soft rekey must occur before the hard expiry.
        if 'lifetime' in profile and 'rekey-time' in profile:
            if duration_seconds(profile['rekey-time']) >= duration_seconds(profile['lifetime']):
                raise ValidationError(f'{name}: rekey-time must be shorter than lifetime')


def verify(configuration, context):
    vpn = configuration['vpn']
    verify_proposals(vpn.get('ike-profile', {}), True)
    verify_proposals(vpn.get('esp-profile', {}), False)
    for name, peer in vpn.get('peer', {}).items():
        # Even a disabled peer must have enough information to load when enabled.
        if 'remote-address' not in peer or peer.get('ike-profile') not in vpn.get('ike-profile', {}):
            raise ValidationError(f'{name}: remote-address and a configured ike-profile are required')
        try:
            remote_ip = ip_address(peer['remote-address'])
        except ValueError:
            remote_ip = None  # A hostname is resolved by strongSwan.
        local_ip = ip_address(peer['local-address']) if 'local-address' in peer else None

        # Explicit outer addresses must be usable by the same IKE socket family.
        if local_ip and (local_ip.is_unspecified or local_ip.is_multicast or
                         (remote_ip and local_ip.version != remote_ip.version)):
            raise ValidationError(f'{name}: configure a unicast local-address in the remote endpoint family')

        auth = peer.get('authentication', {})
        # Bind credentials to explicit identities and use one authentication method.
        if not all(auth.get(k) for k in ('local-id', 'remote-id')) or (
                ('certificate' in auth) == ('pre-shared-key' in auth)):
            raise ValidationError(f'{name}: configure local-id, remote-id and one authentication method')
        if 'certificate' in auth:
            cert = auth['certificate']
            # The peer must authenticate against an explicit trust anchor and present a matching local key.
            if not all(cert.get(k) for k in ('private-key', 'local-certificate', 'trusted-ca')):
                raise ValidationError(f'{name}: local-certificate, private-key and trusted-ca are required')
            ipsec.check_certificate(cert)
        # IKE alone does not describe a site-to-site ESP tunnel.
        if not peer.get('child'):
            raise ValidationError(f'{name}: configure at least one child')
        for child_name, child in peer['child'].items():
            path = f'{name} child {child_name}'
            # Resolve references against the proposed configuration, including interfaces created in this commit.
            if child.get('esp-profile') not in vpn.get('esp-profile', {}):
                raise ValidationError(f'{path}: configure an existing esp-profile')
            interface = child.get('interface')
            if interface and interface not in configuration['xfrm'] and interface not in configuration['vti']:
                raise ValidationError(f'{path}: interface must be a configured XFRM or VTI interface')
            if interface in configuration['vti']:
                vti = configuration['vti'][interface]
                # A fixed VTI's outer endpoints must agree with IKE's connection endpoints.
                if not {'source-address', 'remote-address'} <= vti.keys():
                    raise ValidationError(f'{path}: {interface} requires source-address and remote-address')
                if remote_ip and remote_ip != ip_address(vti['remote-address']):
                    raise ValidationError(f'{path}: remote-address disagrees with {interface}')
                if local_ip and local_ip != ip_address(vti['source-address']):
                    raise ValidationError(f'{path}: local-address disagrees with {interface}')
            local = {ip_network(p).version for p in child.get('local-prefix', ())}
            remote = {ip_network(p).version for p in child.get('remote-prefix', ())}
            # Policy-based connections need explicit selectors. Routed children default to both families.
            if (not interface and not local) or local != remote:
                raise ValidationError(f'{path}: configure matching local and remote traffic selector families')


def generate(configuration, context):
    return ipsec.bundle(configuration)


def apply(bundle, context):
    ipsec.install(bundle)
