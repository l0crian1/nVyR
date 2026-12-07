"""Fixed-peer Geneve Ethernet tunnels."""

from nvyr.errors import ValidationError
from nvyr.helpers import geneve, interfaces, netlink
from nvyr.tree import lookup


def get_config(context):
    return {
        'profiles': lookup(context.effective, ('interfaces', 'geneve'), {}),
        'inventory': dict(interfaces.configured(context.effective)),
        'vrfs': lookup(context.effective, ('vrf', 'name'), {}),
        'bridge_members': interfaces.bridge_members(context.effective),
        'bond_members': interfaces.bond_members(context.effective),
    }


def generate(configuration, context):
    profiles = configuration['profiles']
    links = interfaces.NetlinkManager.definitions('geneve', interfaces.settings(profiles))
    for name, profile in profiles.items():
        links[name]['attributes']['geneve'] = geneve.settings(name, profile)

    return links


def verify(configuration, context):
    # A routed port needs a configured VRF; a switched port takes its addresses on the bridge.
    interfaces.verify_membership(configuration['profiles'], vrfs=configuration['vrfs'],
                                 bridge_members=configuration['bridge_members'], bond_members=configuration['bond_members'])

    # Check the delegated-prefix consumers against the candidate interface inventory.
    interfaces.verify_pd(configuration['inventory'], configuration['bridge_members'] | configuration['bond_members'])

    links = generate(configuration, context)
    owners = {}
    ipv6_receive = {}
    for name, spec in links.items():
        opts = spec['attributes']['geneve']
        key = (opts.get('REMOTE') or opts['REMOTE6'], opts['PORT'], opts['ID'])
        # Linux demultiplexes received frames by peer, destination port and VNI.
        if key in owners:
            raise ValidationError(f'{name}: remote-address, destination-port and VNI already belong to {owners[key]}')
        owners[key] = name
        if 'REMOTE6' in opts:
            # All IPv6 tunnels on this port share the first socket's receive-checksum policy.
            receive = opts['UDP_ZERO_CSUM6_RX']
            if ipv6_receive.setdefault(opts['PORT'], receive) != receive:
                raise ValidationError(f"{name}: IPv6 Geneve interfaces sharing destination-port {opts['PORT']} "
                                      "must agree on checksum ipv6-zero-receive")

    netlink.normalize(links)
    interfaces.manager.request('validate', owner='geneve', links=links, recovery=context.recovery)


def apply(links, context):
    interfaces.manager.replace('geneve', links, recovery=context.recovery)
