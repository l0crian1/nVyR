"""Validate virtual routers and install the combined Keepalived configuration."""

from ipaddress import ip_address, ip_interface

from nvyr.errors import ValidationError
from nvyr.helpers import interfaces, vrrp
from nvyr.helpers.template import render
from nvyr.tree import lookup


def get_config(context):
    return lookup(context.effective, ('protocols', 'vrrp'), {})


def verify(configuration, context):
    groups = configuration.get('group', {})
    links = dict(interfaces.configured(context.effective))
    device_names = set(links) | set(lookup(context.effective, ('vrf', 'name'), {}))
    elections = set()
    virtual_addresses = set()
    memberships = {}

    for name, sync in configuration.get('sync-group', {}).items():
        members = sync.get('member', [])
        # Synchronization requires two distinct configured virtual routers.
        if len(set(members)) < 2:
            raise ValidationError(f'VRRP sync-group {name} requires at least two members')

        for member in members:
            # A native instance has one synchronization state machine.
            if member not in groups or member in memberships:
                raise ValidationError(f'VRRP sync-group {name}: unknown or already synchronized member {member}')

            memberships[member] = sync

    for name, settings in groups.items():
        where = f'VRRP group {name}'
        interface = settings.get('interface')
        addresses = [ip_interface(value) for value in settings.get('address', [])]
        # A disabled group may be staged before its addresses and interface are known.
        if 'disable' in settings:
            continue
        # A working election needs a link, an identifier and at least one VIP.
        if not interface or 'vrid' not in settings or not addresses:
            raise ValidationError(f'{where}: interface, vrid and address are required')

        if 'virtual-mac' in settings:
            device = vrrp.vmac_name(name)
            # Each virtual MAC needs its own link and conntrack entry in the host namespace.
            if device in device_names:
                raise ValidationError(f'{where}: virtual MAC interface name {device} is already in use')
            device_names.add(device)

        sync = memberships.get(name, {})
        tracked = vrrp.tracking(settings)
        shared = vrrp.tracking(sync)
        for link in (interface, *tracked, *shared):
            # The daemon observes links in the default network namespace, including network VRFs.
            if any(links.get(part, {}).get('service-vrf') for part in (link, link.partition('.')[0])):
                raise ValidationError(f'{where}: {link} belongs to a service VRF')

        # Primary link loss already faults the instance. A second weight would be ignored.
        if interface in tracked or interface in shared or tracked.keys() & shared.keys():
            raise ValidationError(f'{where}: an interface cannot be tracked twice')

        version = int(settings['version'])
        family = addresses[0].version
        # All advertised addresses share the VRRP packet's address family.
        if any(addr.version != family for addr in addresses) or (family == 6 and version == 2):
            raise ValidationError(f'{where}: use one address family per group and version 3 for IPv6')
        # VRRPv3 requires a link-local address first in an IPv6 advertisement.
        if family == 6 and not any(addr.ip.is_link_local for addr in addresses):
            raise ValidationError(f'{where}: include a link-local IPv6 virtual address')

        key = (interface, family, int(settings['vrid']))
        # Peers distinguish elections by link, family and VRID.
        if key in elections:
            raise ValidationError(f'{where}: duplicate VRID on {interface} for IPv{family}')
        elections.add(key)

        for addr in addresses:
            identity = (interface, addr.ip)
            # Two elections cannot add and remove the same address on the same interface.
            if identity in virtual_addresses or addr.ip.is_multicast or addr.ip.is_unspecified:
                raise ValidationError(f'{where}: duplicate or non-unicast virtual address {addr.ip}')
            virtual_addresses.add(identity)
            # Keepalived takes addresses down on withdrawal. Leave interface-owned addresses alone.
            if any(ip_interface(v).ip == addr.ip for v in links.get(interface, {}).get('address', [])
                   if v not in ('dhcp', 'dhcpv6')):
                raise ValidationError(f'{where}: {addr.ip} is already a static address of {interface}')

        interval = int(settings['advertisement-interval'])
        # VRRPv2 encodes seconds in eight bits, v3 centiseconds in twelve bits.
        if (version == 2 and interval % 1000) or (version == 3 and (interval % 10 or interval > 40950)):
            raise ValidationError(f'{where}: use whole seconds for v2 or 10–40950 ms in 10 ms steps for v3')

        preempt = settings.get('preempt', {})
        # Delayed preemption only applies when preemption is enabled.
        if 'disable' in preempt and 'delay' in preempt:
            raise ValidationError(f'{where}: preempt disable and delay are mutually exclusive')
        # Weights on individual members can cause a synchronization group to oscillate.
        if sync and any('decrement' in options for options in tracked.values()):
            raise ValidationError(f'{where}: configure weighted tracking on the sync-group')
        # An address owner has fixed priority and immediately preempts other speakers.
        if int(settings['priority']) == 255 and (preempt or any('decrement' in opt
                                                                for opt in (*tracked.values(), *shared.values()))):
            raise ValidationError(f'{where}: priority 255 is incompatible with preempt overrides or decrements')

        unicast = settings.get('unicast', {})
        peers = [ip_address(peer) for peer in unicast.get('peer', [])]
        source = ip_address(unicast['source-address']) if 'source-address' in unicast else None
        # Explicit unicast operation must have a destination, even if the source is automatic.
        if 'unicast' in settings and not peers:
            raise ValidationError(f'{where}: unicast requires a peer')
        # Source and destinations must be distinct unicast addresses in the election family.
        if source in peers or any(addr.version != family or addr.is_multicast or addr.is_unspecified
                                  for addr in peers + ([source] if source else [])):
            raise ValidationError(f'{where}: use distinct local and remote IPv{family} unicast addresses')


def generate(configuration, context):
    if any('disable' not in group for group in configuration.get('group', {}).values()):
        return render('keepalived/keepalived.conf.j2', {'configuration': configuration})
    return None


def apply(plan, context):
    vrrp.install(plan)
