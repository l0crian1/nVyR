"""Validate the mirroring policy separately from the early boot firewall."""

import ipaddress

from nvyr.config_scripts.firewall import verify_key_size, verify_limits
from nvyr.errors import ValidationError
from nvyr.helpers import interfaces, nftables, nftables_formatters as nft
from nvyr.helpers import port_mirroring as mirror
from nvyr.render import ordered_tree
from nvyr.tree import lookup


def get_config(context):
    return ordered_tree(lookup(context.effective, ('firewall', 'port-mirroring'), {}))


def verify_tunnels(configuration):
    families = set()
    for name, device in configuration.get('erspan-interface', {}).items():
        outer = device.get('outer-family')
        # The kind of external transmit device depends on its underlay.
        if not outer:
            raise ValidationError(f'{name}: specify outer-family')
        # Each Linux network namespace can have one external ERSPAN transmitter per family.
        if outer in families:
            raise ValidationError(f'{name}: only one external ERSPAN transmitter is available for {outer}')
        families.add(outer)

    for name, tunnel in configuration.get('erspan', {}).items():
        # A tunnel object needs both a collector and a session identifier.
        if 'remote-address' not in tunnel or 'session-id' not in tunnel:
            raise ValidationError(f'{name}: specify remote-address and session-id')
        # Both endpoints are in the same outer IP header.
        if ('source-address' in tunnel and
                ipaddress.ip_address(tunnel['source-address']).version != ipaddress.ip_address(tunnel['remote-address']).version):
            raise ValidationError(f'{name}: source and remote address families differ')
        # The two on-wire ERSPAN formats carry different metadata.
        if ('type-ii' in tunnel) == ('type-iii' in tunnel):
            raise ValidationError(f'{name}: select type-ii or type-iii')
        # The available header fields must be completely specified.
        if 'type-ii' in tunnel and 'index' not in tunnel['type-ii']:
            raise ValidationError(f'{name}: specify the type-ii index')
        # Type III carries both direction and hardware port identification.
        if 'type-iii' in tunnel and set(tunnel['type-iii']) != {'direction', 'hardware-id'}:
            raise ValidationError(f'{name}: specify type-iii direction and hardware-id')
    return families


def verify_maps(configuration):
    tunnels = configuration.get('erspan', {})
    for name, mapping in configuration.get('erspan-map', {}).items():
        fields = nft.nft_group_fields(mapping)
        # A lookup must identify at least one field even if it currently has no entries.
        if not fields:
            raise ValidationError(f'{name}: specify the map match fields')
        keys = set()
        for tag, entry in mapping.get('entry', {}).items():
            # Every row must supply exactly the keys in the declared tuple.
            if nft.nft_present_fields(entry) != set(fields):
                raise ValidationError(f'{name} entry {tag}: fields must match the declared key')
            key = mirror.entry_key(fields, entry)
            # A key can select only one tunnel, independently of entry names.
            if key in keys:
                raise ValidationError(f'{name} entry {tag}: duplicate map key {key}')
            keys.add(key)
        if mapping.get('entry'):
            verify_key_size(fields, mirror.map_family(mapping, 'ipv6'), name)

        families = set()
        for result in nft.nft_map_results(mapping):
            # All map results must resolve to a configured tunnel object.
            if result.get('erspan') not in tunnels:
                raise ValidationError(f'{name}: each map result needs a configured ERSPAN tunnel')
            families.add(mirror.tunnel_family(tunnels[result['erspan']]))
        # One map lookup feeds a single IPv4 or IPv6 transmit device.
        if len(families) > 1:
            raise ValidationError(f'{name}: all results must use the same outer family')


def verify(configuration, context):
    families = verify_tunnels(configuration)
    verify_maps(configuration)
    tunnels = configuration.get('erspan', {})
    maps = configuration.get('erspan-map', {})
    for interface, direction, number, rule in mirror.rules(configuration):
        path = ('firewall', 'port-mirroring', 'interface', interface, direction, 'rule', number)
        label = ' '.join(path)
        # Each rule needs an operation or a verdict.
        if 'action' not in rule and 'dup' not in rule:
            raise ValidationError(f'{label}: specify dup or action')
        # A redirect consumes the original and needs an explicit target.
        if (rule.get('action') == 'fwd') != ('fwd-target' in rule):
            raise ValidationError(f'{label}: configure action fwd and fwd-target together')
        # A sampler needs a packet interval to select any frames.
        if 'sample' in rule and 'every' not in rule['sample']:
            raise ValidationError(f'{label}: specify sample every')
        scope = mirror.rules_family(rule)
        nftables.verify_ports(rule, ('firewall', scope, *path[2:]))
        verify_limits(rule, path, family=scope)
        fields = set(rule.get('limit', {}).get('per', '').split(','))
        for key in ('dup', 'fwd-target'):
            if key not in rule:
                continue
            target = rule[key]
            # One transmit operation must identify exactly one destination.
            if len(target) != 1:
                raise ValidationError(f'{label} {key}: select one destination')
            refs = []
            mapping = None
            if 'erspan-map' in target:
                mapping = maps.get(target['erspan-map'])
                # The map must be present in the proposed configuration.
                if mapping is None:
                    raise ValidationError(f'{label}: unknown ERSPAN map {target["erspan-map"]}')
                refs = mirror.map_tunnels(mapping)
            elif 'erspan' in target:
                refs = [target['erspan']]
            for ref in refs:
                # Each ERSPAN destination needs a matching external interface.
                if ref not in tunnels or mirror.tunnel_family(tunnels[ref]) not in families:
                    raise ValidationError(f'{label}: {ref} needs a configured tunnel and matching ERSPAN transmitter')
            if mapping:
                fields.update(nft.nft_group_fields(mapping))
                if refs:
                    mirror.map_family(mapping, scope)
            # Sending into this same egress hook would recursively evaluate this rule.
            if direction == 'egress' and mirror.transmitter(configuration, target) == interface:
                raise ValidationError(f'{label}: cannot transmit into the same egress hook')
        # The incoming hook has neither a selected output port nor a conntrack record.
        if direction == 'ingress' and fields & {'outbound-interface', 'outbound-link-group', 'connection-mark'}:
            raise ValidationError(f'{label}: outgoing interface and connection keys require egress')

    # Native preflight checks concatenations and hook compatibility without depending on live indices.
    interfaces.manager.request('check-port-mirroring', configuration=configuration, recovery=context.recovery)


def generate(configuration, context):
    return configuration


def apply(configuration, context):
    interfaces.manager.request('replace-port-mirroring', configuration=configuration, recovery=context.recovery)
