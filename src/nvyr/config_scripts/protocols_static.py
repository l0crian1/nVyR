"""Manage FRR static routes and IPv4 kernel local routes for each routing instance."""

import ipaddress

from nvyr.errors import RecoveryError, ValidationError
from nvyr.helpers import frr_reload, frr_static, interfaces, static_local
from nvyr.helpers.frr_bfd import verify_profile
from nvyr.helpers.template import render
from nvyr.tree import lookup

ROOT = ('protocols', 'static')
DEFAULT_VRF = 'default'


def _route_interfaces(protocols):
    for local in protocols.get('local-route', {}).values():
        if 'disable' not in local and 'interface' in local:
            yield local['interface']

    static = protocols.get('static', {})
    for family in ('route', 'route6'):
        for route in static.get(family, {}).values():
            if 'disable' in route:
                continue

            sources = lookup(route, ('source-specific', 'from'), {})
            for paths in (route, *sources.values()):
                if 'disable' in paths:
                    continue
                for name, options in paths.get('interface', {}).items():
                    if 'disable' not in options:
                        yield name
                for hop in paths.get('next-hop', {}).values():
                    if 'disable' not in hop and 'interface' in hop:
                        yield hop['interface']


def apply_after(effective):
    """Finish configuring explicitly referenced devices before installing their routes."""
    names = set(_route_interfaces(effective.get('protocols', {})))
    for vrf in lookup(effective, ('vrf', 'name'), {}).values():
        names.update(_route_interfaces(vrf.get('protocols', {})))

    if not names:
        return ()
    return tuple(owner for owner, profiles in effective.get('interfaces', {}).items()
                 if any(name in names for name, _ in interfaces.instances(profiles)))


def _configuration(tree, scripts):
    static, local = {}, {}
    for vrf in {DEFAULT_VRF, *scripts.get('static', {}).get('vrf', ())}:
        root = () if vrf == DEFAULT_VRF else ('vrf', 'name', vrf)
        static[vrf] = lookup(tree, (*root, *ROOT), {})
        local[vrf] = lookup(tree, (*root, 'protocols', 'local-route'), {})
    return static, local


def get_config(context):
    return _configuration(context.effective, context.scripts)


def _verify_paths(route, vrf, path, local, version, context):
    """Check relationships between enabled paths, not schema-validated values."""
    identities = set()
    preferences = {}
    gateways = False
    entries = [('next-hop', address, values) for address, values in lookup(route, ('next-hop',), {}).items()]
    entries.extend(('interface', name, values) for name, values in lookup(route, ('interface',), {}).items())
    entries.extend((kind, '', route[kind]) for kind in ('blackhole', 'reject') if kind in route)

    for kind, name, values in entries:
        if 'disable' in values:
            continue

        location = f'{path} {kind}' + (f' {name}' if name else '')
        discard = kind in ('blackhole', 'reject')
        resolution_vrf = lookup(values, ('vrf',), vrf)
        interface = name if kind == 'interface' else lookup(values, ('interface',), '')
        address = ipaddress.ip_address(name) if kind == 'next-hop' else None

        # An explicit-null bottom label must identify the payload's address family.
        labels = lookup(values, ('label',), '').split('/')
        if labels[-1] == ('2' if version == 4 else '0'):
            raise ValidationError(f'{location}: explicit-null label does not match IPv{version}')

        if kind == 'next-hop':
            # On-link resolution needs an explicit egress interface.
            if 'onlink' in values and not interface:
                raise ValidationError(f'{location}: onlink requires an interface')
            # IPv6 link-local addresses are meaningful only within an interface scope.
            if address.version == 6 and address.is_link_local and not interface:
                raise ValidationError(f'{location}: an IPv6 link-local next hop requires an interface')

            bfd = values.get('bfd', {})
            verify_profile(bfd, context, location)
            # BFD probes use the next hop's address family, including IPv6 next hops for IPv4 routes.
            if 'source-address' in bfd and ipaddress.ip_address(bfd['source-address']).version != address.version:
                raise ValidationError(f'{location}: BFD source and next hop must have the same address family')
            # Multihop probes cannot route to an IPv6 link-local endpoint.
            if 'multihop' in bfd and address.version == 6 and address.is_link_local:
                raise ValidationError(f'{location}: multihop BFD requires a non-link-local next hop')

            gateways = True
            if local is not None:
                if resolution_vrf not in local:
                    local[resolution_vrf] = interfaces.local_addresses(vrf=resolution_vrf)
                # A next hop cannot resolve to the router itself in the selected VRF.
                if address in local[resolution_vrf]:
                    raise ValidationError(f'{location}: next hop is an IP address assigned to the local system in VRF {resolution_vrf}')

        # Both discard actions have the same FRR key; canonical IP spellings can
        # also collapse different CLI tags into a single native next hop.
        identity = ('discard' if discard else kind, resolution_vrf, str(address) if address else '', interface)
        if identity in identities:
            raise ValidationError(f'{location}: duplicates another enabled forwarding identity (blackhole and reject are mutually exclusive)')

        identities.add(identity)
        preference = (int(lookup(values, ('distance',), 1)), int(lookup(values, ('metric',), 0)))
        # FRR cannot mix discard and forwarding next hops in one ECMP preference group.
        if preference in preferences and preferences[preference] != discard:
            raise ValidationError(f'{location}: forwarding and discard paths cannot share distance {preference[0]} '
                                  f'and metric {preference[1]}; give the fallback a different preference')
        preferences[preference] = discard

    return bool(identities), gateways


def verify_static(configuration, context):
    """Validate enabled routes in the VRF-keyed effective configuration.

    Destination/source identities must be unique and each enabled route must have
    a usable forwarding or discard path. Live next-hop checks are deferred during
    commit check; ordinary commits cache those observations separately per VRF.
    """
    # None skips host queries during commit check; normal commits cache per VRF.
    local = None if context.check_only else {}
    skipped = False

    for vrf, routes in configuration.items():
        identities = set()

        for family in ('route', 'route6'):
            for prefix, route in lookup(routes, (family,), {}).items():
                if 'disable' in route:
                    continue

                path = f'VRF {vrf}: protocols static {family} {prefix}'
                sources = lookup(route, ('source-specific', 'from'), {})
                groups = [(None, route), *sources.items()]
                enabled = False

                for source, values in groups:
                    if 'disable' in values:
                        continue

                    location = path if source is None else f'{path} source-specific from {source}'
                    has_paths, has_gateways = _verify_paths(values, vrf, location, local, 4 if family == 'route' else 6, context)
                    skipped |= context.check_only and has_gateways

                    if not has_paths:
                        # A destination can exist solely to contain source-specific routes.
                        if source is not None:
                            raise ValidationError(f'{location}: at least one enabled next-hop, interface, blackhole or reject is required')
                        continue

                    identity = (family, str(ipaddress.ip_network(prefix)),
                                str(ipaddress.ip_network(source)) if source is not None else '::/0')
                    # Canonical prefixes and an explicit ::/0 source must not duplicate a route.
                    if identity in identities:
                        raise ValidationError(f'{location}: duplicates another destination/source route')

                    identities.add(identity)
                    enabled = True

                # An enabled destination needs at least one enabled forwarding or discard path.
                if not enabled:
                    raise ValidationError(f'{path}: at least one enabled next-hop, interface, blackhole or reject is required; '
                                          'disable the prefix to withdraw all its paths')

    if skipped:
        context.report('Static routing: skipped next-hop host address checks; they run during commit.\n')


def verify(configuration, context):
    static, local = configuration
    verify_static(static, context)
    for vrf, routes in local.items():
        defined = set()
        for prefix, route in routes.items():
            if 'disable' in route:
                continue
            # Local delivery needs a device; the prefix deliberately has no interface address.
            if 'interface' not in route:
                raise ValidationError(f'VRF {vrf}: local-route {prefix} requires an interface')
            network = ipaddress.ip_network(prefix)
            # Two local routes cannot select different delivery devices for the same prefix.
            if network in defined:
                raise ValidationError(f'VRF {vrf}: local-route {prefix} duplicates another route to {network}')
            defined.add(network)


def frr_sections(configuration):
    generated = {}
    for vrf, routes in sorted(configuration.items()):
        text = render('frr/static.conf.j2', {'vrf': vrf, 'configuration': routes})
        generated[vrf] = sorted(text.strip().splitlines())

    return generated


def generate(configuration, context):
    static, local = configuration
    delivery = {}
    for vrf, routes in local.items():
        for prefix, route in routes.items():
            if 'disable' in route:
                continue
            network = str(ipaddress.ip_network(prefix))
            table = 255 if vrf == DEFAULT_VRF else int(lookup(context.effective, ('vrf', 'name', vrf, 'table')))
            delivery[table, network] = route['interface']
    return frr_sections(static), delivery


def _reload(generated, context):
    frr_reload.manager.apply('static', generated, context.state_directory,
                             adapter=frr_static.adapter, daemons=('staticd', 'zebra'),
                             recovery=context.recovery)


def apply(generated, context):
    sections, delivery = generated
    previous = _configuration(context.previous_effective, context.previous_scripts)
    if not delivery and not any(previous[1].values()):
        _reload(sections, context)
        return

    before = static_local.installed()
    try:
        static_local.install(delivery, before)
        static_local.withdraw(delivery, before)
        _reload(sections, context)
    except Exception:
        try:
            current = static_local.installed()
            static_local.install(before, current)
            static_local.withdraw(before, current)
        except Exception as error:
            raise RecoveryError(f'Unable to restore local routes: {error}') from error
        raise
