"""Manage FRR static routes and IPv4 kernel local routes for each routing instance."""

import ipaddress

from nvyr.errors import RecoveryError, ValidationError
from nvyr.helpers import frr_reload, frr_static, interfaces, static_local
from nvyr.helpers.template import render
from nvyr.tree import lookup

ROOT = ('protocols', 'static')
DEFAULT_VRF = 'default'


def _configuration(tree, scripts):
    static, local = {}, {}
    for vrf in {DEFAULT_VRF, *scripts.get('static', {}).get('vrf', ())}:
        root = () if vrf == DEFAULT_VRF else ('vrf', 'name', vrf)
        static[vrf] = lookup(tree, (*root, *ROOT), {})
        local[vrf] = lookup(tree, (*root, 'protocols', 'local-route'), {})
    return static, local


def get_config(context):
    return _configuration(context.effective, context.scripts)


def _verify_paths(route, vrf, path, local, version):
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
                    has_paths, has_gateways = _verify_paths(values, vrf, location, local, 4 if family == 'route' else 6)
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
        defined = {ipaddress.ip_network(p) for p, route in lookup(static[vrf], ('route',), {}).items()
                   if 'disable' not in route}
        for prefix, route in routes.items():
            if 'disable' in route:
                continue
            # Local delivery needs a device; the prefix deliberately has no interface address.
            if 'interface' not in route:
                raise ValidationError(f'VRF {vrf}: local-route {prefix} requires an interface')
            network = ipaddress.ip_network(prefix)
            # One static advertisement must have exactly one configuration owner.
            if network in defined:
                raise ValidationError(f'VRF {vrf}: local-route {prefix} duplicates another route to {network}')
            defined.add(network)


def frr_sections(configuration, local=None):
    generated = {}
    for vrf, routes in sorted(configuration.items()):
        text = render('frr/static.conf.j2', {'vrf': vrf, 'configuration': routes})
        lines = text.strip().splitlines()
        for prefix, route in (local or {}).get(vrf, {}).items():
            if 'disable' not in route:
                lines.append(f'ip route {ipaddress.ip_network(prefix)} blackhole')
        generated[vrf] = sorted(lines)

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
    return frr_sections(static, local), delivery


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
    reloaded = False
    try:
        static_local.install(delivery, before)
        _reload(sections, context)
        reloaded = True
        static_local.withdraw(delivery, before)
    except Exception:
        try:
            current = static_local.installed()
            static_local.install(before, current)
            if reloaded:
                _reload(frr_sections(*previous), context)
            static_local.withdraw(before, current)
        except Exception as error:
            raise RecoveryError(f'Unable to restore local routes: {error}') from error
        raise
