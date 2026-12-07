"""Configure OpenFabric in the default routing instance."""

from nvyr.errors import ValidationError
from nvyr.helpers import frr_openfabric, frr_reload, interfaces
from nvyr.helpers.frr_policy import verify_igp_route_map
from nvyr.helpers.template import render
from nvyr.helpers.verification import require_fields
from nvyr.tree import lookup


def get_config(context):
    return {'openfabric': lookup(context.effective, ('protocols', 'openfabric'), None),
            'interfaces': dict(interfaces.configured(context.effective)),
            'route_maps': lookup(context.effective, ('policy', 'route-map'), {})}


def verify_authentication(settings, path):
    # FRR needs the encoding and secret in a single authentication command.
    if 'authentication' in settings:
        require_fields(settings['authentication'], ('mode', 'password'), path + ' authentication')


def verify(configuration, context):
    settings = configuration['openfabric']
    if settings is None:
        return

    nets = settings.get('net', ())
    # Each area address identifies the same router and fabricd accepts up to three.
    if not 1 <= len(nets) <= 3 or len({net.replace('.', '').lower()[-14:-2] for net in nets}) != 1:
        raise ValidationError('OpenFabric requires one to three NETs with the same system ID')
    verify_authentication(settings, 'protocols openfabric')

    timers = settings.get('timers', {})
    refresh = int(timers.get('lsp-refresh', 900))
    # Preserve enough time to regenerate and flood the LSP before it expires.
    if not int(timers.get('lsp-generation', 30)) < refresh <= int(timers.get('lsp-lifetime', 1200)) - 300:
        raise ValidationError('OpenFabric LSP refresh must exceed generation and be at least 300 seconds below lifetime')
    # The IETF backoff algorithm needs all five timer operands together.
    if 'delay' in settings.get('spf', {}):
        require_fields(settings['spf']['delay'], ('initial', 'short', 'long', 'hold-down', 'time-to-learn'),
                       'OpenFabric SPF delay')

    for family in settings.get('address-family', {}).values():
        entries = [family.get('default-originate', {}), *family.get('redistribute', {}).values()]
        for entry in entries:
            if 'route-map' in entry:
                verify_igp_route_map(configuration['route_maps'], entry['route-map'], 'protocols openfabric')

    for name, iface in settings.get('interface', {}).items():
        link = configuration['interfaces'].get(name, {})
        # fabricd installs its routes in the default VRF.
        if link.get('vrf', 'default') != 'default':
            raise ValidationError(f'OpenFabric interface {name} must belong to the default VRF')
        # fabricd always treats the Linux loopback circuit as passive.
        if name == 'lo' and 'disable' in iface.get('passive', {}):
            raise ValidationError('OpenFabric loopback is always passive')
        families = iface.get('address-family', ())
        # Circuit options depend on at least one native interface binding.
        if not families:
            raise ValidationError(f'OpenFabric interface {name} requires an address-family')
        # IPv6 routes need a usable IPv6 interface.
        if 'ipv6-unicast' in families and 'disable' in link.get('ipv6', {}):
            raise ValidationError(f'OpenFabric interface {name} has IPv6 disabled')
        for topology, options in iface.get('topology', {}).items():
            # Enabling a circuit topology requires advertising it on the process.
            if topology != 'standard' and 'disable' not in options and topology not in settings.get('topology', {}):
                raise ValidationError(f'Configure OpenFabric topology {topology} before enabling it on {name}')
        verify_authentication(iface, f'OpenFabric interface {name}')


def generate(configuration, context):
    return frr_openfabric.adapter.desired(render('frr/openfabric.conf.j2', configuration))


def apply(generated, context):
    frr_reload.manager.apply('openfabric', generated, context.state_directory, adapter=frr_openfabric.adapter,
                             daemons=('zebra', 'fabricd'), recovery=context.recovery)
