"""Configure default-VRF Babel via the integrated FRR transaction."""

from nvyr.errors import ValidationError
from nvyr.helpers import frr_babel, frr_reload, interfaces
from nvyr.helpers.template import render
from nvyr.tree import lookup


def get_config(context):
    return {'babel': lookup(context.effective, ('protocols', 'babel'), None),
            'interfaces': dict(interfaces.configured(context.effective)),
            'policy': lookup(context.effective, ('policy',), {})}


def verify_filters(settings, policy):
    for family, directions in settings.get('distribute-list', {}).items():
        for direction, lists in directions.items():
            # An empty direction cannot identify a native update filter.
            if not lists:
                raise ValidationError(f'Babel {family} {direction}: select an access-list or prefix-list')
            for kind, name in lists.items():
                # Lists are defined independently for IPv4 and IPv6.
                if name not in lookup(policy, (kind, family), {}):
                    raise ValidationError(f'Babel: {family} {kind} {name} is not configured')


def verify(configuration, context):
    babel = configuration['babel']
    if babel is None:
        return

    verify_filters(babel, configuration['policy'])
    for name, settings in babel.get('interface', {}).items():
        link = configuration['interfaces'].get(name, {})
        # babeld registers its routes with Zebra in the default VRF.
        if link.get('vrf', 'default') != 'default':
            raise ValidationError(f'{name}: Babel requires an interface in the default VRF')
        ipv6 = link.get('ipv6', {})
        # Babel uses IPv6 link-local transport even for IPv4 advertisements.
        if 'disable' in ipv6 or ('no-default-link-local' in ipv6 and 'link-local-address' not in ipv6):
            raise ValidationError(f'{name}: Babel requires IPv6 link-local addressing')
        rtt = settings.get('rtt', {})
        # The latency penalty rises from the lower threshold to the upper threshold.
        if int(rtt.get('minimum', 10)) > int(rtt.get('maximum', 120)):
            raise ValidationError(f'{name}: minimum RTT exceeds maximum RTT')
        verify_filters(settings, configuration['policy'])


def generate(configuration, context):
    return frr_babel.adapter.desired(render('frr/babel.conf.j2', configuration))


def apply(generated, context):
    frr_reload.manager.apply('babel', generated, context.state_directory, adapter=frr_babel.adapter,
                             daemons=('zebra', 'babeld'), recovery=context.recovery)
