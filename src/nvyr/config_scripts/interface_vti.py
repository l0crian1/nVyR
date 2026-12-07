"""Manage routed VTI and VTI6 interfaces through netlinkd."""

from nvyr.helpers import interfaces, ipsec_interfaces


def get_config(context):
    return ipsec_interfaces.configuration(context, 'vti')


def generate(configuration, context):
    return ipsec_interfaces.definitions(configuration, 'vti')


def verify(configuration, context):
    # A delegated LAN must retain IPv6 link-local addressing in its uplink's VRF.
    interfaces.verify_pd(configuration['inventory'], configuration['ports'])

    # Validate kernel link ownership before any device is created or updated.
    interfaces.manager.request('validate', owner='vti', links=generate(configuration, context), recovery=context.recovery)


def apply(links, context):
    interfaces.manager.replace('vti', links, recovery=context.recovery)
