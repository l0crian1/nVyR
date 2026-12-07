"""Manage routed XFRM interfaces through netlinkd."""

from nvyr.helpers import interfaces, ipsec_interfaces


def apply_after(effective):
    return interfaces.source_interface_owners(effective, 'ipsec')


def get_config(context):
    return ipsec_interfaces.configuration(context, 'ipsec')


def generate(configuration, context):
    return ipsec_interfaces.definitions(configuration, 'ipsec')


def verify(configuration, context):
    # A delegated LAN must retain IPv6 link-local addressing in its uplink's VRF.
    interfaces.verify_pd(configuration['inventory'], configuration['ports'])

    # Validate kernel link ownership before any device is created or updated.
    interfaces.manager.request('validate', owner='ipsec', links=generate(configuration, context), recovery=context.recovery)


def apply(links, context):
    interfaces.manager.replace('ipsec', links, recovery=context.recovery)
