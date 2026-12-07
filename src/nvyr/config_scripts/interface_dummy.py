"""Dummy link lifecycle using the shared Netlink daemon."""

from nvyr.helpers import interfaces, netlink
from nvyr.tree import lookup

ROOT = ('interfaces', 'dummy')


def get_config(context):
    return {
        'dummy': lookup(context.effective, ROOT, {}),
        'inventory': dict(interfaces.configured(context.effective)),
        'service-vrfs': lookup(context.effective, ('service-vrf', 'name'), {}),
        'vrfs': lookup(context.effective, ('vrf', 'name'), {}),
        'bridge_members': interfaces.bridge_members(context.effective),
        'bond_members': interfaces.bond_members(context.effective),
    }


def link_definitions(configuration):
    """Prepare the same definitions for read-only preflight and application."""
    return interfaces.NetlinkManager.definitions('dummy', interfaces.settings(configuration))


def verify(configuration, context):
    values = configuration['dummy']

    # Namespace placement must also be valid for VLANs inheriting a parent.
    interfaces.verify_service_placement(configuration)

    # VRFs must exist in the proposed configuration; switched ports cannot own L3 settings.
    interfaces.verify_membership(values, vrfs=configuration['vrfs'],
                                 bridge_members=configuration['bridge_members'], bond_members=configuration['bond_members'])

    # Changing a delegated LAN's VRF or link-local policy affects the requesting uplink.
    interfaces.verify_pd(configuration['inventory'], configuration['bridge_members'] | configuration['bond_members'])

    # Native preflight checks DHCP/IP relationships and supported device attributes.
    links = link_definitions(values)
    netlink.normalize(links)

    # Live ownership must permit this transaction, including during commit check.
    interfaces.manager.request('validate', owner='dummy', links=links, recovery=context.recovery)


def generate(configuration, context):
    return link_definitions(configuration['dummy'])


def apply(links, context):
    interfaces.manager.replace('dummy', links, recovery=context.recovery)
