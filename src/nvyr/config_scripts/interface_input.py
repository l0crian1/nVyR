"""Explicit input devices for traffic redirected to an egress queue."""

from nvyr.helpers import interfaces
from nvyr.tree import lookup


def get_config(context):
    return lookup(context.effective, ('interfaces', 'input'), {})


def verify(configuration, context):
    # Validate device type and ownership before creating or modifying an input.
    interfaces.manager.validate('input', interfaces.settings(configuration), recovery=context.recovery)


def generate(configuration, context):
    return interfaces.NetlinkManager.definitions('input', interfaces.settings(configuration))


def apply(links, context):
    interfaces.manager.replace('input', links, recovery=context.recovery)
