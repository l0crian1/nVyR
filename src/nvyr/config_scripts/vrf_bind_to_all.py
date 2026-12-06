"""Cross-VRF delivery to unbound TCP and UDP listeners."""

from nvyr.helpers.kernel_settings import Manager
from nvyr.tree import lookup

manager = Manager(profile='/run/sysctl.d/90-nvyr-vrf.conf')


def get_config(context):
    return lookup(context.effective, ('vrf', 'bind-to-all'), {})


def verify(configuration, context):
    # These independent presence leaves have no cross-field restrictions.
    pass


def generate(configuration, context):
    return {f'bind-to-all {protocol}': protocol in configuration for protocol in ('tcp', 'udp')}


def apply(values, context):
    with manager.transaction(values):
        pass
