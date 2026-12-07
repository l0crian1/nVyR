"""Release removed namespaces after interfaces and listeners have been detached."""

from nvyr.helpers import service_vrf
from nvyr.helpers.process import cmd
from nvyr.tree import lookup


def get_config(context):
    current = lookup(context.effective, ('service-vrf', 'name'), {})
    previous = lookup(context.previous_effective, ('service-vrf', 'name'), {})
    return sorted(previous.keys() - current.keys())


def verify(configuration, context):
    # Deletion uses names already validated by the configuration schema.
    pass


def generate(configuration, context):
    return configuration


def apply(names, context):
    for name in names:
        cmd(['systemctl', 'stop', f'nvyr-service-vrf@{service_vrf.identifier(name)}.service'])
