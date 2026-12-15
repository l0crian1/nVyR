"""Validate traffic policy and hand its interface attachments to netlinkd."""

from nvyr.helpers import interfaces, qos, vrf_conntrack
from nvyr.tree import lookup


def get_config(context):
    section = context.effective.get('qos', {})
    if not section:
        return {}
    return {'qos': section, 'interfaces': context.effective.get('interfaces', {})}


def verify(configuration, context):
    # Validate the policy graph and interface placement before changing live queues.
    qos.verify(configuration)


def generate(configuration, context):
    attachments = lookup(configuration, ('qos', 'interface'), {})
    restore = [name for name, entry in attachments.items() if 'restore-connection-mark' in entry.get('ingress', {})]
    if not restore:
        return qos.bindings(configuration)

    vrfs = lookup(context.effective, ('vrf', 'name'), {})
    networks = lookup(context.effective, ('container', 'network'), {})
    members = vrf_conntrack.members(vrfs, configuration['interfaces'], networks)
    domains = {name: members[name] for name in restore if name in members}
    zones = vrf_conntrack.installed_zones(vrfs, set(domains.values()), context.state_directory)
    return qos.bindings(configuration, ingress_zones={name: zones[vrf] for name, vrf in domains.items()})


def apply(bindings, context):
    interfaces.manager.request('replace-qos', bindings=bindings)
