"""Per-namespace SSH listeners sharing the appliance host identity."""

from dataclasses import replace
from ipaddress import ip_address

from nvyr.config_scripts.service_ssh import render_service
from nvyr.errors import ValidationError, recovery_required
from nvyr.helpers import interfaces, service_vrf, ssh
from nvyr.helpers.logging_formatters import level
from nvyr.tree import lookup


def listeners(tree):
    return {name: scope['service']['ssh']
            for name, scope in lookup(tree, ('service-vrf', 'name'), {}).items()
            if 'ssh' in scope.get('service', {})}


def get_config(context):
    return (listeners(context.effective), listeners(context.previous_effective),
            level(context.effective, 'ssh'), level(context.previous_effective, 'ssh'))


def verify(configuration, context):
    # Interface owners apply pending addresses before the listeners start on commit.
    if context.check_only:
        return
    for name, section in configuration[0].items():
        if addresses := section.get('listen-address'):
            local = interfaces.local_addresses(service_vrf=name)
            for address in addresses:
                if ip_address(address) not in local:
                    raise ValidationError(f'SSH address {address} is not assigned in service VRF {name}')


def generate(configuration, context):
    current, previous, severity, old_severity = configuration
    key = ssh.host_key(context.state_directory)
    return [ssh.Plan('svrf-' + service_vrf.identifier(name),
                     render_service(current.get(name), severity, key),
                     render_service(previous.get(name), old_severity, key))
            for name in sorted(current.keys() | previous.keys())]


def apply(plans, context):
    applied = []
    try:
        for plan in plans:
            ssh.manager.apply(plan, context.state_directory, recovery=context.recovery)
            applied.append(plan)
    except Exception:
        with recovery_required('Could not restore service VRF SSH listeners'):
            for plan in reversed(applied):
                previous = replace(plan, desired=plan.previous, previous=plan.desired)
                ssh.manager.apply(previous, context.state_directory, recovery=True)
        raise
