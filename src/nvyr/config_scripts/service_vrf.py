"""Bring up named service namespaces before their network and service owners."""

import ipaddress
import json

from nvyr.helpers import service_vrf
from nvyr.helpers.process import cmd
from nvyr.errors import ValidationError, recovery_required
from nvyr.storage import atomic_json
from nvyr.tree import lookup


def get_config(context):
    path = ('service-vrf', 'name')
    return (lookup(context.effective, path, {}), lookup(context.effective, ('system', 'management', 'service-vrf'), None),
            lookup(context.previous_effective, path, {}))


def verify(configuration, context):
    names, management, previous = configuration
    for name, profile in names.items():
        # Preserve the kernel loopback addresses with their system prefix lengths.
        for value in lookup(profile, ('interfaces', 'loopback', 'lo', 'address'), ()):
            address = ipaddress.ip_interface(value)
            if str(address.ip) in ('127.0.0.1', '::1') and str(address) not in ('127.0.0.1/8', '::1/128'):
                raise ValidationError(f'Service VRF {name}: keep 127.0.0.1/8 and ::1/128 on lo')
    # A management alias must refer to a configured service namespace.
    if management is not None and management not in names:
        raise ValidationError(f'Management service VRF {management} is not configured')


def generate(configuration, context):
    return configuration


def apply(configuration, context):
    names, management, previous = configuration
    path = ('interfaces', 'loopback', 'lo')
    attempted = []
    try:
        for name, settings in names.items():
            loopback = lookup(settings, path, {})
            old_loopback = lookup(previous.get(name, {}), path, {})
            if name in previous and loopback == old_loopback and not context.recovery:
                continue
            unit = f'nvyr-service-vrf@{service_vrf.identifier(name)}.service'
            cmd(['systemctl', 'start', unit])
            attempted.append((name, unit, loopback, old_loopback))
            configure_loopback(name, loopback, old_loopback)
        if management is None:
            service_vrf.MANAGEMENT.unlink(missing_ok=True)
        else:
            atomic_json(service_vrf.MANAGEMENT, management)
    except Exception:
        with recovery_required('Could not restore service namespaces'):
            for name, unit, current, old in reversed(attempted):
                if name in previous:
                    configure_loopback(name, old, current)
                elif not context.recovery:
                    cmd(['systemctl', 'stop', unit])
        raise


def configure_loopback(name, loopback, old_loopback):
    ip = service_vrf.command(name, ['ip'])
    desired = {str(ipaddress.ip_interface(value)) for value in loopback.get('address', ())}
    previous_ips = {str(ipaddress.ip_interface(value)) for value in old_loopback.get('address', ())}
    assigned = json.loads(cmd([*ip, '-j', 'addr', 'show', 'dev', 'lo']))[0]['addr_info']
    live = {f"{item['local']}/{item['prefixlen']}" for item in assigned}
    for address in sorted((live & previous_ips) - desired - {'127.0.0.1/8', '::1/128'}):
        cmd([*ip, 'addr', 'del', address, 'dev', 'lo'])
    for address in sorted(desired - live):
        cmd([*ip, 'addr', 'add', address, 'dev', 'lo'])
    if loopback.get('description') or old_loopback.get('description'):
        cmd([*ip, 'link', 'set', 'dev', 'lo', 'alias', loopback.get('description', '')])
