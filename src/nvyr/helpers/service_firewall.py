"""Project the policy and runtime files owned by one service namespace."""

from functools import lru_cache

from nvyr.errors import ValidationError
from nvyr.helpers import service_vrf
from nvyr.tree import lookup


INHERIT = 'inherit-from-default-namespace'


def policy(tree, name):
    if name is None:
        return tree
    scope = lookup(tree, ('service-vrf', 'name', name), {})
    result = {key: scope[key] for key in ('firewall', 'nat', 'nat66') if key in scope}
    if INHERIT in result.get('firewall', {}):
        if len(result['firewall']) != 1:
            raise ValidationError(f'Service VRF {name}: {INHERIT} is exclusive with local firewall policy')
        result['firewall'] = {key: value for key, value in tree.get('firewall', {}).items()
                              if key != 'port-mirroring'}
    return result


def kernel_values(values, accounting):
    from nvyr.helpers import kernel_settings

    shared = {'connection-tracking hash-size', 'connection-tracking maximum-entries',
              'connection-tracking maximum-expectations'}
    defaults = kernel_settings.firewall_values({})
    selected = {key: value for key, value in values.items() if key not in shared and defaults[key] != value}
    if accounting:
        selected['connection-accounting'] = 'enable'
    return selected


def directory(state, name):
    return state / 'service-vrf' / service_vrf.identifier(name) if name else state


@lru_cache(maxsize=256)
def managers(state, name):
    from nvyr.helpers import domain_groups, firewall_lists, geoip

    return (firewall_lists.Manager(state / 'lists', namespace=name),
            domain_groups.Manager(state / 'domains', namespace=name),
            geoip.Manager(state / 'geoip', namespace=name))


def operate(engine, operation, request):
    name = request['namespace']
    service_vrf.identifier(name)
    with engine.mutex:
        if name not in lookup(engine.running, ('service-vrf', 'name'), {}):
            raise ValidationError(f'Service VRF {name} is not configured')
    with service_vrf.enter(name):
        lists, domains, geography = managers(directory(engine.store.directory, name), name)
        if operation == 'firewall-list-update':
            return lists.update(engine, request.get('kind'), request.get('family', ''), request.get('name'),
                                request.get('attachment'), schedule=request.get('schedule'))
        if operation.startswith('domain-group-'):
            action = domains.update if operation.endswith('-update') else domains.status
            return action(engine, request.get('family'), request.get('name'))
        action = geography.update if operation.endswith('-update') else geography.status
        return action(engine)
