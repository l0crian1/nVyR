"""Apply a namespace's filter and NAT together using its own native nftables objects."""

from dataclasses import replace

from nvyr.config_scripts import firewall
from nvyr.errors import recovery_required
from nvyr.helpers import service_vrf
from nvyr.helpers.service_firewall import policy
from nvyr.tree import ReadOnlyTree, lookup


def get_config(context):
    current = lookup(context.effective, ('service-vrf', 'name'), {})
    previous = lookup(context.previous_effective, ('service-vrf', 'name'), {})
    result = {}
    for name in current.keys() | previous.keys():
        old, new = policy(context.previous_effective, name), policy(context.effective, name)
        if old != new or (context.recovery and (new or old)):
            result[name] = replace(context, effective=new, previous_effective=old, root=(),
                                   state_directory=context.state_directory / 'service-vrf' / service_vrf.identifier(name),
                                   sections=ReadOnlyTree({(): new}), previous_sections=ReadOnlyTree({(): old}),
                                   reapply_paths=frozenset())
    return result


def verify(scopes, context):
    # Reuse the ordinary firewall/NAT verifier for each namespace's own rules and groups.
    for scoped in scopes.values():
        firewall.verify(scoped.effective, scoped)


def generate(scopes, context):
    return scopes


def apply(scopes, context):
    attempted = []
    try:
        for name, scoped in sorted(scopes.items()):
            with service_vrf.enter(name):
                attempted.append((name, scoped))
                apply_policy(name, scoped)
    except Exception:
        if not context.recovery:
            with recovery_required('Could not restore service VRF firewall policy'):
                for name, scoped in reversed(attempted):
                    restore = replace(scoped, effective=scoped.previous_effective, previous_effective=scoped.effective,
                                      sections=scoped.previous_sections, previous_sections=scoped.sections, recovery=True)
                    with service_vrf.enter(name):
                        apply_policy(name, restore)
        raise


def apply_policy(name, context):
    context.state_directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    prepared = firewall.generate(context.effective, context, namespace=name)
    firewall.apply(prepared, context, namespace=name)
