"""Commit context and explicit configuration script registry."""

from dataclasses import dataclass, field
from collections.abc import Callable
from nvyr.errors import ValidationError, Warning
from nvyr.tree import MISSING, Mutation, ReadOnlyTree, changes, deleted, lookup
from nvyr.helpers.dependencies import Dependencies


@dataclass(frozen=True)
class CommitContext:
    """Read-only configuration views and lifecycle metadata for one script owner.

    Effective trees include defaults; previous is the explicit before-image.
    Sections restrict change inspection to this owner's projections, while the
    full trees remain available for cross-feature validation. Script registrations
    aggregate all configured declaring paths, including their bound tag values.
    """
    effective: ReadOnlyTree
    previous: ReadOnlyTree
    owner: str
    root: tuple
    recovery: bool = False
    report: Callable[[str | Warning], None] = print
    previous_effective: ReadOnlyTree = field(kw_only=True)
    state_directory: object = None
    check_only: bool = field(default=False, kw_only=True)
    # Recovery also covers live rollback; startup alone precedes interface replay.
    startup: bool = field(default=False, kw_only=True)
    scripts: ReadOnlyTree = field(default_factory=lambda: ReadOnlyTree({}), kw_only=True)
    previous_scripts: ReadOnlyTree = field(default_factory=lambda: ReadOnlyTree({}), kw_only=True)
    sections: ReadOnlyTree | None = field(default=None, kw_only=True, repr=False)
    previous_sections: ReadOnlyTree | None = field(default=None, kw_only=True, repr=False)

    dependencies: Dependencies | None = field(default=None, kw_only=True, repr=False)
    reapply_paths: frozenset = field(default_factory=frozenset, kw_only=True)
    _changed_cache: dict = field(default_factory=dict, init=False, repr=False, compare=False)

    def get_changed(self, path=None):
        """Read-only effective changes owned by this script, optionally scoped.

        Absolute paths map to previous/effective values. MISSING identifies an
        added or removed value; whole added/deleted subtrees appear once.
        Results are computed lazily and cached per requested scope.
        """
        scope = None if path is None else tuple(path)
        if scope in self._changed_cache:
            return self._changed_cache[scope]

        if self.sections is None:
            before = {self.root: lookup(self.previous_effective, self.root)}
            after = {self.root: lookup(self.effective, self.root)}
        else:
            before, after = self.previous_sections, self.sections

        result = {}
        for root in sorted(before.keys() | after.keys()):
            old, new = before.get(root, MISSING), after.get(root, MISSING)
            location = root
            if scope is not None:
                if scope[:len(root)] == root:
                    suffix = scope[len(root):]
                    old, new = lookup(old, suffix), lookup(new, suffix)
                    location = scope
                elif root[:len(scope)] != scope:
                    continue

            for location, old_value, new_value in changes(old, new, location):
                result[location] = {'previous': old_value, 'effective': new_value}

        self._changed_cache[scope] = ReadOnlyTree(result)
        return self._changed_cache[scope]

    def get_deleted(self):
        """Return effective removals under this owner, keyed by absolute paths.

        Whole removed subtrees appear once; multi-leaves contain only removed
        values. Scalar replacements are not deletions. Calculated only on call.
        """
        if self.sections is None:
            return deleted(lookup(self.previous_effective, self.root),
                           lookup(self.effective, self.root), self.root)

        result = {}
        for path, before in self.previous_sections.items():
            result.update(deleted(before, self.sections.get(path, MISSING), path))

        return ReadOnlyTree(result)


def missing_leaves(schema, hook, explicit, owner, state_directory):
    """Validate all proposals from one owner before accepting any of them."""
    additions = {}
    for path, value in hook(ReadOnlyTree(explicit), owner, state_directory):
        path = tuple(path)
        cursor = schema.resolve(path)
        node = cursor.node
        if (cursor.path != path or cursor.owner != owner or node['kind'] != 'leaf_node'
                or node.get('multi') or node.get('valueless') or node.get('input_only')):
            raise ValidationError(f'{owner}: expected an owned, single-value configuration leaf at {" ".join(path)}')
        if lookup(explicit, path[:-1]) is MISSING:
            raise ValidationError(f'{owner}: generated leaf requires a configured parent at {" ".join(path[:-1])}')
        if lookup(explicit, path) is not MISSING:
            continue
        if path in additions:
            raise ValidationError(f'{owner}: generated the same leaf twice at {" ".join(path)}')
        schema.validate(node, value)
        additions[path] = Mutation('fill', path, value, owner)
    return list(additions.values())


def registry(schema):
    """Bind every schema owner to its trusted configuration script."""
    from nvyr.config_scripts import (
        keepalived,
        container, firewall, logging, interface_ethernet, interface_dummy, interface_virtual_ethernet, interface_wireguard,
        interface_tunnel, interface_ipsec, interface_vti, vpn_ipsec, interface_input, qos, port_mirroring,
        interface_bridge, interface_bridge_ports, interface_geneve, interface_vxlan, interface_bond, interface_loopback, interface_macsec, interface_macvlan, protocols_static, protocols_bgp, protocols_ospf, protocols_ospfv3, protocols_rip, protocols_isis, protocols_babel, protocols_bfd, protocols_openfabric, policy, policy_pbr,
        service_ssh, service_dhcp, service_dns_forwarding, service_lldp, system_dns, system_login, system_service_account, system_hostname, system_configuration, system_ntp, system_cpu,
        system_qat, system_static_hosts, system_task, system_timezone, vrf, vrf_bind_to_all, evpn_vni, vrf_conntrack, protocols_mpls, protocols_ldp,
        service_vrf, service_vrf_firewall, service_vrf_cleanup, service_vrf_ssh, service_vrf_static,
    )

    modules = {
        'time-zone': system_timezone,
        'static-host-mapping': system_static_hosts,
        'cpu': system_cpu,
        'qat': system_qat,
        'task': system_task,
        'logging': logging,
        'container': container,
        'firewall': firewall,
        'port-mirroring': port_mirroring,
        'ethernet': interface_ethernet,
        'dummy': interface_dummy,
        'input': interface_input,
        'qos': qos,
        'loopback': interface_loopback,
        'virtual-ethernet': interface_virtual_ethernet,
        'bridge': interface_bridge,
        'bridge-ports': interface_bridge_ports,
        'geneve': interface_geneve,
        'vxlan': interface_vxlan,
        'tunnel': interface_tunnel,
        'ipsec': interface_ipsec,
        'vti': interface_vti,
        'vpn-ipsec': vpn_ipsec,
        'bond': interface_bond,
        'wireguard': interface_wireguard,
        'macsec': interface_macsec,
        'macvlan': interface_macvlan,
        'vrf': vrf,
        'service-vrf': service_vrf,
        'service-vrf-ssh': service_vrf_ssh,
        'service-vrf-firewall': service_vrf_firewall,
        'service-vrf-static': service_vrf_static,
        'service-vrf-cleanup': service_vrf_cleanup,
        'evpn-vni': evpn_vni,
        'vrf_conntrack': vrf_conntrack,
        'vrf-bind-to-all': vrf_bind_to_all,
        'static': protocols_static,
        'bgp': protocols_bgp,
        'ospf': protocols_ospf,
        'ospfv3': protocols_ospfv3,
        'isis': protocols_isis,
        'mpls': protocols_mpls,
        'ldp': protocols_ldp,
        'rip': protocols_rip,
        'ripng': protocols_rip,
        'babel': protocols_babel,
        'bfd': protocols_bfd,
        'keepalived': keepalived,
        'openfabric': protocols_openfabric,
        'policy': policy,
        'pbr': policy_pbr,
        'ssh': service_ssh,
        'dhcp-server': service_dhcp,
        'dhcpv6-server': service_dhcp,
        'dns': system_dns,
        'dns-forwarding': service_dns_forwarding,
        'ntp': system_ntp,
        'lldp': service_lldp,
        'login': system_login,
        'service-account': system_service_account,
        'system': system_hostname,
        'configuration': system_configuration,
    }
    missing = schema.owners.keys() - modules.keys()
    if missing:
        raise ValueError(f'No configuration script registered for: {", ".join(sorted(missing))}')

    return {name: modules[name] for name in schema.owners}
