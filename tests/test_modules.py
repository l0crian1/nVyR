"""Production registration must never substitute a successful no-op lifecycle."""

from types import SimpleNamespace

import pytest

from nvyr.config_scripts import (
    keepalived,
    container, firewall, interface_ethernet, interface_dummy, interface_virtual_ethernet, interface_wireguard,
    interface_tunnel, interface_ipsec, interface_vti, interface_input, qos, port_mirroring, vpn_ipsec, system_service_account,
    interface_bridge, interface_bridge_ports, interface_geneve, interface_vxlan, interface_bond, interface_loopback, interface_macsec, interface_macvlan, protocols_static, protocols_bgp, policy, policy_pbr, logging,
    service_ssh, service_dhcp, system_dns, system_login, system_hostname, system_configuration, system_ntp, system_cpu,
    service_vrf, service_vrf_cleanup, service_vrf_firewall, service_vrf_ssh, service_vrf_static,
    system_qat, system_static_hosts, system_task, system_timezone, vrf, vrf_bind_to_all, evpn_vni, vrf_conntrack,
    protocols_ospf, protocols_ospfv3, protocols_rip, protocols_isis, protocols_babel, protocols_bfd, protocols_openfabric, protocols_mpls, protocols_ldp, service_dns_forwarding, service_lldp,
)
from nvyr.modules import registry
from nvyr.schema import Schema


def test_bundled_owners_use_scripts_directly_without_lifecycle_recording():
    modules = registry(Schema.bundled())

    assert modules == {
        'time-zone': system_timezone,
        'static-host-mapping': system_static_hosts,
        'cpu': system_cpu,
        'qat': system_qat,
        'task': system_task,
        'container': container,
        'logging': logging,
        'firewall': firewall,
        'port-mirroring': port_mirroring,
        'ethernet': interface_ethernet,
        'input': interface_input,
        'qos': qos,
        'dummy': interface_dummy,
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
        'service-account': system_service_account,
        'bond': interface_bond,
        'wireguard': interface_wireguard,
        'macsec': interface_macsec,
        'macvlan': interface_macvlan,
        'vrf': vrf,
        'service-vrf': service_vrf,
        'service-vrf-cleanup': service_vrf_cleanup,
        'service-vrf-firewall': service_vrf_firewall,
        'service-vrf-ssh': service_vrf_ssh,
        'service-vrf-static': service_vrf_static,
        'evpn-vni': evpn_vni,
        'vrf_conntrack': vrf_conntrack,
        'vrf-bind-to-all': vrf_bind_to_all,
        'static': protocols_static,
        'bgp': protocols_bgp,
        'ospf': protocols_ospf,
        'ospfv3': protocols_ospfv3,
        'isis': protocols_isis,
        'babel': protocols_babel,
        'bfd': protocols_bfd,
        'keepalived': keepalived,
        'openfabric': protocols_openfabric,
        'mpls': protocols_mpls,
        'ldp': protocols_ldp,
        'rip': protocols_rip,
        'ripng': protocols_rip,
        'policy': policy,
        'pbr': policy_pbr,
        'ssh': service_ssh,
        'dhcp-server': service_dhcp,
        'dhcpv6-server': service_dhcp,
        'dns': system_dns,
        'dns-forwarding': service_dns_forwarding,
        'lldp': service_lldp,
        'ntp': system_ntp,
        'login': system_login,
        'system': system_hostname,
        'configuration': system_configuration,
    }
    assert all(not hasattr(module, 'calls') for module in modules.values())


def test_unregistered_owner_is_rejected_instead_of_getting_a_no_op():
    schema = Schema({'kind': 'node', 'children': {
        'feature': {'kind': 'node', 'script': {'name': 'missing-feature', 'priority': 1}},
    }})

    with pytest.raises(ValueError, match='No configuration script registered for: missing-feature'):
        registry(schema)


def test_registry_only_includes_requested_owners():
    assert registry(SimpleNamespace(owners={'firewall': None})) == {'firewall': firewall}
    assert registry(SimpleNamespace(owners={})) == {}
