"""Saved configuration formats. Append one migration function per format change."""

from nvyr.upgrades.container import rename_host_interfaces


# These stable names identify configuration formats independently of release numbers.
# Each section starts at version 1. Its first function upgrades 1 -> 2.
STEPS = dict.fromkeys((
    'babel', 'bfd', 'bgp', 'bond', 'bridge', 'bridge-ports', 'configuration', 'container', 'cpu',
    'dhcp-server', 'dhcpv6-server', 'dns', 'dns-forwarding', 'dummy', 'ethernet',
    'evpn-vni', 'firewall', 'input', 'isis', 'ldp', 'lldp', 'logging', 'login', 'loopback', 'qos',
    'macsec', 'macvlan', 'mpls', 'ntp', 'openfabric', 'ospf', 'ospfv3', 'pbr', 'policy', 'rip', 'ripng',
    'ssh', 'static', 'static-host-mapping', 'system', 'task', 'time-zone', 'tunnel',
    'geneve', 'virtual-ethernet', 'vrf', 'vrf_conntrack', 'vxlan', 'wireguard',
), ())
STEPS['container'] = (rename_host_interfaces,)


def section_versions():
    return {name: 1 + len(steps) for name, steps in STEPS.items()}
