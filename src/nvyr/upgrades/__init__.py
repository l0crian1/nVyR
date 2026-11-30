"""Saved configuration formats. Append one migration function per format change."""

# These stable names identify configuration formats independently of release numbers.
# Each section starts at version 1. Its first function upgrades 1 -> 2.
STEPS = dict.fromkeys((
    'bgp', 'bond', 'bridge', 'bridge-ports', 'configuration', 'container', 'cpu',
    'dhcp-server', 'dhcpv6-server', 'dns', 'dns-forwarding', 'dummy', 'ethernet',
    'evpn-vni', 'firewall', 'isis', 'ldp', 'lldp', 'logging', 'login', 'loopback',
    'macsec', 'macvlan', 'mpls', 'ntp', 'ospf', 'ospfv3', 'policy', 'rip', 'ripng',
    'ssh', 'static', 'static-host-mapping', 'system', 'task', 'time-zone', 'tunnel',
    'virtual-ethernet', 'vrf', 'vrf_conntrack', 'vxlan', 'wireguard',
), ())


def section_versions():
    return {name: 1 + len(steps) for name, steps in STEPS.items()}
