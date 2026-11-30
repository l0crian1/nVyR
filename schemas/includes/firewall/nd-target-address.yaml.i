nd-target-address:
  kind: leaf_node
  description: Target IPv6 address or prefix of a Neighbor Solicitation or Advertisement
  hints:
    ipv6-address/prefix: Target IPv6 address or network prefix
  strip_kind: ipv6
  validators:
    address: {version: 6}
