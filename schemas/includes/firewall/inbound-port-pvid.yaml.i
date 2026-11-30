inbound-port-pvid:
  kind: leaf_node
  description: Default VLAN ID of the inbound bridge port
  hints:
    0-4094: Default VLAN ID on the receiving bridge port
  validators:
    integer-range: {minimum: 0, maximum: 4094}
