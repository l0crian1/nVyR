routing-header-type:
  kind: leaf_node
  description: IPv6 routing header type
  hints:
    0-255: Routing header type number (4 for Segment Routing)
  validators:
    integer-range: {minimum: 0, maximum: 255}
