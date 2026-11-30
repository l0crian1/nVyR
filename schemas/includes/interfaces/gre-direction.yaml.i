input:
  kind: node
  anchor: true
  description: Receiving GRE options
  children:

    key:
      kind: leaf_node
      description: GRE key in decimal or dotted-quad notation
      validators:
        mode: OR
        integer-range: {minimum: 0, maximum: 4294967295}
        ipv4-address: {}
      hints:
        key: Unsigned 32-bit value or dotted quad

    checksum:
      kind: leaf_node
      description: Require GRE checksums
      valueless: true

    sequence:
      kind: leaf_node
      description: Enable GRE sequence checking
      valueless: true
