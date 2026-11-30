gre:
  kind: node
  anchor: true
  description: Routed GRE over IPv4
  children:

    include_schema:
    - file: interfaces/gre-direction.yaml.i
    - file: interfaces/gre-direction.yaml.i
      as: output
      replace:
        /description: Transmitting GRE options
        /children/checksum/description: Include a GRE checksum
        /children/sequence/description: Include a GRE sequence number

    key:
      kind: leaf_node
      description: GRE key for both directions
      validators:
        mode: OR
        integer-range: {minimum: 0, maximum: 4294967295}
        ipv4-address: {}
      hints:
        key: Unsigned 32-bit value or dotted quad
