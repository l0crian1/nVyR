children: # address next hop (shared)

  bfd:
    kind: node
    description: Enable BFD failure detection
    anchor: true
    children:

      profile:
        kind: leaf_node
        description: BFD session profile
        validators:
          regex: {pattern: '[A-Za-z_][A-Za-z0-9_.-]{0,62}'}
        hints:
          name: BFD session profile
        depends: bfd-profile
        suggestors:
          config-path: {path: 'protocols bfd profile'}

      source-address:
        kind: leaf_node
        description: Local address of the BFD session
        validators:
          inet-address: {}
        hints:
          address: Local address of the BFD session
        strip_kind: ip

      multihop:
        kind: leaf_node
        description: Monitor a multihop next hop
        valueless: true

  include_schema:
  - file: protocols/static/forwarding-options.yaml.i
    as: null

  interface:
    kind: leaf_node
    description: Outgoing interface for this next hop
    depends: interface
    validators:
      static-interface: {}
    hints:
      name: Outgoing interface name
    suggestors:
      interfaces: {}

  onlink:
    kind: leaf_node
    description: Treat the next hop as directly attached to its specified interface
    valueless: true
