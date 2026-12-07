bfd:
  kind: node
  description: Bidirectional Forwarding Detection
  anchor: true
  children:

    profile:
      kind: tag_node
      description: Reusable BFD session settings
      anchor: true
      validators:
        regex: {pattern: '[A-Za-z_][A-Za-z0-9_.-]{0,62}'}
      hints:
        name: Reusable BFD session settings
      children:

        include_schema:
        - file: protocols/bfd-settings.yaml.i
          as: null
      dependency: bfd-profile

    peer:
      kind: tag_node
      description: Explicit BFD peer
      anchor: true
      validators:
        regex: {pattern: '[A-Za-z_][A-Za-z0-9_.-]{0,62}'}
      hints:
        name: Explicit BFD peer
      children:

        include_schema:
        - file: protocols/bfd-settings.yaml.i
          as: null

        remote-address:
          kind: leaf_node
          description: Remote BFD address
          validators:
            inet-address: {}
          hints:
            address: Remote BFD address
          strip_kind: ip

        local-address:
          kind: leaf_node
          description: Local BFD address
          validators:
            inet-address: {}
          hints:
            address: Local BFD address
          strip_kind: ip

        interface:
          kind: leaf_node
          description: Interface for a single-hop peer
          validators:
            regex: {pattern: '[A-Za-z_][A-Za-z0-9_.:-]{0,14}'}
          hints:
            interface: Interface for a single-hop peer
          depends: interface
          suggestors:
            interfaces: {}

        multihop:
          kind: leaf_node
          description: Use multihop BFD
          valueless: true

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
  script:
    name: bfd
    priority: 39
    register:
      vrf: default
