target:
  kind: node
  description: Destination for matching frames
  children:

    interface:
      kind: leaf_node
      description: Destination interface
      validators:
        static-interface: {}
      hints:
        value: Destination interface
      depends: interface
      suggestors:
        interfaces: {}

    erspan:
      kind: leaf_node
      description: Named ERSPAN tunnel
      validators:
        regex: {pattern: '[A-Za-z_][A-Za-z0-9_-]{0,62}'}
      hints:
        value: Named ERSPAN tunnel
      depends: mirror-tunnel
      suggestors:
        config-path: {path: firewall port-mirroring erspan}

    erspan-map:
      kind: leaf_node
      description: Map selecting an ERSPAN tunnel
      validators:
        regex: {pattern: '[A-Za-z_][A-Za-z0-9_-]{0,62}'}
      hints:
        value: Map selecting an ERSPAN tunnel
      depends: mirror-map
      suggestors:
        config-path: {path: firewall port-mirroring erspan-map}
