bfd:
  kind: node
  description: Bidirectional Forwarding Detection
  children:

    include_schema:
    - file: operational/bfd-show-sessions.yaml.i
      as: null

    vrf:
      kind: tag_node
      validators:
        regex: {pattern: '[A-Za-z_][A-Za-z0-9_.-]{0,14}'}
      hints:
        value: Routing instance
      description: Routing instance
      children:

        include_schema:
        - file: operational/bfd-show-sessions.yaml.i
          as: null

    static:
      kind: node
      description: BFD monitored static routes
      children:

        route:
          kind: node
          description: Show next hop monitoring state
          command: ['bfd.nvyr.op', 'show', '@line']
