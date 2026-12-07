babel:
  kind: node
  description: Babel routing state
  children:

    interface:
      kind: node
      description: Show Babel interface
      command: ['babel.nvyr.op', 'show', '@line']
      children:

        name:
          kind: tag_node
          positional: true
          description: Participating interface
          validators:
            regex: {pattern: '[A-Za-z_][A-Za-z0-9_.-]{0,14}'}
          suggestors:
            config-path: {path: 'protocols babel interface'}
          hints:
            interface: Interface name
          command: ['babel.nvyr.op', 'show', '@line']

    neighbor:
      kind: node
      description: Show Babel neighbor
      command: ['babel.nvyr.op', 'show', '@line']
      children:

        name:
          kind: tag_node
          positional: true
          description: Participating interface
          validators:
            regex: {pattern: '[A-Za-z_][A-Za-z0-9_.-]{0,14}'}
          suggestors:
            config-path: {path: 'protocols babel interface'}
          hints:
            interface: Interface name
          command: ['babel.nvyr.op', 'show', '@line']

    route:
      kind: node
      description: Show Babel route
      command: ['babel.nvyr.op', 'show', '@line']
      children:

        destination:
          kind: tag_node
          positional: true
          description: Destination address or prefix
          validators:
            mode: OR
            ipv4-address: {}
            ipv6-address: {}
            ipv4-prefix: {}
            ipv6-prefix: {}
          hints:
            destination: Destination address or prefix
          command: ['babel.nvyr.op', 'show', '@line']

    parameters:
      kind: node
      description: Show Babel parameters
      command: ['babel.nvyr.op', 'show', '@line']
