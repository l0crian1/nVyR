pbr:
  kind: node
  description: Policy-based routing state
  command: ['pbr.nvyr.op', 'show', '@line']
  children:

    interface:
      kind: node
      description: Interface attachment
      command: ['pbr.nvyr.op', 'show', '@line']
      children:

        json:
          kind: node
          description: Show native FRR JSON
          command: ['pbr.nvyr.op', 'show', '@line']

        name:
          kind: tag_node
          description: Interface attachment
          positional: true
          validators:
            regex: {pattern: '[A-Za-z_][A-Za-z0-9_.-]{0,62}'}
          hints:
            name: Policy object name
          suggestors:
            interfaces: {}
          command: ['pbr.nvyr.op', 'show', '@line']
          children:

            json:
              kind: node
              description: Show native FRR JSON
              command: ['pbr.nvyr.op', 'show', '@line']

    map:
      kind: node
      description: Routing policy
      command: ['pbr.nvyr.op', 'show', '@line']
      children:

        detail:
          kind: node
          description: Show the installed Linux policy and forwarding table
          command: ['pbr.nvyr.op', 'show', '@line']
          children:

            json:
              kind: node
              description: Show native FRR JSON
              command: ['pbr.nvyr.op', 'show', '@line']

        json:
          kind: node
          description: Show native FRR JSON
          command: ['pbr.nvyr.op', 'show', '@line']

        name:
          kind: tag_node
          description: Routing policy
          positional: true
          validators:
            regex: {pattern: '[A-Za-z_][A-Za-z0-9_.-]{0,62}'}
          hints:
            name: Policy object name
          suggestors:
            config-path: {path: 'policy pbr'}
          command: ['pbr.nvyr.op', 'show', '@line']
          children:

            detail:
              kind: node
              description: Show the installed Linux policy and forwarding table
              command: ['pbr.nvyr.op', 'show', '@line']
              children:

                json:
                  kind: node
                  description: Show native FRR JSON
                  command: ['pbr.nvyr.op', 'show', '@line']

            json:
              kind: node
              description: Show native FRR JSON
              command: ['pbr.nvyr.op', 'show', '@line']

    nexthop-groups:
      kind: node
      description: Next-hop group
      command: ['pbr.nvyr.op', 'show', '@line']
      children:

        json:
          kind: node
          description: Show native FRR JSON
          command: ['pbr.nvyr.op', 'show', '@line']

        name:
          kind: tag_node
          description: Next-hop group
          positional: true
          validators:
            regex: {pattern: '[A-Za-z_][A-Za-z0-9_.-]{0,62}'}
          hints:
            name: Policy object name
          suggestors:
            config-path: {path: 'policy next-hop-group'}
          command: ['pbr.nvyr.op', 'show', '@line']
          children:

            json:
              kind: node
              description: Show native FRR JSON
              command: ['pbr.nvyr.op', 'show', '@line']
