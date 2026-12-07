children:

  peers:
    kind: node
    description: Display BFD sessions
    command: ['bfd.nvyr.op', 'show', '@line']
    children:

      brief:
        kind: node
        description: Brief session summary
        command: ['bfd.nvyr.op', 'show', '@line']

      counters:
        kind: node
        description: Display BFD packet counters
        command: ['bfd.nvyr.op', 'show', '@line']

  peer:
    kind: tag_node
    validators:
      inet-address: {}
    hints:
      value: Remote session address
    description: Remote session address
    command: ['bfd.nvyr.op', 'show', '@line']
    children:

      interface:
        kind: tag_node
        validators:
          regex: {pattern: '[A-Za-z_][A-Za-z0-9_.:-]{0,14}'}
        hints:
          value: Session interface
        description: Session interface
        command: ['bfd.nvyr.op', 'show', '@line']
        children:

          local-address:
            kind: tag_node
            validators:
              inet-address: {}
            hints:
              value: Local session address
            description: Local session address
            command: ['bfd.nvyr.op', 'show', '@line']
            children:

              multihop:
                kind: node
                description: Select a multihop session
                command: ['bfd.nvyr.op', 'show', '@line']
                children:

                  counters:
                    kind: node
                    description: Display BFD packet counters
                    command: ['bfd.nvyr.op', 'show', '@line']

              counters:
                kind: node
                description: Display BFD packet counters
                command: ['bfd.nvyr.op', 'show', '@line']

          counters:
            kind: node
            description: Display BFD packet counters
            command: ['bfd.nvyr.op', 'show', '@line']

      local-address:
        kind: tag_node
        validators:
          inet-address: {}
        hints:
          value: Local session address
        description: Local session address
        command: ['bfd.nvyr.op', 'show', '@line']
        children:

          multihop:
            kind: node
            description: Select a multihop session
            command: ['bfd.nvyr.op', 'show', '@line']
            children:

              counters:
                kind: node
                description: Display BFD packet counters
                command: ['bfd.nvyr.op', 'show', '@line']

          counters:
            kind: node
            description: Display BFD packet counters
            command: ['bfd.nvyr.op', 'show', '@line']

      multihop:
        kind: node
        description: Select a multihop session
        command: ['bfd.nvyr.op', 'show', '@line']
        children:

          counters:
            kind: node
            description: Display BFD packet counters
            command: ['bfd.nvyr.op', 'show', '@line']

      counters:
        kind: node
        description: Display BFD packet counters
        command: ['bfd.nvyr.op', 'show', '@line']
