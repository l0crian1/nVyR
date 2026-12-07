children:

  peer:
    kind: tag_node
    validators:
      inet-address: {}
    hints:
      value: Remote session address
    description: Remote session address
    children:

      interface:
        kind: tag_node
        validators:
          regex: {pattern: '[A-Za-z_][A-Za-z0-9_.:-]{0,14}'}
        hints:
          value: Session interface
        description: Session interface
        children:

          local-address:
            kind: tag_node
            validators:
              inet-address: {}
            hints:
              value: Local session address
            description: Local session address
            children:

              multihop:
                kind: node
                description: Select a multihop session
                children:

                  counters:
                    kind: node
                    description: Clear BFD packet counters
                    command: ['bfd.nvyr.op', 'clear', '@line']

              counters:
                kind: node
                description: Clear BFD packet counters
                command: ['bfd.nvyr.op', 'clear', '@line']

          counters:
            kind: node
            description: Clear BFD packet counters
            command: ['bfd.nvyr.op', 'clear', '@line']

      local-address:
        kind: tag_node
        validators:
          inet-address: {}
        hints:
          value: Local session address
        description: Local session address
        children:

          multihop:
            kind: node
            description: Select a multihop session
            children:

              counters:
                kind: node
                description: Clear BFD packet counters
                command: ['bfd.nvyr.op', 'clear', '@line']

          counters:
            kind: node
            description: Clear BFD packet counters
            command: ['bfd.nvyr.op', 'clear', '@line']

      multihop:
        kind: node
        description: Select a multihop session
        children:

          counters:
            kind: node
            description: Clear BFD packet counters
            command: ['bfd.nvyr.op', 'clear', '@line']

      counters:
        kind: node
        description: Clear BFD packet counters
        command: ['bfd.nvyr.op', 'clear', '@line']
