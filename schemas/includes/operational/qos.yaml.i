qos:
  kind: node
  description: Installed traffic policies and counters
  children:

    shaper:
      kind: node
      description: Active shaper policies and counters
      command: ['qos.nvyr.op', 'show', 'shaper']

      children:

        detail:
          kind: node
          description: Detailed traffic statistics
          command: ['qos.nvyr.op', 'show', 'shaper', '--detail']

        json:
          kind: node
          description: Native traffic control statistics as JSON
          command: ['qos.nvyr.op', 'show', 'shaper', '--raw']

        interface:
          kind: tag_node
          description: Interface carrying the policy
          validators:
            static-interface: {}
          hints:
            interface: Network interface name
          suggestors:
            config-path: {path: qos interface}
          command: ['qos.nvyr.op', 'show', 'shaper', '--interface', '@5']

          children:

            detail:
              kind: node
              description: Detailed traffic statistics
              command: ['qos.nvyr.op', 'show', 'shaper', '--interface', '@5', '--detail']

            json:
              kind: node
              description: Native traffic control statistics as JSON
              command: ['qos.nvyr.op', 'show', 'shaper', '--interface', '@5', '--raw']

            class:
              kind: tag_node
              description: Show one HTB class with its root and default
              validators:
                integer-range: {minimum: 1, maximum: 65534}
              hints:
                1-65534: Class ID
              command: ['qos.nvyr.op', 'show', 'shaper', '--interface', '@5', '--class-id', '@7']

              children:

                detail:
                  kind: node
                  description: Detailed traffic statistics
                  command: ['qos.nvyr.op', 'show', 'shaper', '--interface', '@5', '--class-id', '@7', '--detail']

                json:
                  kind: node
                  description: Native traffic control statistics as JSON
                  command: ['qos.nvyr.op', 'show', 'shaper', '--interface', '@5', '--class-id', '@7', '--raw']

    cake:
      kind: node
      description: Active cake policies and counters
      command: ['qos.nvyr.op', 'show', 'cake']

      children:

        detail:
          kind: node
          description: Detailed traffic statistics
          command: ['qos.nvyr.op', 'show', 'cake', '--detail']

        json:
          kind: node
          description: Native traffic control statistics as JSON
          command: ['qos.nvyr.op', 'show', 'cake', '--raw']

        interface:
          kind: tag_node
          description: Interface carrying the policy
          validators:
            static-interface: {}
          hints:
            interface: Network interface name
          suggestors:
            config-path: {path: qos interface}
          command: ['qos.nvyr.op', 'show', 'cake', '--interface', '@5']

          children:

            detail:
              kind: node
              description: Detailed traffic statistics
              command: ['qos.nvyr.op', 'show', 'cake', '--interface', '@5', '--detail']

            json:
              kind: node
              description: Native traffic control statistics as JSON
              command: ['qos.nvyr.op', 'show', 'cake', '--interface', '@5', '--raw']

    policer:
      kind: node
      description: Active policer policies and counters
      command: ['qos.nvyr.op', 'show', 'policer']

      children:

        detail:
          kind: node
          description: Detailed traffic statistics
          command: ['qos.nvyr.op', 'show', 'policer', '--detail']

        json:
          kind: node
          description: Native traffic control statistics as JSON
          command: ['qos.nvyr.op', 'show', 'policer', '--raw']

        interface:
          kind: tag_node
          description: Interface carrying the policy
          validators:
            static-interface: {}
          hints:
            interface: Network interface name
          suggestors:
            config-path: {path: qos interface}
          command: ['qos.nvyr.op', 'show', 'policer', '--interface', '@5']

          children:

            detail:
              kind: node
              description: Detailed traffic statistics
              command: ['qos.nvyr.op', 'show', 'policer', '--interface', '@5', '--detail']

            json:
              kind: node
              description: Native traffic control statistics as JSON
              command: ['qos.nvyr.op', 'show', 'policer', '--interface', '@5', '--raw']
