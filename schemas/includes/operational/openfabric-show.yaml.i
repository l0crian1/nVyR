openfabric:
  kind: node
  description: OpenFabric routing state
  command:
  - 'openfabric.nvyr.op'
  - 'show'
  - '@line'
  children:

    summary:
      kind: node
      description: OpenFabric summary
      command:
      - 'openfabric.nvyr.op'
      - 'show'
      - '@line'
      children:

        json:
          kind: node
          description: Native JSON output
          command:
          - 'openfabric.nvyr.op'
          - 'show'
          - '@line'
          children: {}

    hostname:
      kind: node
      description: Learned system hostnames
      command:
      - 'openfabric.nvyr.op'
      - 'show'
      - '@line'
      children: {}

    neighbor:
      kind: node
      description: OpenFabric neighbors
      command:
      - 'openfabric.nvyr.op'
      - 'show'
      - '@line'
      children:

        detail:
          kind: node
          description: Detailed OpenFabric neighbors
          command:
          - 'openfabric.nvyr.op'
          - 'show'
          - '@line'
          children:

            json:
              kind: node
              description: Native JSON output
              command:
              - 'openfabric.nvyr.op'
              - 'show'
              - '@line'
              children: {}

        name:
          kind: tag_node
          description: Select system-id
          command:
          - 'openfabric.nvyr.op'
          - 'show'
          - '@line'
          children:

            json:
              kind: node
              description: Native JSON output
              command:
              - 'openfabric.nvyr.op'
              - 'show'
              - '@line'
              children: {}
          positional: true
          validators:
            regex:
              pattern: '[A-Za-z0-9_.-]{1,128}'
          hints:
            system-id: Select system-id

        json:
          kind: node
          description: Native JSON output
          command:
          - 'openfabric.nvyr.op'
          - 'show'
          - '@line'
          children: {}

    interface:
      kind: node
      description: OpenFabric interfaces
      command:
      - 'openfabric.nvyr.op'
      - 'show'
      - '@line'
      children:

        detail:
          kind: node
          description: Detailed OpenFabric interfaces
          command:
          - 'openfabric.nvyr.op'
          - 'show'
          - '@line'
          children:

            json:
              kind: node
              description: Native JSON output
              command:
              - 'openfabric.nvyr.op'
              - 'show'
              - '@line'
              children: {}

        name:
          kind: tag_node
          description: Select interface
          command:
          - 'openfabric.nvyr.op'
          - 'show'
          - '@line'
          children:

            json:
              kind: node
              description: Native JSON output
              command:
              - 'openfabric.nvyr.op'
              - 'show'
              - '@line'
              children: {}
          positional: true
          validators:
            regex:
              pattern: '[A-Za-z_][A-Za-z0-9_.:-]{0,14}'
          hints:
            interface: Select interface

        json:
          kind: node
          description: Native JSON output
          command:
          - 'openfabric.nvyr.op'
          - 'show'
          - '@line'
          children: {}

    database:
      kind: node
      description: Link-state database
      command:
      - 'openfabric.nvyr.op'
      - 'show'
      - '@line'
      children:

        detail:
          kind: node
          description: Detailed link-state database
          command:
          - 'openfabric.nvyr.op'
          - 'show'
          - '@line'
          children:

            json:
              kind: node
              description: Native JSON output
              command:
              - 'openfabric.nvyr.op'
              - 'show'
              - '@line'
              children: {}

            name:
              kind: tag_node
              description: Select LSP
              command:
              - 'openfabric.nvyr.op'
              - 'show'
              - '@line'
              children:

                json:
                  kind: node
                  description: Native JSON output
                  command:
                  - 'openfabric.nvyr.op'
                  - 'show'
                  - '@line'
                  children: {}
              positional: true
              validators:
                regex:
                  pattern: '[A-Za-z0-9_.-]{1,128}'
              hints:
                lsp-id: Select LSP

        name:
          kind: tag_node
          description: Select lsp-id
          command:
          - 'openfabric.nvyr.op'
          - 'show'
          - '@line'
          children:

            json:
              kind: node
              description: Native JSON output
              command:
              - 'openfabric.nvyr.op'
              - 'show'
              - '@line'
              children: {}
          positional: true
          validators:
            regex:
              pattern: '[A-Za-z0-9_.-]{1,128}'
          hints:
            lsp-id: Select lsp-id

        json:
          kind: node
          description: Native JSON output
          command:
          - 'openfabric.nvyr.op'
          - 'show'
          - '@line'
          children: {}

    route:
      kind: node
      description: OpenFabric calculated routes
      command:
      - 'openfabric.nvyr.op'
      - 'show'
      - '@line'
      children:

        json:
          kind: node
          description: Native JSON output
          command:
          - 'openfabric.nvyr.op'
          - 'show'
          - '@line'
          children: {}

    topology:
      kind: node
      description: SPF topology
      command:
      - 'openfabric.nvyr.op'
      - 'show'
      - '@line'
      children:

        json:
          kind: node
          description: Native JSON output
          command:
          - 'openfabric.nvyr.op'
          - 'show'
          - '@line'
          children: {}

    spf-delay-ietf:
      kind: node
      description: IETF SPF backoff state
      command:
      - 'openfabric.nvyr.op'
      - 'show'
      - '@line'
      children: {}

    flooding:
      kind: node
      description: Flooding state for all LSPs or one LSP
      command:
      - 'openfabric.nvyr.op'
      - 'show'
      - '@line'
      children:

        name:
          kind: tag_node
          description: Select lsp-id
          command:
          - 'openfabric.nvyr.op'
          - 'show'
          - '@line'
          children: {}
          positional: true
          validators:
            regex: {pattern: '[A-Za-z0-9_.-]{1,128}'}
          hints:
            lsp-id: Select LSP
