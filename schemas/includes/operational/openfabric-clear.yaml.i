openfabric:
  kind: node
  description: Reset OpenFabric adjacencies
  access: net-admin
  children:

    neighbor:
      kind: node
      description: Reset all adjacencies in this routing instance
      command:
      - 'openfabric.nvyr.op'
      - 'clear'
      - '@line'
      access: net-admin
      children:

        name:
          kind: tag_node
          description: Reset a selected neighbor
          command:
          - 'openfabric.nvyr.op'
          - 'clear'
          - '@line'
          access: net-admin
          children: {}
          positional: true
          validators:
            regex:
              pattern: '[A-Za-z0-9_.-]{1,128}'
          hints:
            system-id: Reset a selected neighbor
