vpn:
  kind: node
  description: Virtual private networks
  children:

    ipsec:
      kind: node
      description: IKEv2 and ESP state
      children:

        peers:
          kind: tag_node
          description: Loaded IKEv2 connections
          hints:
            name: Loaded IKEv2 connections
          optional_value: true
          suggestors:
            config-path: {path: 'vpn ipsec peer'}
          validators:
            regex: {pattern: '[A-Za-z0-9][A-Za-z0-9_-]{0,62}'}
          command: ['ipsec.nvyr.op', 'peers', '--peer', '@5']

        ike-sa:
          kind: node
          description: Established IKE security associations
          command: ['ipsec.nvyr.op', 'ike']
          children:

            peer:
              kind: leaf_node
              description: Filter by peer
              hints:
                name: Filter by peer
              suggestors:
                config-path: {path: 'vpn ipsec peer'}
              validators:
                regex: {pattern: '[A-Za-z0-9][A-Za-z0-9_-]{0,62}'}
              command: ['ipsec.nvyr.op', 'ike', '--peer', '@6']

        child-sa:
          kind: node
          description: ESP security associations and traffic counters
          command: ['ipsec.nvyr.op', 'children']
          children:

            peer:
              kind: leaf_node
              description: Filter by peer
              hints:
                name: Filter by peer
              suggestors:
                config-path: {path: 'vpn ipsec peer'}
              validators:
                regex: {pattern: '[A-Za-z0-9][A-Za-z0-9_-]{0,62}'}
              command: ['ipsec.nvyr.op', 'children', '--peer', '@6']

        policies:
          kind: node
          description: Installed kernel IPsec policies
          command: ['ipsec.nvyr.op', 'policies']
          children:

            interface:
              kind: leaf_node
              description: Filter by interface
              suggestors:
                ipsec-interfaces: {}
              hints:
                name: Filter by interface
              validators:
                regex: {pattern: '(ipsec|vti)[0-9]+'}
              command: ['ipsec.nvyr.op', 'policies', '--interface', '@6']
