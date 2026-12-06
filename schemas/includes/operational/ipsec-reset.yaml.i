vpn:
  kind: node
  description: Virtual private networks
  children:

    ipsec:
      kind: node
      description: Clear active security associations
      children:

        peer:
          kind: tag_node
          description: IKE peer
          hints:
            name: IKE peer
          suggestors:
            config-path: {path: 'vpn ipsec peer'}
          validators:
            regex: {pattern: '[A-Za-z0-9][A-Za-z0-9_-]{0,62}'}
          command: ['ipsec.nvyr.op', 'reset', '@5']
          children:

            child:
              kind: leaf_node
              description: ESP child
              suggestors:
                ipsec-children: {}
              hints:
                name: ESP child
              validators:
                regex: {pattern: '[A-Za-z0-9][A-Za-z0-9_-]{0,62}'}
              command: ['ipsec.nvyr.op', 'reset', '@5', '--child', '@7']
