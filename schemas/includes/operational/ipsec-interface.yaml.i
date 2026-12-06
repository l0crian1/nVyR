ipsec:
  kind: tag_node
  optional_value: true
  description: Routed XFRM interface information
  validators:
    regex: {pattern: 'ipsec[0-9]+'}
  hints:
    ipsecN: Interface name
  suggestors:
    config-path: {path: 'interfaces ipsec'}
  command: ['interfaces.nvyr.op', 'show', '--intf_type', 'ipsec', '--intf_name', '@4']
  children:

    detail:
      kind: leaf_node
      valueless: true
      description: Detailed kernel interface information
      command: ['interfaces.nvyr.op', 'show', '--intf_type', 'ipsec', '--intf_name', '@4', '--detail']

    statistics:
      kind: leaf_node
      valueless: true
      description: Interface packet and byte counters
      command: ['interfaces.nvyr.op', 'show', '--intf_type', 'ipsec', '--intf_name', '@4', '--statistics']
