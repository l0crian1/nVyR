vti:
  kind: tag_node
  optional_value: true
  description: Routed VTI interface information
  validators:
    regex: {pattern: 'vti[0-9]+'}
  hints:
    vtiN: Interface name
  suggestors:
    config-path: {path: 'interfaces vti'}
  command: ['interfaces.nvyr.op', 'show', '--intf_type', 'vti', '--intf_name', '@4']
  children:

    detail:
      kind: leaf_node
      valueless: true
      description: Detailed kernel interface information
      command: ['interfaces.nvyr.op', 'show', '--intf_type', 'vti', '--intf_name', '@4', '--detail']

    statistics:
      kind: leaf_node
      valueless: true
      description: Interface packet and byte counters
      command: ['interfaces.nvyr.op', 'show', '--intf_type', 'vti', '--intf_name', '@4', '--statistics']
