service-vrf:
  kind: tag_node
  optional_value: true
  description: Service namespaces and their interfaces
  command: ['service_vrf.nvyr.op', 'show', '--name', '@3']
  validators:
    regex: {pattern: '(?!default$)[a-zA-Z][a-zA-Z0-9_.-]{0,14}'}
  hints:
    name: Service VRF name
  suggestors:
    config-path: {path: 'service-vrf name'}
  children:

    interfaces:
      kind: tag_node
      description: Interfaces and addresses in this service namespace
      validators:
        regex: {pattern: '[a-zA-Z][a-zA-Z0-9_.:-]{0,14}'}
      hints:
        interface: Interface name in this namespace
      command: ['interfaces.nvyr.op', 'show', '--namespace', '@3', '--intf_name', '@5']
      children:
        detail:
          kind: node
          description: Detailed interface information
          command: ['interfaces.nvyr.op', 'show', '--namespace', '@3', '--intf_name', '@5', '--detail']
        statistics:
          kind: node
          description: Interface packet and byte counters
          command: ['interfaces.nvyr.op', 'show', '--namespace', '@3', '--intf_name', '@5', '--statistics']
