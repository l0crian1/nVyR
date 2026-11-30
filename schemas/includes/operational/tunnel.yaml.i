tunnel:
  kind: tag_node
  optional_value: true
  description: Tunnel encapsulation, payload mode, endpoints and underlay
  command: ['tunnel.nvyr.op', 'show', '--interface', '@4']
  validators:
    regex: {pattern: 'tun[0-9]{1,12}'}
  hints:
    tunN: Tunnel interface name
  suggestors:
    interfaces: {prefix: tun}
