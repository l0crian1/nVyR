geneve:
  kind: tag_node
  optional_value: true
  description: Geneve interfaces and effective tunnel settings
  command: ['geneve.nvyr.op', 'show', '--interface', '@4']
  validators:
    regex: {pattern: 'geneve[0-9]+'}
  suggestors:
    interfaces: {prefix: geneve}
  hints:
    geneveN: Geneve interface name
