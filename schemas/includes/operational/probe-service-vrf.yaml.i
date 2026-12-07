service-vrf:
  kind: leaf_node
  description: Send probes from this service namespace
  validators:
    regex: {pattern: '(?!default$)[a-zA-Z][a-zA-Z0-9_.-]{0,14}'}
  suggestors:
    config-path: {path: 'service-vrf name'}
  hints:
    name: Configured service VRF
