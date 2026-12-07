service-vrf:
  kind: leaf_node
  description: Named service network namespace
  depends: service-vrf
  validators:
    regex: {pattern: '(?!default$)[a-zA-Z][a-zA-Z0-9_.-]{0,14}'}
  suggestors:
    config-path: {path: 'service-vrf name'}
  hints:
    name: Configured service VRF name
