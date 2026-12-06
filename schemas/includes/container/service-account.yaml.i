service-account:
  kind: leaf_node
  description: Run Podman under this Linux service account
  depends: service-account
  validators:
    regex: {pattern: '(?!(?:root|nvyr-dev)$)[a-z_][a-z0-9_-]{0,30}'}
  suggestors:
    config-path: {path: 'system service-account'}
  hints:
    name: Configured service account
