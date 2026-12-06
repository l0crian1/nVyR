local-route:
  kind: tag_node
  anchor: true
  strip_kind: ipv4
  description: IPv4 prefix delivered locally to this router
  validators:
    network: {version: 4}
  hints:
    x.x.x.x/x: Local IPv4 prefix
  script:
    name: static
    priority: 40
    register:
      vrf: default
  children:

    interface:
      kind: leaf_node
      description: Device for the kernel local route
      depends: interface
      validators:
        static-interface: {}
      hints:
        name: Interface name for local delivery
      suggestors:
        interfaces: {}

    include_schema:
    - file: generic/description.yaml.i
    - file: generic/disable.yaml.i
