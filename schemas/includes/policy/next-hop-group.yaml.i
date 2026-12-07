next-hop-group:
  kind: tag_node
  description: Reusable multipath next hops
  anchor: true
  dependency: policy-next-hop-group
  script:
    name: pbr
    priority: 50
  validators:
    regex: {pattern: '[A-Za-z_][A-Za-z0-9_.-]{0,62}'}
  hints:
    name: Policy object name
  children:

    include_schema:
    - file: generic/description.yaml.i

    member:
      kind: tag_node
      description: Numbered forwarding path
      anchor: true
      validators:
        mode: AND
        integer-range: {minimum: 1, maximum: 4294967295}
        regex: {pattern: '[1-9][0-9]*'}
      hints:
        1-4294967295: Positive number
      children:

        address:
          kind: leaf_node
          description: Gateway address
          validators:
            inet-address: {}
          strip_kind: ip
          hints:
            address: IPv4 or IPv6 address

        interface:
          kind: leaf_node
          description: Outgoing interface
          depends: interface
          validators:
            static-interface: {}
          suggestors:
            interfaces: {}
          hints:
            interface: Interface name

        next-hop-vrf:
          kind: leaf_node
          description: VRF used to resolve the next hop
          depends: vrf
          validators:
            regex: {pattern: '[A-Za-z][A-Za-z0-9_.-]{0,14}'}
          suggestors:
            config-path: {path: 'vrf name'}
          hints:
            name: Routing instance

        onlink:
          kind: leaf_node
          description: Treat the gateway as directly attached
          valueless: true

        weight:
          kind: leaf_node
          description: Relative weight of this path
          validators:
            mode: AND
            integer-range: {minimum: 1, maximum: 4294967295}
            regex: {pattern: '[1-9][0-9]*'}
          hints:
            1-4294967295: Positive number
