vti:
  kind: tag_node
  anchor: true
  validators:
    regex: {pattern: 'vti[0-9]{1,12}'}
  hints:
    vtiN: vtiN
  dependency: interface
  script: {name: vti, priority: 13}
  description: Routed VTI or VTI6 interface
  children:

    include_schema:
    - file: interfaces/address.yaml.i
      replace:
        /validators: {ip-interface: {}}
    - file: generic/description.yaml.i
    - file: generic/disable.yaml.i
    - file: interfaces/mtu.yaml.i
      remove: [/default]

    vrf:
      kind: leaf_node
      hints:
        name: Configured VRF for decrypted traffic
      description: Routing instance for inner traffic
      validators:
        regex: {pattern: '[a-zA-Z][a-zA-Z0-9_.-]{0,14}'}
      depends: vrf
      suggestors:
        config-path: {path: 'vrf name'}

    source-address:
      kind: leaf_node
      hints:
        address: Local unicast IPv4 or IPv6 endpoint
      description: Local outer IP address
      validators:
        mode: OR
        ipv4-address: {}
        ipv6-address: {}

    remote-address:
      kind: leaf_node
      hints:
        address: Remote unicast endpoint in the same address family
      description: Remote outer IP address
      validators:
        mode: OR
        ipv4-address: {}
        ipv6-address: {}

    key:
      kind: node
      description: Local XFRM marks for VTI traffic
      children:

        inbound:
          kind: leaf_node
          hints:
            1-4294967295: Inbound XFRM policy mark
          description: inbound policy mark
          validators:
            integer-range: {minimum: 1, maximum: 4294967295}

        outbound:
          kind: leaf_node
          hints:
            1-4294967295: Outbound XFRM policy mark
          description: outbound policy mark
          validators:
            integer-range: {minimum: 1, maximum: 4294967295}
