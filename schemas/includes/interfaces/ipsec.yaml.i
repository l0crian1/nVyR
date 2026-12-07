ipsec:
  kind: tag_node
  anchor: true
  validators:
    regex: {pattern: 'ipsec[0-9]{1,10}'}
  hints:
    ipsecN: ipsecN
  dependency: interface
  script: {name: ipsec, priority: 13}
  description: Routed XFRM interface
  children:

    include_schema:
    - file: interfaces/routed.yaml.i
      as: null
      replace:
        /vrf/description: Routing instance for inner traffic
        /vrf/hints/name: Configured VRF for decrypted traffic

    source-interface:
      kind: leaf_node
      description: Underlay interface for encrypted traffic
      depends: interface
      validators:
        regex: {pattern: '[a-zA-Z][a-zA-Z0-9_.-]{0,14}'}
      hints:
        name: Underlay interface
      suggestors:
        interfaces: {}

    source-vrf:
      kind: leaf_node
      description: Front-door routing instance for encrypted traffic
      depends: vrf
      validators:
        regex: {pattern: '[a-zA-Z][a-zA-Z0-9_.-]{0,14}'}
      hints:
        name: Front-door routing instance
      suggestors:
        config-path: {path: 'vrf name'}

    interface-id:
      kind: leaf_node
      hints:
        1-4294967295: Local XFRM interface ID
      description: Local XFRM policy and SA identifier
      validators:
        integer-range: {minimum: 1, maximum: 4294967295}
