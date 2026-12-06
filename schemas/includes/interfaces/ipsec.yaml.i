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

    interface-id:
      kind: leaf_node
      hints:
        1-4294967295: Local XFRM interface ID
      description: Local XFRM policy and SA identifier
      validators:
        integer-range: {minimum: 1, maximum: 4294967295}
