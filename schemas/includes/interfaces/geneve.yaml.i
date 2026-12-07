geneve:
  kind: tag_node
  dependency: interface
  anchor: true
  description: Fixed-peer Geneve Ethernet tunnel
  validators:
    regex: {pattern: 'geneve[0-9]+'}
  hints:
    geneveN: Geneve interface name
  suggestors:
    interfaces: {prefix: geneve}
  script:
    name: geneve
    priority: 13
  include_schema:
  - file: interfaces/common.yaml.i
    remove:
    - /mtu/default
    replace:
      /address/validators:
        ip-interface: {}
    add:

      /vni:
        kind: leaf_node
        description: Fixed Geneve network identifier
        validators:
          integer-range: {minimum: 0, maximum: 16777215}
        hints:
          0-16777215: Fixed Geneve network identifier

      /remote-address:
        kind: leaf_node
        description: Remote underlay address
        validators:
          mode: OR
          ipv4-address: {}
          ipv6-address: {}
        strip_kind: ip
        hints:
          address: Remote underlay address

      /destination-port:
        kind: leaf_node
        description: Geneve UDP destination port
        default: {mode: direct, value: "6081"}
        validators:
          integer-range: {minimum: 1, maximum: 65535}
        hints:
          1-65535: Geneve UDP destination port

      /source-port:
        kind: node
        anchor: true
        description: UDP source port range
        children:

          minimum:
            kind: leaf_node
            description: Lowest port
            validators:
              integer-range: {minimum: 1, maximum: 65535}
            hints:
              1-65535: Lowest port

          maximum:
            kind: leaf_node
            description: Highest port
            validators:
              integer-range: {minimum: 1, maximum: 65535}
            hints:
              1-65535: Highest port

      /ttl:
        kind: leaf_node
        description: Outer IP time to live
        validators:
          mode: OR
          integer-range: {minimum: 1, maximum: 255}
          list: {values: "auto inherit"}
        choices:
          auto: Use the kernel default
          inherit: Copy the inner TTL
        hints:
          1-255: Explicit hop limit

      /tos:
        kind: leaf_node
        description: Outer IP traffic class
        validators:
          mode: OR
          integer-range: {minimum: 0, maximum: 255}
          list: {values: "inherit"}
        choices:
          inherit: Copy the inner traffic class
        hints:
          0-255: Traffic class

      /dont-fragment:
        kind: leaf_node
        description: IPv4 outer header DF policy
        validators:
          list: {values: "unset set inherit"}
        choices:
          unset: Clear DF
          set: Set DF
          inherit: Copy the inner DF bit

      /flow-label:
        kind: leaf_node
        description: Outer IPv6 flow label
        validators:
          integer-range: {minimum: 0, maximum: 1048575}
        hints:
          0-1048575: Outer IPv6 flow label

      /checksum:
        kind: node
        anchor: true
        description: UDP tunnel checksums
        children:

          ipv4:
            kind: leaf_node
            description: IPv4 UDP checksum policy
            validators:
              list: {values: "enable disable"}
            choices:
              enable: Generate IPv4 UDP checksums
              disable: Omit IPv4 UDP checksums

          ipv6-zero-transmit:
            kind: leaf_node
            description: Send IPv6 packets with zero UDP checksum
            valueless: true

          ipv6-zero-receive:
            kind: leaf_node
            description: Accept IPv6 packets with zero UDP checksum
            valueless: true
