pbr:
  kind: tag_node
  description: Ingress policy-based routing
  anchor: true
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

    interface:
      kind: leaf_node
      description: Apply this policy to incoming packets
      multi: true
      depends: interface
      validators:
        static-interface: {}
      suggestors:
        interfaces: {}
      hints:
        interface: Interface name

    rule:
      kind: tag_node
      description: Ordered packet routing rule
      anchor: true
      validators:
        mode: AND
        integer-range: {minimum: 1, maximum: 700}
        regex: {pattern: '[1-9][0-9]*'}
      hints:
        1-700: Positive number
      children:

        include_schema:
        - file: generic/description.yaml.i
        - file: generic/disable.yaml.i

        match:
          kind: node
          description: Packet fields that must all match
          anchor: true
          children:

            source-address:
              kind: leaf_node
              description: source network prefix
              strip_kind: ip
              validators:
                ip-prefix: {}
              hints:
                prefix: IPv4 or IPv6 network prefix

            destination-address:
              kind: leaf_node
              description: destination network prefix
              strip_kind: ip
              validators:
                ip-prefix: {}
              hints:
                prefix: IPv4 or IPv6 network prefix

            include_schema:
            - file: nftables/protocol.yaml.i
              remove:
              - /multi
              - /choices/ip

            packet-mark:
              kind: leaf_node
              description: Linux packet mark
              validators:
                mode: AND
                integer-range: {minimum: 1, maximum: 4294967295}
                regex: {pattern: '[1-9][0-9]*'}
              hints:
                1-4294967295: Positive number

        set:
          kind: node
          description: Routing action
          anchor: true
          children:

            next-hop:
              kind: tag_node
              description: Forward via a gateway
              anchor: true
              validators:
                inet-address: {}
              strip_kind: ip
              hints:
                address: IPv4 or IPv6 address
              children:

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

            interface:
              kind: tag_node
              description: Forward through an interface
              depends: interface
              validators:
                static-interface: {}
              suggestors:
                interfaces: {}
              hints:
                interface: Interface name
              children:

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

            next-hop-group:
              kind: leaf_node
              description: Use a configured multipath next-hop group
              validators:
                regex: {pattern: '[A-Za-z_][A-Za-z0-9_.-]{0,62}'}
              hints:
                name: Policy object name
              depends: policy-next-hop-group
              suggestors:
                config-path: {path: 'policy next-hop-group'}

            vrf:
              kind: leaf_node
              description: Look up the destination in this routing table
              depends: vrf
              validators:
                regex: {pattern: '[A-Za-z][A-Za-z0-9_.-]{0,14}'}
              suggestors:
                config-path: {path: 'vrf name'}
              hints:
                name: Routing instance
              choices:
                unchanged: Use the ingress interface VRF

            blackhole:
              kind: leaf_node
              description: Discard matching packets
              valueless: true
