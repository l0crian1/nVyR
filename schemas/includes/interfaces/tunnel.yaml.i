tunnel:
  kind: tag_node
  dependency: interface
  anchor: true
  description: Fixed-peer GRE or IP-in-IP tunnel interface
  validators:
    regex: {pattern: 'tun[0-9]{1,12}'}
  suggestors:
    interfaces: {prefix: tun}
  hints:
    tunN: Tunnel interface name
  script:
    name: tunnel
    priority: 13
  include_schema:
  - file: interfaces/common.yaml.i
    remove:
    - /mac
    - /mtu/default
    - /ip/children/arp-entry
    - /ip/children/arp-cache-timeout
    - /ip/children/arp-filter
    - /ip/children/arp-announce
    - /ip/children/arp-ignore
    - /ip/children/arp-accept
    - /ip/children/arp-notify
    - /ip/children/arp-proxy
    - /ip/children/arp-proxy-pvlan
    - /ip/children/arp-retransmit-interval
    - /ip/children/arp-stale-time
    - /ipv6/children/neighbor
    - /ipv6/children/eui64
    - /ipv6/children/interface-identifier
    replace:
      /address/validators:
        ip-interface: {}
    add:

      /encapsulation:
        kind: node
        description: Tunnel encapsulation type
        children:

          include_schema:
          - file: interfaces/gre.yaml.i
          - file: interfaces/gre.yaml.i
            as: ip6gre
            replace:
              /description: Routed GRE over IPv6
          - file: interfaces/gre.yaml.i
            as: gretap
            replace:
              /description: Ethernet over GRE over IPv4
          - file: interfaces/gre.yaml.i
            as: ip6gretap
            replace:
              /description: Ethernet over GRE over IPv6

          ipip:
            kind: node
            description: IPv4 or MPLS over IPv4
            children:

              mode:
                kind: leaf_node
                description: Payload carried over IPv4
                validators:
                  list: {values: 'ipip mplsip any'}
                choices:
                  ipip: IPv4
                  mplsip: MPLS
                  any: IPv4 and MPLS
                default: {mode: direct, value: ipip}

          sit:
            kind: leaf_node
            description: IPv6 over IPv4
            valueless: true

          ip6tnl:
            kind: node
            description: IP over IPv6
            children:

              mode:
                kind: leaf_node
                description: Payload carried over IPv6
                validators:
                  list: {values: 'ipip6 ip6ip6 any'}
                choices:
                  ipip6: IPv4
                  ip6ip6: IPv6
                  any: IPv4 and IPv6
                default: {mode: direct, value: any}

      /source-address:
        kind: leaf_node
        description: Local outer address
        validators:
          mode: OR
          ipv4-address: {}
          ipv6-address: {}
        strip_kind: ip
        hints:
          address: Outer tunnel endpoint

      /remote-address:
        kind: leaf_node
        description: Fixed unicast remote outer address
        validators:
          mode: OR
          ipv4-address: {}
          ipv6-address: {}
        strip_kind: ip
        hints:
          address: Outer tunnel endpoint

      /source-interface:
        kind: leaf_node
        description: Underlay interface
        depends: interface
        suggestors:
          interfaces: {}
        validators:
          regex: {pattern: '[a-zA-Z][a-zA-Z0-9_.-]{0,14}'}
        hints:
          name: Underlay interface

      /source-vrf:
        kind: leaf_node
        description: Front-door routing instance
        depends: vrf
        suggestors:
          config-path: {path: 'vrf name'}
        validators:
          regex: {pattern: '[a-zA-Z][a-zA-Z0-9_.-]{0,14}'}
        hints:
          name: Front-door routing instance

      /firewall-mark:
        kind: leaf_node
        description: Mark used for outer route lookup
        validators:
          firewall-mark: {}
        hints:
          mark: Unsigned decimal or hexadecimal mark

      /outer:
        kind: node
        description: Outer IP header settings
        children:

          ipv4:
            kind: node
            anchor: true
            description: IPv4 delivery header
            children:

              ttl:
                kind: leaf_node
                description: Outer time to live
                validators:
                  mode: OR
                  integer-range: {minimum: 1, maximum: 255}
                  list: {values: "inherit"}
                choices:
                  inherit: Inherit from the inner packet
                hints:
                  "1-255": Numeric value

              tos:
                kind: leaf_node
                description: Outer type of service
                validators:
                  mode: OR
                  integer-range: {minimum: 0, maximum: 255}
                  list: {values: "inherit"}
                choices:
                  inherit: Inherit from the inner packet
                hints:
                  "0-255": Numeric value

              disable-path-mtu-discovery:
                kind: leaf_node
                description: Disable outer IPv4 path MTU discovery
                valueless: true

              ignore-df:
                kind: leaf_node
                description: Ignore the inner IPv4 do-not-fragment bit
                valueless: true

          ipv6:
            kind: node
            anchor: true
            description: IPv6 delivery header
            children:

              hop-limit:
                kind: leaf_node
                description: Outer IPv6 hop limit
                validators:
                  mode: OR
                  integer-range: {minimum: 1, maximum: 255}
                  list: {values: "inherit"}
                choices:
                  inherit: Inherit from the inner packet
                hints:
                  "1-255": Numeric value

              traffic-class:
                kind: leaf_node
                description: Outer IPv6 traffic class
                validators:
                  mode: OR
                  integer-range: {minimum: 0, maximum: 255}
                  list: {values: "inherit"}
                choices:
                  inherit: Inherit from the inner packet
                hints:
                  "0-255": Numeric value

              flow-label:
                kind: leaf_node
                description: Outer IPv6 flow label
                validators:
                  mode: OR
                  integer-range: {minimum: 0, maximum: 1048575}
                  list: {values: "inherit"}
                choices:
                  inherit: Inherit from the inner packet
                hints:
                  "0-1048575": Numeric value

              encapsulation-limit:
                kind: leaf_node
                description: IPv6 tunnel encapsulation limit
                validators:
                  mode: OR
                  integer-range: {minimum: 0, maximum: 255}
                  list: {values: "none"}
                choices:
                  none: Omit the encapsulation limit
                hints:
                  "0-255": Numeric value

              allow-local-remote:
                kind: leaf_node
                description: Allow a remote endpoint address assigned on this router
                valueless: true
