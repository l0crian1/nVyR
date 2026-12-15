port-mirroring:
  kind: node
  description: Port mirroring and redirection
  script: {name: port-mirroring, priority: 80}
  children:

    interface:
      kind: tag_node
      description: Interface on which to select traffic
      validators:
        static-interface: {}
      hints:
        name: Interface on which to select traffic
      depends: interface
      suggestors:
        interfaces: {}
      children:

        include_schema:
        - file: firewall/mirror-direction.yaml.i
          as: ingress
        - file: firewall/mirror-direction.yaml.i
          as: egress

    erspan-interface:
      kind: tag_node
      description: Externally controlled ERSPAN transmitter
      validators:
        static-interface: {}
      hints:
        name: Externally controlled ERSPAN transmitter
      anchor: true
      dependency: interface
      children:

        outer-family:
          kind: leaf_node
          description: Transport address family
          validators:
            list: {values: ipv4 ipv6}
          choices:
            ipv4: IPv4 underlay
            ipv6: IPv6 underlay

        mtu:
          kind: leaf_node
          description: Device MTU
          validators:
            integer-range: {minimum: 68, maximum: 65535}
          hints:
            value: Device MTU

    erspan:
      kind: tag_node
      description: Named ERSPAN tunnel
      validators:
        regex: {pattern: '[A-Za-z_][A-Za-z0-9_-]{0,62}'}
      hints:
        name: Named ERSPAN tunnel
      anchor: true
      dependency: mirror-tunnel
      children:

        include_schema:
        - file: generic/description.yaml.i

        source-address:
          kind: leaf_node
          description: Tunnel source IP address
          validators:
            inet-address: {}
          hints:
            value: Tunnel source IP address

        remote-address:
          kind: leaf_node
          description: Collector IP address
          validators:
            inet-address: {}
          hints:
            value: Collector IP address

        session-id:
          kind: leaf_node
          description: ERSPAN session ID
          validators:
            integer-range: {minimum: 0, maximum: 1023}
          hints:
            value: ERSPAN session ID

        ttl:
          kind: leaf_node
          description: Outer TTL or hop limit
          validators:
            integer-range: {minimum: 1, maximum: 255}
          hints:
            value: Outer TTL or hop limit

        type-ii:
          kind: node
          description: Type II ERSPAN header
          anchor: true
          children:

            index:
              kind: leaf_node
              description: ERSPAN port index
              validators:
                integer-range: {minimum: 0, maximum: 1048575}
              hints:
                value: ERSPAN port index

        type-iii:
          kind: node
          description: Type III ERSPAN header
          anchor: true
          children:

            direction:
              kind: leaf_node
              description: Direction reported in the ERSPAN header
              validators:
                list: {values: ingress egress}
              choices:
                ingress: Ingress
                egress: Egress

            hardware-id:
              kind: leaf_node
              description: ERSPAN hardware ID
              validators:
                integer-range: {minimum: 0, maximum: 63}
              hints:
                value: ERSPAN hardware ID

    erspan-map:
      kind: tag_node
      description: Named tunnel selection map
      validators:
        regex: {pattern: '[A-Za-z_][A-Za-z0-9_-]{0,62}'}
      hints:
        name: Named tunnel selection map
      dependency: mirror-map
      children:

        include_schema:
        - file: generic/description.yaml.i

        match:
          kind: node
          description: Fields forming the lookup key
          anchor: true
          children:

            source-address:
              kind: leaf_node
              valueless: true
              description: IP source address

            destination-address:
              kind: leaf_node
              valueless: true
              description: IP destination address

            source-mac:
              kind: leaf_node
              valueless: true
              description: Source Ethernet address

            destination-mac:
              kind: leaf_node
              valueless: true
              description: Destination Ethernet address

            packet-mark:
              kind: leaf_node
              valueless: true
              description: Packet mark

            dscp:
              kind: leaf_node
              valueless: true
              description: Differentiated services code point

            protocol:
              kind: leaf_node
              valueless: true
              description: IP protocol

            source-port:
              kind: leaf_node
              valueless: true
              description: Source transport port

            destination-port:
              kind: leaf_node
              valueless: true
              description: Destination transport port

            ether-type:
              kind: leaf_node
              valueless: true
              description: Ethernet payload protocol

            inbound-interface:
              kind: leaf_node
              valueless: true
              description: Incoming device

            outbound-interface:
              kind: leaf_node
              valueless: true
              description: Outgoing device

            vlan:
              kind: node
              description: Outer VLAN tag
              anchor: true
              children:

                id:
                  kind: leaf_node
                  valueless: true
                  description: VLAN identifier

                priority:
                  kind: leaf_node
                  valueless: true
                  description: VLAN priority

        entry:
          kind: tag_node
          description: Unordered entry
          validators:
            regex: {pattern: '[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}'}
          hints:
            name: Unordered entry
          anchor: true
          children:

            source-address:
              kind: leaf_node
              description: IP source address
              validators:
                address: {}
              hints:
                value: IP source address

            destination-address:
              kind: leaf_node
              description: IP destination address
              validators:
                address: {}
              hints:
                value: IP destination address

            source-mac:
              kind: leaf_node
              description: Source Ethernet address
              validators:
                mac: {unicast: false}
              hints:
                value: Source Ethernet address

            destination-mac:
              kind: leaf_node
              description: Destination Ethernet address
              validators:
                mac: {unicast: false}
              hints:
                value: Destination Ethernet address

            packet-mark:
              kind: leaf_node
              description: Packet mark
              validators:
                integer-range: {minimum: 0, maximum: 4294967295}
              hints:
                value: Packet mark

            dscp:
              kind: leaf_node
              description: Differentiated services code point
              validators:
                integer-range: {minimum: 0, maximum: 63}
              hints:
                value: Differentiated services code point

            protocol:
              kind: leaf_node
              description: IP protocol
              validators:
                ip-protocol: {}
              hints:
                value: IP protocol

            source-port:
              kind: leaf_node
              description: Source transport port
              validators:
                port: {}
              hints:
                value: Source transport port

            destination-port:
              kind: leaf_node
              description: Destination transport port
              validators:
                port: {}
              hints:
                value: Destination transport port

            ether-type:
              kind: leaf_node
              description: Ethernet payload protocol
              validators:
                regex: {pattern: '(ipv4|ipv6|arp|vlan|802\.1ad|0x[0-9A-Fa-f]{4})'}
              hints:
                value: Ethernet payload protocol

            inbound-interface:
              kind: leaf_node
              description: Incoming device
              validators:
                static-interface: {}
              hints:
                value: Incoming device

            outbound-interface:
              kind: leaf_node
              description: Outgoing device
              validators:
                static-interface: {}
              hints:
                value: Outgoing device

            vlan:
              kind: node
              description: Outer VLAN tag
              anchor: true
              children:

                id:
                  kind: leaf_node
                  description: VLAN identifier
                  validators:
                    integer-range: {minimum: 0, maximum: 4095}
                  hints:
                    value: VLAN identifier

                priority:
                  kind: leaf_node
                  description: VLAN priority
                  validators:
                    integer-range: {minimum: 0, maximum: 7}
                  hints:
                    value: VLAN priority

            result:
              kind: node
              description: Tunnel returned by this lookup
              children:

                erspan:
                  kind: leaf_node
                  description: Named ERSPAN tunnel
                  validators:
                    regex: {pattern: '[A-Za-z_][A-Za-z0-9_-]{0,62}'}
                  hints:
                    value: Named ERSPAN tunnel
                  depends: mirror-tunnel
                  suggestors:
                    config-path: {path: firewall port-mirroring erspan}

        default-result:
          kind: node
          description: Tunnel returned by this lookup
          children:

            erspan:
              kind: leaf_node
              description: Named ERSPAN tunnel
              validators:
                regex: {pattern: '[A-Za-z_][A-Za-z0-9_-]{0,62}'}
              hints:
                value: Named ERSPAN tunnel
              depends: mirror-tunnel
              suggestors:
                config-path: {path: firewall port-mirroring erspan}
