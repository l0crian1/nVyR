include_schema:
- file: firewall/rule_inet.yaml.i
  remove:
  - /children/modify
  - /children/fib
  - /children/connection/children/timeout-group
  replace:
    /children/jump-target/depends: firewall-chain-bridge
    /children/map:
      kind: node
      description: Select a map by family
      children:
        bridge:
          include_schema:
          - file: firewall/map-reference_ipv4.yaml.i
            as: null
            replace:
              /depends: firewall-map-bridge
              /hints/name: Configured bridge map
              /suggestors/config-path/path: firewall group map bridge
        inet:
          include_schema:
          - file: firewall/map-reference_ipv4.yaml.i
            as: null
            replace:
              /depends: firewall-map-inet
              /hints/name: Configured inet map
              /suggestors/config-path/path: firewall group map inet
        ipv4:
          include_schema:
          - file: firewall/map-reference_ipv4.yaml.i
            as: null
            replace:
              /depends: firewall-map-ipv4
              /hints/name: Configured ipv4 map
              /suggestors/config-path/path: firewall group map ipv4
        ipv6:
          include_schema:
          - file: firewall/map-reference_ipv4.yaml.i
            as: null
            replace:
              /depends: firewall-map-ipv6
              /hints/name: Configured ipv6 map
              /suggestors/config-path/path: firewall group map ipv6
    /children/match-group:
      kind: node
      description: Select a match-group by family
      children:
        bridge:
          include_schema:
          - file: firewall/match-group-reference_ipv4.yaml.i
            as: null
            replace:
              /depends: firewall-match-group-bridge
              /hints/name: Configured bridge match-group
              /suggestors/config-path/path: firewall group match-group bridge
            add:
              /negatable: true
        inet:
          include_schema:
          - file: firewall/match-group-reference_ipv4.yaml.i
            as: null
            replace:
              /depends: firewall-match-group-inet
              /hints/name: Configured inet match-group
              /suggestors/config-path/path: firewall group match-group inet
            add:
              /negatable: true
        ipv4:
          include_schema:
          - file: firewall/match-group-reference_ipv4.yaml.i
            as: null
            replace:
              /depends: firewall-match-group-ipv4
              /hints/name: Configured ipv4 match-group
              /suggestors/config-path/path: firewall group match-group ipv4
            add:
              /negatable: true
        ipv6:
          include_schema:
          - file: firewall/match-group-reference_ipv4.yaml.i
            as: null
            replace:
              /depends: firewall-match-group-ipv6
              /hints/name: Configured ipv6 match-group
              /suggestors/config-path/path: firewall group match-group ipv6
            add:
              /negatable: true
    /children/add-to-group/children/match-group:
      kind: node
      description: Select a match-group by family
      children:
        bridge:
          include_schema:
          - file: firewall/match-group-reference_ipv4.yaml.i
            as: null
            replace:
              /depends: firewall-match-group-bridge
              /hints/name: Configured bridge match-group
              /suggestors/config-path/path: firewall group match-group bridge
        inet:
          include_schema:
          - file: firewall/match-group-reference_ipv4.yaml.i
            as: null
            replace:
              /depends: firewall-match-group-inet
              /hints/name: Configured inet match-group
              /suggestors/config-path/path: firewall group match-group inet
        ipv4:
          include_schema:
          - file: firewall/match-group-reference_ipv4.yaml.i
            as: null
            replace:
              /depends: firewall-match-group-ipv4
              /hints/name: Configured ipv4 match-group
              /suggestors/config-path/path: firewall group match-group ipv4
        ipv6:
          include_schema:
          - file: firewall/match-group-reference_ipv4.yaml.i
            as: null
            replace:
              /depends: firewall-match-group-ipv6
              /hints/name: Configured ipv6 match-group
              /suggestors/config-path/path: firewall group match-group ipv6
  add:
    /children/inbound-bridge:
      kind: leaf_node
      multi: true
      negatable: true
      depends: interface
      description: Match the inbound bridge device
      hints:
        name: Receiving bridge name or trailing prefix wildcard (br*)
      validators:
        interface-match: {}
      suggestors:
        interfaces: {}
    /children/outbound-bridge:
      kind: leaf_node
      multi: true
      negatable: true
      depends: interface
      description: Match the outbound bridge device
      hints:
        name: Transmitting bridge name or trailing prefix wildcard (br*)
      validators:
        interface-match: {}
      suggestors:
        interfaces: {}
    /children/ether-type:
      include_schema:
      - file: firewall/ether-type.yaml.i
        as: null
        add:
          /negatable: true
    /children/vlan:
      include_schema:
      - file: firewall/vlan.yaml.i
        as: null
    /children/arp:
      kind: node
      anchor: true
      description: ARP header matches
      children:
        operation:
          kind: leaf_node
          negatable: true
          description: ARP opcode
          hints:
            operation: request, reply or a numeric opcode (0-65535)
          validators:
            mode: OR
            list: {values: request reply}
            integer-range: {minimum: 0, maximum: 65535}
        sender-address:
          kind: leaf_node
          negatable: true
          description: ARP sender address
          hints:
            ipv4-address: IPv4 address in the ARP sender field
          validators:
            address: {version: 4}
        sender-mac:
          kind: leaf_node
          negatable: true
          description: ARP sender mac
          hints:
            mac-address: Ethernet address in the ARP sender field
          validators:
            mac: {unicast: false}
        target-address:
          kind: leaf_node
          negatable: true
          description: ARP target address
          hints:
            ipv4-address: IPv4 address in the ARP target field
          validators:
            address: {version: 4}
        target-mac:
          kind: leaf_node
          negatable: true
          description: ARP target mac
          hints:
            mac-address: Ethernet address in the ARP target field
          validators:
            mac: {unicast: false}
    /children/ipv4:
      kind: node
      anchor: true
      description: Match IPV4 frames
      children:
        include_schema:
        - file: firewall/ttl.yaml.i
          as: ttl
        - file: firewall/ecn.yaml.i
          add:
            /multi: true
            /negatable: true
        - file: firewall/ip-option.yaml.i
        - file: nftables/icmp-type.yaml.i
          add:
            /negatable: true
        - file: nftables/icmp-code.yaml.i
          add:
            /negatable: true
        - file: firewall/icmp-group-reference_ipv4.yaml.i
        dscp:
          kind: leaf_node
          multi: true
          negatable: true
          description: Differentiated services code point
          hints:
            0-63: DSCP value or inclusive range
          validators:
            integer-range: {minimum: 0, maximum: 63, allow_range: true}
        source-address:
          kind: tag_node
          negatable: true
          strip_kind: ipv4
          description: Source IPV4 address or prefix
          hints:
            address: IPv4 host address or network prefix
          validators:
            address: {version: 4}
          children:
            mask:
              kind: leaf_node
              description: Address bitmask
              hints:
                mask: Bitmask in the same address family as the match
              validators:
                ipv4-address: {}
        source-address-group:
          kind: leaf_node
          negatable: true
          description: Source IPV4 address group
          hints:
            name: Configured IPv4 address group
          depends: firewall-address-group-ipv4
          validators:
            regex: {pattern: '[A-Za-z_][A-Za-z0-9_-]{0,62}'}
          suggestors:
            config-path: {path: 'firewall group address-group ipv4'}
        source-domain-group:
          kind: leaf_node
          negatable: true
          description: Source IPV4 domain group
          hints:
            name: Configured IPv4 domain group
          depends: firewall-domain-group-ipv4
          validators:
            regex: {pattern: '[A-Za-z_][A-Za-z0-9_-]{0,62}'}
          suggestors:
            config-path: {path: 'firewall group domain-group ipv4'}
        destination-address:
          kind: tag_node
          negatable: true
          strip_kind: ipv4
          description: Destination IPV4 address or prefix
          hints:
            address: IPv4 host address or network prefix
          validators:
            address: {version: 4}
          children:
            mask:
              kind: leaf_node
              description: Address bitmask
              hints:
                mask: Bitmask in the same address family as the match
              validators:
                ipv4-address: {}
        destination-address-group:
          kind: leaf_node
          negatable: true
          description: Destination IPV4 address group
          hints:
            name: Configured IPv4 address group
          depends: firewall-address-group-ipv4
          validators:
            regex: {pattern: '[A-Za-z_][A-Za-z0-9_-]{0,62}'}
          suggestors:
            config-path: {path: 'firewall group address-group ipv4'}
        destination-domain-group:
          kind: leaf_node
          negatable: true
          description: Destination IPV4 domain group
          hints:
            name: Configured IPv4 domain group
          depends: firewall-domain-group-ipv4
          validators:
            regex: {pattern: '[A-Za-z_][A-Za-z0-9_-]{0,62}'}
          suggestors:
            config-path: {path: 'firewall group domain-group ipv4'}
    /children/ipv6:
      kind: node
      anchor: true
      description: Match IPV6 frames
      children:
        include_schema:
        - file: firewall/ttl.yaml.i
          as: hop-limit
        - file: firewall/ecn.yaml.i
          add:
            /multi: true
            /negatable: true
        - file: firewall/nd-target-address.yaml.i
          add:
            /multi: true
            /negatable: true
        - file: firewall/next-header.yaml.i
          replace:
            /multi: true
          add:
            /negatable: true
        - file: firewall/routing-header-type.yaml.i
          add:
            /multi: true
            /negatable: true
        - file: firewall/extension-header.yaml.i
        - file: nftables/icmpv6-type.yaml.i
          add:
            /negatable: true
        - file: nftables/icmp-code.yaml.i
          add:
            /negatable: true
        - file: firewall/icmp-group-reference_ipv6.yaml.i
        dscp:
          kind: leaf_node
          multi: true
          negatable: true
          description: Differentiated services code point
          hints:
            0-63: DSCP value or inclusive range
          validators:
            integer-range: {minimum: 0, maximum: 63, allow_range: true}
        source-address:
          kind: tag_node
          negatable: true
          strip_kind: ipv6
          description: Source IPV6 address or prefix
          hints:
            address: IPv6 host address or network prefix
          validators:
            address: {version: 6}
          children:
            mask:
              kind: leaf_node
              description: Address bitmask
              hints:
                mask: Bitmask in the same address family as the match
              validators:
                ipv6-address: {}
        source-address-group:
          kind: leaf_node
          negatable: true
          description: Source IPV6 address group
          hints:
            name: Configured IPv6 address group
          depends: firewall-address-group-ipv6
          validators:
            regex: {pattern: '[A-Za-z_][A-Za-z0-9_-]{0,62}'}
          suggestors:
            config-path: {path: 'firewall group address-group ipv6'}
        source-domain-group:
          kind: leaf_node
          negatable: true
          description: Source IPV6 domain group
          hints:
            name: Configured IPv6 domain group
          depends: firewall-domain-group-ipv6
          validators:
            regex: {pattern: '[A-Za-z_][A-Za-z0-9_-]{0,62}'}
          suggestors:
            config-path: {path: 'firewall group domain-group ipv6'}
        destination-address:
          kind: tag_node
          negatable: true
          strip_kind: ipv6
          description: Destination IPV6 address or prefix
          hints:
            address: IPv6 host address or network prefix
          validators:
            address: {version: 6}
          children:
            mask:
              kind: leaf_node
              description: Address bitmask
              hints:
                mask: Bitmask in the same address family as the match
              validators:
                ipv6-address: {}
        destination-address-group:
          kind: leaf_node
          negatable: true
          description: Destination IPV6 address group
          hints:
            name: Configured IPv6 address group
          depends: firewall-address-group-ipv6
          validators:
            regex: {pattern: '[A-Za-z_][A-Za-z0-9_-]{0,62}'}
          suggestors:
            config-path: {path: 'firewall group address-group ipv6'}
        destination-domain-group:
          kind: leaf_node
          negatable: true
          description: Destination IPV6 domain group
          hints:
            name: Configured IPv6 domain group
          depends: firewall-domain-group-ipv6
          validators:
            regex: {pattern: '[A-Za-z_][A-Za-z0-9_-]{0,62}'}
          suggestors:
            config-path: {path: 'firewall group domain-group ipv6'}
    /children/add-to-group/children/source-address:
      kind: node
      description: Learn the packet source address
      children:
        ipv4:
          kind: leaf_node
          description: Dynamic IPV4 address group
          hints:
            name: Configured dynamic IPv4 address group to update
          depends: firewall-address-group-ipv4
          validators:
            regex: {pattern: '[A-Za-z_][A-Za-z0-9_-]{0,62}'}
          suggestors:
            config-path: {path: 'firewall group address-group ipv4'}
        ipv6:
          kind: leaf_node
          description: Dynamic IPV6 address group
          hints:
            name: Configured dynamic IPv6 address group to update
          depends: firewall-address-group-ipv6
          validators:
            regex: {pattern: '[A-Za-z_][A-Za-z0-9_-]{0,62}'}
          suggestors:
            config-path: {path: 'firewall group address-group ipv6'}
    /children/add-to-group/children/destination-address:
      kind: node
      description: Learn the packet destination address
      children:
        ipv4:
          kind: leaf_node
          description: Dynamic IPV4 address group
          hints:
            name: Configured dynamic IPv4 address group to update
          depends: firewall-address-group-ipv4
          validators:
            regex: {pattern: '[A-Za-z_][A-Za-z0-9_-]{0,62}'}
          suggestors:
            config-path: {path: 'firewall group address-group ipv4'}
        ipv6:
          kind: leaf_node
          description: Dynamic IPV6 address group
          hints:
            name: Configured dynamic IPv6 address group to update
          depends: firewall-address-group-ipv6
          validators:
            regex: {pattern: '[A-Za-z_][A-Za-z0-9_-]{0,62}'}
          suggestors:
            config-path: {path: 'firewall group address-group ipv6'}
    /children/inbound-port-pvid:
      include_schema:
      - file: firewall/inbound-port-pvid.yaml.i
        as: null
        add:
          /multi: true
          /negatable: true
