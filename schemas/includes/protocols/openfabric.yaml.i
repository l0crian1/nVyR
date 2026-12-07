openfabric:
  kind: node
  description: OpenFabric routing in the default VRF
  anchor: true
  children:

    net:
      kind: leaf_node
      description: Network Entity Title containing area, system ID and zero selector
      validators:
        isis-net: {}
      hints:
        NET: For example 49.0001.0000.0000.0001.00
      multi: true

    options:
      kind: node
      description: OpenFabric process settings
      anchor: true
      children:

        fabric-tier:
          kind: leaf_node
          description: Fabric tier (zero for a leaf)
          validators:
            integer-range: {minimum: 0, maximum: 14}
          hints:
            0-14: Fabric tier (zero for a leaf)

        log-adjacency-changes:
          kind: leaf_node
          description: Log adjacency changes
          valueless: true

        purge-originator:
          kind: leaf_node
          description: Include purge originator information
          valueless: true

        lsp-mtu:
          kind: leaf_node
          description: Maximum generated LSP size in bytes
          validators:
            integer-range:
              minimum: 128
              maximum: 4352
          hints:
            128-4352: Maximum generated LSP size in bytes

        overload:
          kind: node
          description: Discourage transit through this router
          anchor: true
          children:

            administrative:
              kind: leaf_node
              description: Set overload until removed
              valueless: true

    authentication:
      kind: node
      description: OpenFabric authentication
      anchor: true
      children:

        mode:
          kind: leaf_node
          description: Authentication wire format
          choices:
            plaintext: Plaintext authentication
            md5: HMAC-MD5 authentication

        password:
          kind: leaf_node
          description: OpenFabric authentication secret
          validators:
            regex:
              pattern: '[^\s"\\\x00-\x1f\x7f]{1,254}'
          hints:
            secret: Authentication password
          secret: true

        snp:
          kind: leaf_node
          description: Sequence-number PDU authentication
          choices:
            send-only: Send authenticated SNPs without requiring them on receipt
            validate: Send and validate authenticated SNPs

    timers:
      kind: node
      description: LSP and SPF timing
      anchor: true
      children:

        lsp-generation:
          kind: leaf_node
          description: Minimum LSP generation interval in seconds
          validators:
            integer-range:
              minimum: 1
              maximum: 120
          hints:
            1-120: Minimum LSP generation interval in seconds

        lsp-refresh:
          kind: leaf_node
          description: LSP refresh interval in seconds
          validators:
            integer-range:
              minimum: 1
              maximum: 65235
          hints:
            1-65235: LSP refresh interval in seconds

        lsp-lifetime:
          kind: leaf_node
          description: Maximum LSP lifetime in seconds
          validators:
            integer-range:
              minimum: 350
              maximum: 65535
          hints:
            350-65535: Maximum LSP lifetime in seconds

        spf-interval:
          kind: leaf_node
          description: Minimum SPF interval in seconds
          validators:
            integer-range:
              minimum: 1
              maximum: 120
          hints:
            1-120: Minimum SPF interval in seconds

        triggered-csnp:
          kind: node
          description: Summarize the database after receiving a new LSP
          anchor: true
          children:

            delay:
              kind: leaf_node
              description: Delay in milliseconds
              default: {mode: direct, value: '500'}
              validators:
                integer-range: {minimum: 100, maximum: 10000}
              hints:
                100-10000: Delay in milliseconds

            always:
              kind: leaf_node
              description: Trigger CSNPs for all LSPs including those flooded normally
              valueless: true

    spf:
      kind: node
      description: SPF scheduling
      anchor: true
      children:

        delay:
          kind: node
          description: IETF SPF backoff timers in milliseconds
          anchor: true
          children:

            initial:
              kind: leaf_node
              description: Initial delay
              validators:
                integer-range:
                  minimum: 0
                  maximum: 60000
              hints:
                0-60000: Initial delay

            short:
              kind: leaf_node
              description: Short delay
              validators:
                integer-range:
                  minimum: 0
                  maximum: 60000
              hints:
                0-60000: Short delay

            long:
              kind: leaf_node
              description: Long delay
              validators:
                integer-range:
                  minimum: 0
                  maximum: 60000
              hints:
                0-60000: Long delay

            hold-down:
              kind: leaf_node
              description: Hold-down duration
              validators:
                integer-range:
                  minimum: 0
                  maximum: 60000
              hints:
                0-60000: Hold-down duration

            time-to-learn:
              kind: leaf_node
              description: Learning interval
              validators:
                integer-range:
                  minimum: 0
                  maximum: 60000
              hints:
                0-60000: Learning interval

    topology:
      kind: tag_node
      description: Additional OpenFabric topology
      anchor: true
      children:

        overload:
          kind: leaf_node
          description: Set overload for this topology
          valueless: true
      validators:
        list:
          values: ipv6-unicast ipv4-multicast ipv6-multicast ipv4-management ipv6-management ipv6-dstsrc
      choices:
        ipv6-unicast: IPv6 unicast reachability
        ipv4-multicast: ipv4-multicast
        ipv6-multicast: ipv6-multicast
        ipv4-management: ipv4-management
        ipv6-management: ipv6-management
        ipv6-dstsrc: ipv6-dstsrc

    address-family:
      kind: node
      description: Address-family route policy
      anchor: true
      children:

        ipv4-unicast:
          kind: node
          description: IPV4 unicast advertisements
          anchor: true
          children:

            default-originate:
              kind: node
              description: Originate a default route
              anchor: true
              children:

                always:
                  kind: leaf_node
                  description: Originate even without a default route
                  valueless: true

                metric:
                  kind: leaf_node
                  description: Redistributed route metric
                  validators:
                    integer-range:
                      minimum: 0
                      maximum: 16777215
                  hints:
                    0-16777215: Redistributed route metric

                route-map:
                  kind: leaf_node
                  description: Redistribution route-map
                  validators:
                    regex:
                      pattern: '[A-Za-z_][A-Za-z0-9_.-]{0,127}'
                  hints:
                    name: Redistribution route-map
                  depends: policy-route-map
                  suggestors:
                    config-path:
                      path: policy route-map

            redistribute:
              kind: tag_node
              description: Protocol whose routes are imported
              anchor: true
              validators:
                list: {values: 'babel bgp connected isis kernel local ospf rip static'}
              choices:
                babel: Import babel routes
                bgp: Import bgp routes
                connected: Import connected routes
                isis: Import isis routes
                kernel: Import kernel routes
                local: Import local routes
                ospf: Import ospf routes
                rip: Import rip routes
                static: Import static routes
              children:

                metric:
                  kind: leaf_node
                  description: Redistributed route metric
                  validators:
                    integer-range:
                      minimum: 0
                      maximum: 16777215
                  hints:
                    0-16777215: Redistributed route metric

                route-map:
                  kind: leaf_node
                  description: Redistribution route-map
                  validators:
                    regex:
                      pattern: '[A-Za-z_][A-Za-z0-9_.-]{0,127}'
                  hints:
                    name: Redistribution route-map
                  depends: policy-route-map
                  suggestors:
                    config-path:
                      path: policy route-map

        ipv6-unicast:
          kind: node
          description: IPV6 unicast advertisements
          anchor: true
          children:

            default-originate:
              kind: node
              description: Originate a default route
              anchor: true
              children:

                always:
                  kind: leaf_node
                  description: Originate even without a default route
                  valueless: true

                metric:
                  kind: leaf_node
                  description: Redistributed route metric
                  validators:
                    integer-range:
                      minimum: 0
                      maximum: 16777215
                  hints:
                    0-16777215: Redistributed route metric

                route-map:
                  kind: leaf_node
                  description: Redistribution route-map
                  validators:
                    regex:
                      pattern: '[A-Za-z_][A-Za-z0-9_.-]{0,127}'
                  hints:
                    name: Redistribution route-map
                  depends: policy-route-map
                  suggestors:
                    config-path:
                      path: policy route-map

            redistribute:
              kind: tag_node
              description: Protocol whose routes are imported
              anchor: true
              validators:
                list: {values: 'babel bgp connected isis kernel local ospfv3 ripng static'}
              choices:
                babel: Import babel routes
                bgp: Import bgp routes
                connected: Import connected routes
                isis: Import isis routes
                kernel: Import kernel routes
                local: Import local routes
                ospfv3: Import ospfv3 routes
                ripng: Import ripng routes
                static: Import static routes
              children:

                metric:
                  kind: leaf_node
                  description: Redistributed route metric
                  validators:
                    integer-range:
                      minimum: 0
                      maximum: 16777215
                  hints:
                    0-16777215: Redistributed route metric

                route-map:
                  kind: leaf_node
                  description: Redistribution route-map
                  validators:
                    regex:
                      pattern: '[A-Za-z_][A-Za-z0-9_.-]{0,127}'
                  hints:
                    name: Redistribution route-map
                  depends: policy-route-map
                  suggestors:
                    config-path:
                      path: policy route-map

    interface:
      kind: tag_node
      depends: interface
      description: Participating interface
      anchor: true
      validators:
        regex: {pattern: '[A-Za-z_][A-Za-z0-9_.:-]{0,14}'}
      hints:
        interface: Participating interface
      suggestors:
        interfaces: {}
      children:

        bfd:
          kind: leaf_node
          description: Enable BFD failure detection
          valueless: true

        address-family:
          kind: leaf_node
          description: Address family carried on this interface
          choices:
            ipv4-unicast: IPv4 unicast reachability
            ipv6-unicast: IPv6 unicast reachability
          multi: true

        passive:
          kind: node
          description: Advertise prefixes without forming adjacencies
          anchor: true
          children:

            disable:
              kind: leaf_node
              description: Explicitly allow adjacency formation
              valueless: true

        authentication:
          kind: node
          description: OpenFabric authentication
          anchor: true
          children:

            mode:
              kind: leaf_node
              description: Authentication wire format
              choices:
                plaintext: Plaintext authentication
                md5: HMAC-MD5 authentication

            password:
              kind: leaf_node
              description: OpenFabric authentication secret
              validators:
                regex:
                  pattern: '[^\s"\\\x00-\x1f\x7f]{1,254}'
              hints:
                secret: Authentication password
              secret: true

        topology:
          kind: tag_node
          description: Interface topology participation
          anchor: true
          children:

            disable:
              kind: leaf_node
              description: Disable this topology on the interface
              valueless: true
          validators:
            list:
              values: standard ipv6-unicast ipv4-multicast ipv6-multicast ipv4-management ipv6-management ipv6-dstsrc
          choices:
            standard: standard
            ipv6-unicast: IPv6 unicast reachability
            ipv4-multicast: ipv4-multicast
            ipv6-multicast: ipv6-multicast
            ipv4-management: ipv4-management
            ipv6-management: ipv6-management
            ipv6-dstsrc: ipv6-dstsrc

        metric:
          kind: leaf_node
          description: Outgoing interface metric
          validators:
            integer-range:
              minimum: 0
              maximum: 16777215
          hints:
            0-16777215: Outgoing interface metric

        timers:
          kind: node
          description: Protocol packet intervals
          anchor: true
          children:

            hello-interval:
              kind: leaf_node
              description: Hello interval in seconds
              validators:
                integer-range:
                  minimum: 1
                  maximum: 600
              hints:
                1-600: Hello interval in seconds

            hello-multiplier:
              kind: leaf_node
              description: Holding-time multiplier
              validators:
                integer-range:
                  minimum: 2
                  maximum: 100
              hints:
                2-100: Holding-time multiplier

            csnp-interval:
              kind: leaf_node
              description: Complete SNP interval in seconds
              validators:
                integer-range:
                  minimum: 1
                  maximum: 600
              hints:
                1-600: Complete SNP interval in seconds

            psnp-interval:
              kind: leaf_node
              description: Partial SNP interval in seconds
              validators:
                integer-range:
                  minimum: 1
                  maximum: 120
              hints:
                1-120: Partial SNP interval in seconds
  script:
    name: openfabric
    priority: 48
    watch-before:
    - interfaces
    - policy
