service-vrf:
  kind: node
  description: Isolated service network namespaces
  script:
    name: service-vrf-cleanup
    priority: 95
    observer: true
    watch:
    - service-vrf name
    - interfaces ethernet * service-vrf
    - interfaces ethernet * vif * service-vrf
    - interfaces virtual-ethernet * service-vrf
    - interfaces virtual-ethernet * vif * service-vrf
    - interfaces dummy * service-vrf
    - interfaces input * service-vrf
  children:

    name:
      kind: tag_node
      description: Service VRF name
      default-boundary: true
      dependency: service-vrf
      rename: false
      validators:
        regex: {pattern: '(?!default$)[a-zA-Z][a-zA-Z0-9_.-]{0,14}'}
      hints:
        name: Service namespace name (default is reserved)
      script: {name: service-vrf, priority: 3}
      children:

        include_schema:
        - file: generic/description.yaml.i
        - file: firewall.yaml.i
          remove:
          - /children/port-mirroring
          - /children/global-options/children/connection-tracking/children/hash-size
          - /children/global-options/children/connection-tracking/children/maximum-entries
          - /children/global-options/children/connection-tracking/children/maximum-expectations
          replace:
            /script: {name: service-vrf-firewall, priority: 7, watch: [firewall]}
          add:
            /skip-defaults-with: inherit-from-default-namespace
            /children/inherit-from-default-namespace:
              kind: leaf_node
              valueless: true
              description: Use the default namespace firewall policy in this namespace
        - file: nat.yaml.i
          remove:
          - /children/cgnat
          replace:
            /script: {name: service-vrf-firewall, priority: 7}
        - file: nat66.yaml.i
          replace:
            /script: {name: service-vrf-firewall, priority: 7}


        interfaces:
          kind: node
          description: Interfaces local to this namespace
          children:
            loopback:
              kind: tag_node
              anchor: true
              description: Namespace loopback
              validators:
                list: {values: lo}
              choices:
                lo: Namespace loopback
              children:
                include_schema:
                - file: interfaces/address.yaml.i
                - file: generic/description.yaml.i
                  add:
                    /validators:
                      interface-description: {}

        service:
          kind: node
          description: Services listening inside this namespace
          children:
            include_schema:
            - file: service/dns.yaml.i
              remove:
              - /children/forwarding/script/register
            - file: service/ssh.yaml.i
              replace:
                /script: {name: service-vrf-ssh, priority: 50, watch: [system logging]}

        protocols:
          kind: node
          description: Namespace routing configuration
          children:
            static:
              kind: node
              description: Static routes in the namespace routing table
              script:
                name: service-vrf-static
                priority: 41
                watch:
                - interfaces ethernet * service-vrf
                - interfaces ethernet * vif * service-vrf
                - interfaces virtual-ethernet * service-vrf
                - interfaces virtual-ethernet * vif * service-vrf
                - interfaces dummy * service-vrf
              children:

                route:
                  kind: tag_node
                  description: IPv4 destination prefix
                  strip_kind: ipv4
                  validators:
                    network: {version: 4}
                  hints:
                    x.x.x.x/x: IPv4 network prefix
                  children:
                    next-hop:
                      kind: tag_node
                      description: IPv4 gateway
                      strip_kind: ip
                      validators:
                        ipv4-address: {}
                      hints:
                        x.x.x.x: Gateway address
                      children:
                        interface:
                          kind: leaf_node
                          description: Egress interface inside this namespace
                          depends: interface
                          validators:
                            regex: {pattern: '[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}'}
                          hints:
                            name: Egress interface

                route6:
                  kind: tag_node
                  description: IPv6 destination prefix
                  strip_kind: ipv6
                  validators:
                    network: {version: 6}
                  hints:
                    x:x:x:x:x:x:x:x/x: IPv6 network prefix
                  children:
                    next-hop:
                      kind: tag_node
                      description: IPv6 gateway
                      strip_kind: ip
                      validators:
                        ipv6-address: {}
                      hints:
                        x:x:x:x:x:x:x:x: Gateway address
                      children:
                        interface:
                          kind: leaf_node
                          description: Egress interface inside this namespace
                          depends: interface
                          validators:
                            regex: {pattern: '[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}'}
                          hints:
                            name: Egress interface
