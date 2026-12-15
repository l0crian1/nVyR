vrrp:
  kind: node
  description: Virtual Router Redundancy Protocol
  anchor: true
  script:
    name: keepalived
    priority: 76
    watch:
    - interfaces
  children:

    group:
      kind: tag_node
      description: Virtual router on one link
      anchor: true
      dependency: vrrp-group
      validators:
        regex: {pattern: '[A-Za-z_][A-Za-z0-9_.-]{0,62}'}
      hints:
        name: VRRP group name
      children:

        include_schema:
        - file: protocols/vrrp-track.yaml.i
          as: null

        description:
          kind: leaf_node
          description: Operator description
          validators:
            text: {}
          hints:
            text: Description

        disable:
          kind: leaf_node
          description: Disable this virtual router
          valueless: true

        interface:
          kind: leaf_node
          description: Interface carrying advertisements and virtual addresses
          depends: interface
          validators:
            regex: {pattern: '[A-Za-z][A-Za-z0-9_.-]{0,14}'}
          suggestors:
            interfaces: {}
          hints:
            interface: Interface name

        vrid:
          kind: leaf_node
          description: Virtual router identifier
          validators:
            integer-range: {minimum: 1, maximum: 255}
          hints:
            number: 1 through 255

        version:
          kind: leaf_node
          description: VRRP protocol version
          validators:
            integer-range: {minimum: 2, maximum: 3}
          hints:
            number: 2 through 3
          default: {mode: direct, value: '3'}

        address:
          kind: leaf_node
          description: Virtual gateway address and prefix length
          multi: true
          strip_kind: ip
          validators:
            address: {}
          hints:
            prefix: IPv4 or IPv6 interface prefix

        priority:
          kind: leaf_node
          description: Election priority
          validators:
            integer-range: {minimum: 1, maximum: 255}
          hints:
            number: 1 through 255
          default: {mode: direct, value: '100'}

        advertisement-interval:
          kind: leaf_node
          description: Time between advertisements in milliseconds
          validators:
            integer-range: {minimum: 10, maximum: 255000}
          hints:
            number: 10 through 255000
          default: {mode: direct, value: '1000'}

        virtual-mac:
          kind: leaf_node
          description: Use the VRRP virtual Ethernet address
          valueless: true

        preempt:
          kind: node
          description: Preemption of a lower priority router
          children:

            disable:
              kind: leaf_node
              description: Continue as backup while the active router is available
              valueless: true

            delay:
              kind: leaf_node
              description: Delay preemption in seconds
              validators:
                integer-range: {minimum: 0, maximum: 1000}
              hints:
                number: 0 through 1000

        unicast:
          kind: node
          description: Send advertisements directly to peers
          children:

            source-address:
              kind: leaf_node
              description: Source of unicast advertisements
              validators:
                inet-address: {}
              strip_kind: ip
              hints:
                address: IPv4 or IPv6 address

            peer:
              kind: leaf_node
              description: Remote VRRP speaker
              multi: true
              validators:
                inet-address: {}
              strip_kind: ip
              hints:
                address: IPv4 or IPv6 address

    sync-group:
      kind: tag_node
      description: Move several virtual routers together
      anchor: true
      validators:
        regex: {pattern: '[A-Za-z_][A-Za-z0-9_.-]{0,62}'}
      hints:
        name: VRRP group name
      children:

        include_schema:
        - file: protocols/vrrp-track.yaml.i
          as: null

        description:
          kind: leaf_node
          description: Operator description
          validators:
            text: {}
          hints:
            text: Description

        member:
          kind: leaf_node
          description: Virtual router in this synchronization group
          multi: true
          depends: vrrp-group
          validators:
            regex: {pattern: '[A-Za-z_][A-Za-z0-9_.-]{0,62}'}
          hints:
            name: VRRP group name
          suggestors:
            config-path: {path: 'protocols vrrp group'}
