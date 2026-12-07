babel:
  kind: node
  description: Dual-stack Babel routing in the default VRF
  anchor: true
  script:
    name: babel
    priority: 48
    watch-before:
    - interfaces
    - policy
  children:

    options:
      kind: node
      description: Babel process settings
      anchor: true
      children:

        diversity:
          kind: node
          description: Enable channel diversity in path selection
          anchor: true
          children:

            factor:
              kind: leaf_node
              description: Channel diversity factor in units of 1/256
              validators:
                integer-range: {minimum: 1, maximum: 256}
              hints:
                1-256: Channel diversity factor in units of 1/256

        resend-delay:
          kind: leaf_node
          description: Delay before resending an important request or update
          validators:
            integer-range: {minimum: 20, maximum: 655340}
          hints:
            20-655340: Milliseconds

        smoothing-half-life:
          kind: leaf_node
          description: Half-life for route metric smoothing (zero disables smoothing)
          validators:
            integer-range: {minimum: 0, maximum: 65534}
          hints:
            0-65534: Seconds

    interface:
      kind: tag_node
      description: Enable Babel on this interface
      anchor: true
      depends: interface
      validators:
        regex: {pattern: '[A-Za-z_][A-Za-z0-9_.-]{0,14}'}
      hints:
        interface: Participating interface
      suggestors:
        interfaces: {}
      children:

        include_schema:
        - file: protocols/babel-filters.yaml.i

        type:
          kind: leaf_node
          description: Babel link type (wireless by default)
          choices: {wired: Wired link, wireless: Wireless link}
          validators:
            list: {values: wired wireless}

        receive-cost:
          kind: leaf_node
          description: Base receive cost
          validators:
            integer-range: {minimum: 1, maximum: 65534}
          hints:
            1-65534: Base receive cost

        split-horizon:
          kind: node
          description: Enable split horizon
          anchor: true
          children:

            disable:
              kind: leaf_node
              description: Disable split horizon
              valueless: true

        hello-interval:
          kind: leaf_node
          description: Interval between hello packets
          validators:
            integer-range: {minimum: 20, maximum: 655340}
          hints:
            20-655340: Milliseconds

        update-interval:
          kind: leaf_node
          description: Interval between routing updates
          validators:
            integer-range: {minimum: 20, maximum: 655340}
          hints:
            20-655340: Milliseconds

        channel:
          kind: leaf_node
          description: Radio channel for diversity-aware routing
          validators:
            mode: OR
            integer-range: {minimum: 1, maximum: 254}
            list: {values: interfering noninterfering}
          choices:
            interfering: Interferes with all channels
            noninterfering: Interferes with no channels
          hints:
            1-254: Radio channel

        rtt:
          kind: node
          description: Round-trip-time metric settings
          anchor: true
          children:

            timestamps:
              kind: leaf_node
              description: Exchange timestamps in hello and IHU messages
              valueless: true

            decay:
              kind: leaf_node
              description: Smoothing factor for RTT samples in units of 1/256
              validators:
                integer-range: {minimum: 1, maximum: 256}
              hints:
                1-256: Smoothing factor for RTT samples in units of 1/256

            minimum:
              kind: leaf_node
              description: RTT at which to start increasing the metric
              validators:
                integer-range: {minimum: 1, maximum: 65535}
              hints:
                1-65535: Milliseconds

            maximum:
              kind: leaf_node
              description: RTT at which the maximum penalty applies
              validators:
                integer-range: {minimum: 1, maximum: 65535}
              hints:
                1-65535: Milliseconds

            max-penalty:
              kind: leaf_node
              description: Maximum metric increase due to RTT
              validators:
                integer-range: {minimum: 0, maximum: 65535}
              hints:
                0-65535: Maximum metric increase due to RTT

    include_schema:
    - file: protocols/babel-filters.yaml.i

    redistribute:
      kind: node
      description: Import routes into Babel
      anchor: true
      children:

        ipv4:
          kind: node
          description: Import IPv4 routes
          anchor: true
          children:

            bgp:
              kind: leaf_node
              description: Redistribute BGP routes
              valueless: true

            connected:
              kind: leaf_node
              description: Redistribute connected routes
              valueless: true

            isis:
              kind: leaf_node
              description: Redistribute IS-IS routes
              valueless: true

            kernel:
              kind: leaf_node
              description: Redistribute kernel routes
              valueless: true

            local:
              kind: leaf_node
              description: Redistribute local routes
              valueless: true

            openfabric:
              kind: leaf_node
              description: Redistribute OpenFabric routes
              valueless: true

            ospf:
              kind: leaf_node
              description: Redistribute OSPFv2 routes
              valueless: true

            rip:
              kind: leaf_node
              description: Redistribute RIP routes
              valueless: true

            static:
              kind: leaf_node
              description: Redistribute static routes
              valueless: true

        ipv6:
          kind: node
          description: Import IPv6 routes
          anchor: true
          children:

            bgp:
              kind: leaf_node
              description: Redistribute BGP routes
              valueless: true

            connected:
              kind: leaf_node
              description: Redistribute connected routes
              valueless: true

            isis:
              kind: leaf_node
              description: Redistribute IS-IS routes
              valueless: true

            kernel:
              kind: leaf_node
              description: Redistribute kernel routes
              valueless: true

            local:
              kind: leaf_node
              description: Redistribute local routes
              valueless: true

            openfabric:
              kind: leaf_node
              description: Redistribute OpenFabric routes
              valueless: true

            ospfv3:
              kind: leaf_node
              description: Redistribute OSPFv3 routes
              valueless: true

            ripng:
              kind: leaf_node
              description: Redistribute RIPng routes
              valueless: true

            static:
              kind: leaf_node
              description: Redistribute static routes
              valueless: true
