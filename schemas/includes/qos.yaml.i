qos:
  kind: node
  description: Traffic shaping and policing
  script:
    name: qos
    priority: 75
    watch:
    - interfaces
    - vrf name * table
    - container network * vrf
  children:

    policy:
      kind: node
      description: Reusable QoS policies
      children:

        cake:
          kind: tag_node
          description: Fair queueing WAN shaper
          anchor: true
          dependency: qos-policy
          validators:
            regex: {pattern: '[A-Za-z_][A-Za-z0-9_.-]{0,62}'}
          hints:
            name: Policy name
          children:

            include_schema:
            - file: generic/description.yaml.i

            bandwidth:
              kind: leaf_node
              description: Bandwidth in bits per second
              validators:
                regex: {pattern: '[1-9][0-9]{0,11}(bit|kbit|mbit|gbit)'}
              hints:
                rate: Bandwidth in bits per second

            diffserv:
              kind: leaf_node
              description: DiffServ tin selection
              choices:
                besteffort: One best-effort tin
                diffserv3: Three traffic tins
                diffserv4: Four traffic tins
                diffserv8: Eight traffic tins
              validators:
                list: {values: besteffort diffserv3 diffserv4 diffserv8}
              hints:
                choice: DiffServ tin selection

            flow-isolation:
              kind: leaf_node
              description: Host and flow isolation
              choices:
                flowblind: Use a single flow queue
                flows: Isolate individual flows
                srchost: Isolate source hosts
                dsthost: Isolate destination hosts
                hosts: Isolate source and destination host pairs
                dual-srchost: Share bandwidth by source host and flow
                dual-dsthost: Share bandwidth by destination host and flow
                triple-isolate: Isolate flows and both source and destination hosts
              validators:
                list: {values: flowblind flows srchost dsthost hosts dual-srchost dual-dsthost triple-isolate}
              hints:
                choice: Host and flow isolation

            nat:
              kind: leaf_node
              description: Use translated host identities for flow isolation
              valueless: true

            wash:
              kind: leaf_node
              description: Clear DSCP after classification
              valueless: true

            rtt:
              kind: leaf_node
              description: Round trip time
              validators:
                regex: {pattern: '[1-9][0-9]{0,6}(us|ms|s)'}
              hints:
                duration: Round trip time

            overhead:
              kind: leaf_node
              description: Per-packet overhead adjustment in bytes
              validators:
                integer-range: {minimum: -64, maximum: 256}
              hints:
                bytes: Per-packet overhead adjustment in bytes

            minimum-packet-unit:
              kind: leaf_node
              description: Minimum on-wire packet size in bytes
              validators:
                integer-range: {minimum: 0, maximum: 256}
              hints:
                bytes: Minimum on-wire packet size in bytes

            framing:
              kind: leaf_node
              description: Link framing compensation
              choices:
                ethernet: Ethernet overhead and minimum frame size
                atm: Account for ATM cell framing
                ptm: Account for PTM block framing
              validators:
                list: {values: ethernet atm ptm}
              hints:
                choice: Link framing compensation

        shaper:
          kind: tag_node
          description: Hierarchical class-based bandwidth shaper
          anchor: true
          dependency: qos-policy
          validators:
            regex: {pattern: '[A-Za-z_][A-Za-z0-9_.-]{0,62}'}
          hints:
            name: Policy name
          children:

            include_schema:
            - file: generic/description.yaml.i

            bandwidth:
              kind: leaf_node
              description: Bandwidth in bits per second
              validators:
                regex: {pattern: '[1-9][0-9]{0,11}(bit|kbit|mbit|gbit)'}
              hints:
                rate: Bandwidth in bits per second

            default-class:
              kind: leaf_node
              description: Leaf class for unmatched packets
              suggestors:
                qos-classes: {}
              validators:
                mode: AND
                integer-range: {minimum: 1, maximum: 65534}
                regex: {pattern: '[1-9][0-9]*'}
              hints:
                1-65534: Leaf class for unmatched packets

            class:
              kind: tag_node
              description: HTB bandwidth class
              anchor: true
              validators:
                mode: AND
                integer-range: {minimum: 1, maximum: 65534}
                regex: {pattern: '[1-9][0-9]*'}
              hints:
                1-65534: Class ID
              children:

                include_schema:
                - file: generic/description.yaml.i

                parent:
                  kind: leaf_node
                  description: Parent class ID
                  suggestors:
                    qos-classes: {}
                  validators:
                    mode: AND
                    integer-range: {minimum: 1, maximum: 65534}
                    regex: {pattern: '[1-9][0-9]*'}
                  hints:
                    1-65534: Parent class ID

                bandwidth:
                  kind: leaf_node
                  description: Bandwidth in bits per second
                  validators:
                    regex: {pattern: '[1-9][0-9]{0,11}(bit|kbit|mbit|gbit)'}
                  hints:
                    rate: Bandwidth in bits per second

                ceiling:
                  kind: leaf_node
                  description: Maximum borrowed rate
                  validators:
                    regex: {pattern: '[1-9][0-9]{0,11}(bit|kbit|mbit|gbit)'}
                  hints:
                    rate: Maximum borrowed rate

                priority:
                  kind: leaf_node
                  description: Borrowing priority (zero is highest)
                  validators:
                    integer-range: {minimum: 0, maximum: 7}
                  hints:
                    0-7: Borrowing priority (zero is highest)

                burst:
                  kind: leaf_node
                  description: Token bucket size
                  validators:
                    regex: {pattern: '[1-9][0-9]{0,9}(byte|kbyte|mbyte)'}
                  hints:
                    size: Token bucket size

                ceiling-burst:
                  kind: leaf_node
                  description: Ceiling bucket size
                  validators:
                    regex: {pattern: '[1-9][0-9]{0,9}(byte|kbyte|mbyte)'}
                  hints:
                    size: Ceiling bucket size

                queue:
                  kind: node
                  description: Leaf queue discipline
                  children:

                    fq-codel:
                      kind: leaf_node
                      description: Fair queueing with controlled delay
                      valueless: true

                    fifo:
                      kind: node
                      description: First-in first-out packet queue
                      children:

                        limit:
                          kind: leaf_node
                          description: Queue limit in packets
                          validators:
                            integer-range: {minimum: 1, maximum: 2147483647}
                          hints:
                            packets: Queue limit in packets

            rule:
              kind: tag_node
              description: First matching rule selects a leaf class
              anchor: true
              validators:
                mode: AND
                integer-range: {minimum: 1, maximum: 65534}
                regex: {pattern: '[1-9][0-9]*'}
              hints:
                1-65534: Rule number
              children:

                include_schema:
                - file: generic/description.yaml.i

                match:
                  kind: node
                  description: Class selector
                  children:

                    dscp:
                      kind: leaf_node
                      description: Differentiated services code point
                      multi: true
                      suggestors:
                        qos-dscp: {}
                      validators:
                        firewall-dscp: {}
                      hints:
                        codepoint: DSCP name or value 0-63

                    packet-mark:
                      kind: tag_node
                      description: Packet mark to match
                      validators:
                        firewall-mark: {}
                      hints:
                        mark: Unsigned decimal or hexadecimal packet mark
                      children:

                        mask:
                          kind: leaf_node
                          description: Bits of the packet mark to compare
                          validators:
                            firewall-mark: {}
                          hints:
                            mask: Bits of the packet mark to compare

                class:
                  kind: leaf_node
                  description: Destination leaf class
                  suggestors:
                    qos-classes: {}
                  validators:
                    mode: AND
                    integer-range: {minimum: 1, maximum: 65534}
                    regex: {pattern: '[1-9][0-9]*'}
                  hints:
                    1-65534: Destination leaf class

        policer:
          kind: tag_node
          description: Drop incoming traffic above the configured rate
          anchor: true
          dependency: qos-policy
          validators:
            regex: {pattern: '[A-Za-z_][A-Za-z0-9_.-]{0,62}'}
          hints:
            name: Policy name
          children:

            include_schema:
            - file: generic/description.yaml.i

            bandwidth:
              kind: leaf_node
              description: Bandwidth in bits per second
              validators:
                regex: {pattern: '[1-9][0-9]{0,11}(bit|kbit|mbit|gbit)'}
              hints:
                rate: Bandwidth in bits per second

            burst:
              kind: leaf_node
              description: Permitted burst size
              validators:
                regex: {pattern: '[1-9][0-9]{0,9}(byte|kbyte|mbyte)'}
              hints:
                size: Permitted burst size

    interface:
      kind: tag_node
      description: QoS attachments by interface
      depends: interface
      validators:
        static-interface: {}
      suggestors:
        interfaces: {}
      hints:
        interface: Network interface name
      children:

        egress:
          kind: leaf_node
          description: Attached QoS policy
          depends: qos-policy
          suggestors:
            qos-egress-policies: {}
          validators:
            regex: {pattern: '[A-Za-z_][A-Za-z0-9_.-]{0,62}'}
          hints:
            name: QoS policy name

        ingress:
          kind: node
          description: Incoming traffic treatment
          children:

            restore-connection-mark:
              kind: leaf_node
              description: Copy the connection mark to incoming packets before policing or redirection
              valueless: true

            policer:
              kind: leaf_node
              description: Attached QoS policy
              depends: qos-policy
              suggestors:
                config-path: {path: qos policy policer}
              validators:
                regex: {pattern: '[A-Za-z_][A-Za-z0-9_.-]{0,62}'}
              hints:
                name: QoS policy name

            redirect:
              kind: leaf_node
              description: Redirect incoming traffic to an input interface
              depends: interface
              validators:
                regex: {pattern: 'ifb[0-9]{1,12}'}
              suggestors:
                config-path: {path: interfaces input}
              hints:
                ifbN: Configured input interface
