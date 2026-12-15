direction:
  kind: node
  description: Port mirroring rules
  children:

    rule:
      kind: tag_node
      description: Numbered mirror rule
      validators:
        integer-range: {minimum: 1, maximum: 999999}
      hints:
        name: Numbered mirror rule
      anchor: true
      children:

        include_schema:
        - file: nftables/common.yaml.i
          as: null
          remove:
          - /log
          - /last-used
          - /inbound-interface
          - /outbound-interface
          - /counter/children
        - file: firewall/ether-type.yaml.i
        - file: firewall/vlan.yaml.i
        - file: firewall/mirror-target.yaml.i
          as: dup
        - file: firewall/mirror-target.yaml.i
          as: fwd-target

        source-address:
          kind: leaf_node
          description: IP source address
          validators:
            address: {}
          hints:
            value: IP source address
          multi: true

        destination-address:
          kind: leaf_node
          description: IP destination address
          validators:
            address: {}
          hints:
            value: IP destination address
          multi: true

        source-mac:
          kind: leaf_node
          description: Source Ethernet address
          validators:
            mac: {unicast: false}
          hints:
            value: Source Ethernet address
          multi: true

        destination-mac:
          kind: leaf_node
          description: Destination Ethernet address
          validators:
            mac: {unicast: false}
          hints:
            value: Destination Ethernet address
          multi: true

        packet-mark:
          kind: leaf_node
          description: Packet mark
          validators:
            integer-range: {minimum: 0, maximum: 4294967295}
          hints:
            value: Packet mark
          multi: true

        dscp:
          kind: leaf_node
          description: Differentiated services code point
          validators:
            integer-range: {minimum: 0, maximum: 63}
          hints:
            value: Differentiated services code point
          multi: true

        sample:
          kind: node
          description: Sample matching packets
          children:

            every:
              kind: leaf_node
              description: Select every Nth packet
              validators:
                integer-range: {minimum: 1, maximum: 4294967295}
              hints:
                value: Select every Nth packet

        limit:
          kind: node
          description: Match packets within or over an allowance
          anchor: true
          children:

            include_schema:
            - file: firewall/limit-options.yaml.i
              as: null

        action:
          kind: leaf_node
          description: Disposition of the original frame
          validators:
            list: {values: continue accept drop fwd}
          choices:
            continue: Continue to the next rule
            accept: Finish this chain
            drop: Discard the frame
            fwd: Redirect the frame to fwd-target
