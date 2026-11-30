include_schema:
- file: firewall/map_inet.yaml.i
  as: bridge
  replace:
    /dependency: firewall-map-bridge
    /description: Named bridge map
    /children/default-result/children/jump-target/depends: firewall-chain-bridge
    /children/default-result/children/jump-target/suggestors/config-path/path: firewall bridge name
    /children/entry/children/result/children/jump-target/depends: firewall-chain-bridge
    /children/entry/children/result/children/jump-target/suggestors/config-path/path: firewall bridge name
  add:
    /children/match/children/inbound-bridge:
      kind: leaf_node
      description: Include inbound bridge
      valueless: true
    /children/match/children/outbound-bridge:
      kind: leaf_node
      description: Include outbound bridge
      valueless: true
    /children/match/children/ether-type:
      kind: leaf_node
      description: Include ether type
      valueless: true
    /children/match/children/arp:
      kind: node
      anchor: true
      description: ARP header fields
      children:
        operation:
          kind: leaf_node
          description: Include ARP operation
          valueless: true
        sender-address:
          kind: leaf_node
          description: Include ARP sender address
          valueless: true
        target-address:
          kind: leaf_node
          description: Include ARP target address
          valueless: true
        sender-mac:
          kind: leaf_node
          description: Include ARP sender mac
          valueless: true
        target-mac:
          kind: leaf_node
          description: Include ARP target mac
          valueless: true
    /children/entry/children/inbound-bridge:
      kind: leaf_node
      description: Value for inbound bridge
      validators:
        regex: {pattern: '[a-zA-Z0-9_][a-zA-Z0-9_.:-]{0,14}'}
    /children/entry/children/outbound-bridge:
      kind: leaf_node
      description: Value for outbound bridge
      validators:
        regex: {pattern: '[a-zA-Z0-9_][a-zA-Z0-9_.:-]{0,14}'}
    /children/entry/children/ether-type:
      kind: leaf_node
      description: Value for ether type
      validators:
        regex:
          pattern: (ipv4|ipv6|arp|vlan|802\.1ad|0x[0-9A-Fa-f]{4})
    /children/entry/children/arp:
      kind: node
      anchor: true
      description: ARP header fields
      children:
        operation:
          kind: leaf_node
          description: Value for ARP operation
          validators:
            regex:
              pattern: (request|reply|[0-9]{1,4}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5])
        sender-address:
          kind: leaf_node
          description: Value for ARP sender address
          validators:
            address:
              version: 4
        target-address:
          kind: leaf_node
          description: Value for ARP target address
          validators:
            address:
              version: 4
        sender-mac:
          kind: leaf_node
          description: Value for ARP sender mac
          validators:
            mac:
              unicast: false
        target-mac:
          kind: leaf_node
          description: Value for ARP target mac
          validators:
            mac:
              unicast: false
    /children/match/children/ipv4:
      kind: node
      anchor: true
      description: IPv4 lookup fields
      children:

        ecn: {kind: leaf_node, valueless: true, description: Include ecn in lookup key}
    /children/entry/children/ipv4:
      kind: node
      anchor: true
      description: IPv4 lookup fields
      children:

        include_schema:
        - file: firewall/ecn.yaml.i
    /children/match/children/ipv6:
      kind: node
      anchor: true
      description: IPv6 lookup fields
      children:

        ecn: {kind: leaf_node, valueless: true, description: Include ecn in lookup key}

        nd-target-address: {kind: leaf_node, valueless: true, description: Include nd-target-address in lookup key}

        next-header: {kind: leaf_node, valueless: true, description: Include next-header in lookup key}

        routing-header-type: {kind: leaf_node, valueless: true, description: Include routing-header-type in lookup key}
    /children/entry/children/ipv6:
      kind: node
      anchor: true
      description: IPv6 lookup fields
      children:

        include_schema:
        - file: firewall/ecn.yaml.i
        - file: firewall/nd-target-address.yaml.i
        - file: firewall/next-header.yaml.i
        - file: firewall/routing-header-type.yaml.i
    /children/match/children/inbound-port-pvid: {kind: leaf_node, valueless: true, description: Include ingress port PVID}
    /children/entry/children/inbound-port-pvid:
      include_schema:
      - file: firewall/inbound-port-pvid.yaml.i
        as: null
