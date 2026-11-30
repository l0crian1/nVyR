ether-type:
  kind: leaf_node
  description: Ethernet payload protocol
  validators:
    regex: {pattern: '(ipv4|ipv6|arp|vlan|802\.1ad|0x[0-9A-Fa-f]{4})'}
  hints:
    ether-type: ipv4, ipv6, arp, vlan, 802.1ad or a hexadecimal EtherType
