children:
  include_schema:
  - file: operational/firewall_member_inet.yaml.i
    as: null
  inbound-bridge:
    kind: leaf_node
    description: Exact inbound-bridge of the learned entry
    validators:
      regex: {pattern: '[A-Za-z0-9_][A-Za-z0-9_.:-]{0,14}'}
  outbound-bridge:
    kind: leaf_node
    description: Exact outbound-bridge of the learned entry
    validators:
      regex: {pattern: '[A-Za-z0-9_][A-Za-z0-9_.:-]{0,14}'}
  ether-type:
    kind: leaf_node
    description: Exact ether-type of the learned entry
    validators:
      regex: {pattern: '(ipv4|ipv6|arp|vlan|802\.1ad|0x[0-9A-Fa-f]{4})'}
