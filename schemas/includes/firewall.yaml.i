firewall:
  kind: node
  description: IP and Ethernet bridge packet filtering
  script:
    name: firewall
    priority: 6
    watch:
    - vrf name * table
    watch-before:
    - interfaces
    - container network
  children: # firewall

    include_schema:
    - file: firewall/description.yaml.i
    - file: firewall/global-options.yaml.i
    - file: firewall/flowtable.yaml.i
    - file: firewall/zone.yaml.i
    - file: firewall/zone-policy.yaml.i
    - file: firewall/group.yaml.i
    - file: firewall/ipv4.yaml.i
    - file: firewall/ipv6.yaml.i
    - file: firewall/inet.yaml.i
    - file: firewall/bridge.yaml.i
    - file: firewall/port-mirroring.yaml.i
