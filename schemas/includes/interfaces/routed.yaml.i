children:

  include_schema:
  - file: interfaces/common.yaml.i
    as: null
    remove:
    - /mac
    - /mtu/default
    - /ip/children/arp-entry
    - /ip/children/arp-cache-timeout
    - /ip/children/arp-filter
    - /ip/children/arp-announce
    - /ip/children/arp-ignore
    - /ip/children/arp-accept
    - /ip/children/arp-notify
    - /ip/children/arp-proxy
    - /ip/children/arp-proxy-pvlan
    - /ip/children/arp-retransmit-interval
    - /ip/children/arp-stale-time
    - /ipv6/children/neighbor
    - /ipv6/children/eui64
    - /ipv6/children/interface-identifier
    replace:
      /address/validators:
        ip-interface: {}
