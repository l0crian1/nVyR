include_schema:
- file: nftables/protocol.yaml.i
  as: next-header
  replace:
    /description: Protocol number in the IPv6 base header
    /multi: false
    /validators:
      mode: OR
      ip-protocol: {}
      integer-range: {minimum: 0, maximum: 255}
  add:
    /hints:
      0-255: IPv6 next header number
