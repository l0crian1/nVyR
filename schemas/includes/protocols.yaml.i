protocols:
  kind: node
  description: Routing protocols
  children: # protocols

    include_schema:
    - file: protocols/mpls.yaml.i
    - file: protocols/ldp.yaml.i
    - file: protocols/bfd.yaml.i
    - file: protocols/vrrp.yaml.i
    - file: protocols/static.yaml.i
    - file: protocols/local-route.yaml.i
    - file: protocols/babel.yaml.i
    - file: protocols/openfabric.yaml.i
    - file: protocols/bgp.yaml.i
    - file: protocols/ospf.yaml.i
    - file: protocols/ospfv3.yaml.i
    - file: protocols/rip.yaml.i
    - file: protocols/ripng.yaml.i
    - file: protocols/isis.yaml.i
