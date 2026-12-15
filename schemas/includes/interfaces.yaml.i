interfaces:
  kind: node
  description: Host interface configuration
  children: # interfaces

    include_schema:
    - file: interfaces/ethernet.yaml.i
    - file: interfaces/dummy.yaml.i
    - file: interfaces/input.yaml.i
    - file: interfaces/loopback.yaml.i
    - file: interfaces/virtual-ethernet.yaml.i
    - file: interfaces/bridge.yaml.i
    - file: interfaces/bond.yaml.i
    - file: interfaces/wireguard.yaml.i
    - file: interfaces/macsec.yaml.i
    - file: interfaces/macvlan.yaml.i
    - file: interfaces/vxlan.yaml.i
    - file: interfaces/geneve.yaml.i
    - file: interfaces/tunnel.yaml.i
    - file: interfaces/ipsec.yaml.i
    - file: interfaces/vti.yaml.i
