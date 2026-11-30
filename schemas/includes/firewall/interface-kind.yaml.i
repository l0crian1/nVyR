interface-kind:
  kind: leaf_node
  description: Linux network interface kind
  validators:
    list: {values: batadv bond bridge can dummy erspan geneve gre gretap gtp hsr ifb ip6erspan ip6gre ip6gretap ip6tnl ipip ipoib ipvlan ipvtap lowpan macsec macvlan macvtap nlmon ppp sit team tun vcan veth vlan vrf vsockmon vti vti6 vxcan vxlan wireguard xfrm}
  choices:
    batadv: B.A.T.M.A.N. advanced mesh interface
    bond: Bonded interface
    bridge: Linux bridge device
    can: CAN bus interface
    dummy: Dummy interface
    erspan: ERSPAN tunnel over IPv4
    geneve: Geneve overlay
    gre: Routed GRE over IPv4
    gretap: Ethernet over GRE over IPv4
    gtp: GPRS Tunnelling Protocol interface
    hsr: High-availability Seamless Redundancy interface
    ifb: Intermediate Functional Block device
    ip6erspan: ERSPAN tunnel over IPv6
    ip6gre: Routed GRE over IPv6
    ip6gretap: Ethernet over GRE over IPv6
    ip6tnl: IP tunnel with IPv6 outer header
    ipip: IPv4 IP-in-IP tunnel, including MPLS-in-IP mode
    ipoib: IP over InfiniBand
    ipvlan: IPvlan interface
    ipvtap: IPvlan tap interface
    lowpan: 6LoWPAN interface
    macsec: MACsec interface
    macvlan: MACvlan interface
    macvtap: MACvlan tap interface
    nlmon: Netlink monitor
    ppp: Point-to-point protocol interface
    sit: SIT tunnel with IPv4 outer header
    team: Teamed interface
    tun: TUN or TAP interface
    vcan: Virtual CAN interface
    veth: Virtual Ethernet pair endpoint
    vlan: 802.1Q or 802.1ad VLAN subinterface
    vrf: Linux VRF device
    vsockmon: Virtual socket monitor
    vti: IPv4 Virtual Tunnel Interface
    vti6: IPv6 Virtual Tunnel Interface
    vxcan: Virtual CAN pair endpoint
    vxlan: VXLAN overlay
    wireguard: WireGuard tunnel
    xfrm: IPsec XFRM interface
