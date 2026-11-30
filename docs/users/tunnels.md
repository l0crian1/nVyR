# GRE and IP-in-IP tunnel interfaces

Use `gre` for a routed tunnel over IPv4 and `ip6gre` for a routed tunnel over IPv6. Both can carry IPv4 and IPv6 routes. Use `gretap` or `ip6gretap` to carry Ethernet frames between bridge ports. Each tunnel has one fixed unicast `remote-address` in the selected outer address family.

## Routed GRE with a front-door VRF

In this example the peer is reachable in WAN and the tunnel addresses belong to BLUE. Configure the two VRFs and underlay reachability first or in the same commit. On the peer, reverse the outer endpoints and use the other addresses in the /31 and /127.

```text
set interfaces tunnel tun0 encapsulation gre
set interfaces tunnel tun0 source-address 192.0.2.1
set interfaces tunnel tun0 remote-address 192.0.2.2
set interfaces tunnel tun0 source-vrf WAN
set interfaces tunnel tun0 vrf BLUE
set interfaces tunnel tun0 address 198.51.100.0/31
set interfaces tunnel tun0 address 2001:db8:10::/127
```

`source-vrf` lets the VRF routing table select the outgoing interface. To pin the underlay to one link, use `source-interface`. Both settings select the same Linux tunnel device binding, so choose one. Omit both to let normal routing select the path. An optional `source-address` selects the outer source IP with either binding.

## IP-in-IP and MPLS

Select the encapsulation and payload according to the two tunnel endpoints and the traffic between them.

- With IPv4 endpoints, `encapsulation ipip` carries IPv4 by default. Select `mode mplsip` for MPLS alone or `mode any` to carry both IPv4 and MPLS on the same interface. For IPv6 over IPv4, select `encapsulation sit`.
- With IPv6 endpoints, `encapsulation ip6tnl` carries both IPv4 and IPv6 by default (`mode any`). Select `mode ipip6` for IPv4 alone or `mode ip6ip6` for IPv6 alone.

Linux fixes the IPv4 IPIP payload mode when it creates the tunnel. To change between `ipip`, `mplsip`, and `any`, delete the tunnel, commit, then recreate it with the desired mode. IPv6 `ip6tnl` supports changing its mode in place.

This example carries IPv4 and labeled traffic through an IPv4 transit network. The peer reverses the endpoint addresses and enables MPLS input on its tunnel. The existing MPLS and routing configuration supplies the label bindings. IPv4 transit routers need reachability to the outer endpoints and must permit IP protocol 137 for labeled traffic and protocol 4 for plain IPv4.

```text
set interfaces tunnel tun1 encapsulation ipip mode any
set interfaces tunnel tun1 source-address 192.0.2.1
set interfaces tunnel tun1 remote-address 198.51.100.1
set interfaces tunnel tun1 address 10.0.0.1/30
set protocols mpls interface tun1
```

## GRETAP bridge port

This example carries VLAN 20 tagged over an IPv6 underlay. The bridge owns VLAN membership. Configure the far end with the same GRE key and corresponding VLAN membership.

```text
set interfaces tunnel tun20 encapsulation ip6gretap key 20
set interfaces tunnel tun20 source-address 2001:db8:100::1
set interfaces tunnel tun20 remote-address 2001:db8:100::2
set interfaces tunnel tun20 mtu 1400
set interfaces bridge br0 mtu 1400
set interfaces bridge br0 vlan-filtering
set interfaces bridge br0 member interface tun20 vlan 20
```

For asymmetric keys, configure `input key` and `output key` under the encapsulation. Each input key must match the opposite endpoint’s output key. Configure GRE checksums and sequence numbers independently in each direction. Select an MTU that leaves room for the outer header, GRE options and any Ethernet or VLAN overhead.

`outer ipv4` controls TTL, TOS, path MTU discovery and DF handling. On GRE over IPv4, to ignore the inner DF bit, enable `disable-path-mtu-discovery` and use an inherited TTL. `outer ipv6` controls the hop limit, traffic class, flow label, encapsulation limit and whether the remote endpoint may be local. The link type is fixed at creation. To change encapsulations, remove the old interface and commit before creating its replacement.

```text
show interfaces tunnel
show interfaces tunnel tun20
```

The summary shows the encapsulation, payload mode, underlay binding and administrative state. The named view adds effective header options, keys, master, MTU and RX/TX counters. To check peer reachability, send traffic through the tunnel and check both ends’ counters.
