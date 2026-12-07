# Geneve interfaces

Use a fixed-peer Geneve tunnel to carry Ethernet frames between two routers across an IPv4 or IPv6 network. Give both ends the same VNI and UDP destination port (6081 by default). Each end uses its underlay route to select the outgoing interface and source address. Configure the other end to expect that source.

## Routed link

With underlay addresses 192.0.2.1 and 192.0.2.2, configure the first router as follows.

```
set interfaces geneve geneve0 vni 100 remote-address 192.0.2.2
set interfaces geneve geneve0 address 10.10.0.1/30
```

On the second router, use remote address 192.0.2.1 and tunnel address 10.10.0.2/30. Use `vrf` on the Geneve interface to place the overlay in a named routing table. Linux resolves the outer peer in the default routing domain. Set `mac` if the tunnel needs the same Ethernet address after recreation or reboot. Otherwise Linux assigns one when it creates the interface.

## Bridged link

To extend VLAN 20 across the tunnel, configure both bridges to carry VLAN 20 tagged on their Geneve port. This example uses the configured Ethernet interface eth2 as an untagged access port on the same VLAN.

```
set interfaces geneve geneve1 vni 200 remote-address 2001:db8::2
set interfaces bridge br0 vlan-filtering
set interfaces bridge br0 member interface geneve1 vlan 20
set interfaces bridge br0 member interface eth2 vlan 20 pvid untagged
```

The VLAN tag travels inside the Ethernet frame. Each Geneve interface has one VNI.

## Transport settings

Use `source-port minimum <port> maximum <port>` to bound the UDP source ports for ECMP. The default uses the kernel's automatic range. Set `ttl` or `tos` to a numeric value or `inherit`. TTL also accepts `auto`. IPv4 supports `dont-fragment unset|set|inherit` and `checksum ipv4 enable|disable`. IPv6 supports `flow-label`, `checksum ipv6-zero-transmit`, and `checksum ipv6-zero-receive`. IPv6 UDP checksums are enabled by default. IPv6 tunnels sharing a destination port must use the same receive-checksum policy because Linux shares their UDP socket.

Use `show interfaces geneve` to list tunnels and `show interfaces geneve geneve0` to see live encapsulation settings and packet and byte counters. Allow for outer headers when sizing the overlay MTU.

Linux fixes the VNI, outer address family, UDP ports, and checksum settings when it creates the link. To change one, remove the interface and commit, then recreate it. A same-family remote change works in place except when IPv6 zero checksums are enabled.
