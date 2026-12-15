# Virtual router redundancy

Two routers on the same LAN can present a single default gateway to clients. Both routers advertise the same virtual router ID (VRID) and virtual addresses. The active router installs the gateway addresses. The backup listens for advertisements and takes over when the active router withdraws or stops advertising.

Give each router its own interface address. Configure the gateway address under `protocols vrrp` on both. Use the same group settings on router B with priority `100` and its own physical address `192.0.2.3/24`.

```text
set interfaces ethernet eth1 address 192.0.2.2/24
set protocols vrrp group OFFICE interface eth1
set protocols vrrp group OFFICE vrid 42
set protocols vrrp group OFFICE address 192.0.2.1/24
set protocols vrrp group OFFICE priority 150
set protocols vrrp group OFFICE track interface eth2 decrement 60
```

Clients use `192.0.2.1` as their gateway. If router A loses carrier on eth2, its effective priority falls from 150 to 90 and router B wins the election. Without a decrement, loss of a tracked link puts the group into Fault. By default the higher-priority router preempts after recovery. Use `preempt delay` to give routing time to converge, or `preempt disable` to leave a healthy active router in place. Priority 255 designates an address owner and has fixed priority.

The group follows its interface into a network VRF. Service VRF namespaces are outside this feature's scope. Permit IP protocol 112 between peers. VRRP defaults to version 3 and advertises every 1000 ms. Version 2 supports IPv4 and whole-second intervals. Version 3 supports 10–40950 ms in 10 ms steps.

## IPv6 and synchronized failover

IPv6 uses a separate group and requires a virtual link-local address. A global address can share the group. The IPv4 and IPv6 groups may use the same VRID on the same link. Set `virtual-mac` when clients should see the same VRRP Ethernet address after failover.

```text
set protocols vrrp group OFFICE6 interface eth1
set protocols vrrp group OFFICE6 vrid 42
set protocols vrrp group OFFICE6 priority 150
set protocols vrrp group OFFICE6 address fe80::42/64
set protocols vrrp group OFFICE6 address 2001:db8:42::1/64
set protocols vrrp group OFFICE6 virtual-mac
delete protocols vrrp group OFFICE track interface eth2
set protocols vrrp sync-group OFFICE-PAIR member OFFICE
set protocols vrrp sync-group OFFICE-PAIR member OFFICE6
set protocols vrrp sync-group OFFICE-PAIR track interface eth2 decrement 60
```

Configure both peers to prefer the same router for every member of a sync-group. Place weighted tracking on the sync-group so the same decrement applies to every member.

With `virtual-mac`, Keepalived creates a separate Linux interface for the group. In this example it is `vrrp-OFFICE6`. Group names longer than ten characters use a shortened, hash-based interface name. The virtual interface shares its parent’s network VRF and conntrack zone, so stateful firewall rules can track both directions of a connection through the gateway.

## Unicast peers

Where the LAN cannot carry VRRP multicast, configure the other router as an explicit peer. Reverse the addresses on router B.

```text
set protocols vrrp group OFFICE unicast source-address 192.0.2.2
set protocols vrrp group OFFICE unicast peer 192.0.2.3
```

Use `show vrrp` to see each group's election state and effective priority. `show vrrp group OFFICE` includes the active router, virtual addresses and last transition. `show vrrp sync-group OFFICE-PAIR` shows member states and the tracked uplink.

nVyR uses one Keepalived service. Configuration changes are checked before reload. Debian maintains the package used by the router image and tracks security updates for it. [Debian trixie package](https://packages.debian.org/trixie/keepalived) · [Debian security tracker](https://security-tracker.debian.org/tracker/source-package/keepalived)
