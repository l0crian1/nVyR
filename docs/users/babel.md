# Babel

Babel exchanges IPv4 and IPv6 routes over the same adjacency in the default VRF. Enable it on each participating interface. IPv6 link-local addressing is required on the link even when both routers exchange only IPv4 routes.

```text
set protocols babel interface eth2 type wired
set protocols babel redistribute ipv4 static
set protocols babel redistribute ipv6 static
```

The interface command enables neighbor discovery. The two redistribution commands advertise static routes from their respective families. To limit advertisements to a particular IPv4 prefix on eth2, attach an outbound prefix list.

```text
set policy prefix-list ipv4 BABEL-OUT rule 10 action permit prefix 192.0.2.0/24
set protocols babel interface eth2 distribute-list ipv4 out prefix-list BABEL-OUT
```

A distribute list directly under `protocols babel` applies globally. Interface lists apply to the named link. IPv4 and IPv6 have independent inbound and outbound filters.

Removing a redistribution source can leave Babel advertising prefixes it previously imported. This affects connected routes in both IPv4 and IPv6, even after multiple update intervals. To suppress those advertisements, apply an outbound prefix list for the affected family and verify the withdrawal on the receiving router. [Upstream issue and retest criteria](../dev/upstream-issues.md#frr-babel-continues-advertising-routes-after-redistribution-is-disabled)

Choose `type wired` for a wired transit link. The native default is wireless. Link type sets the base receive cost, split horizon, and interference behavior. You can override each setting on an interface. Hello and update intervals use milliseconds. On tunnels where latency should affect path selection, enable `rtt timestamps` on both ends and configure the minimum and maximum RTT in milliseconds.

```text
show babel interface eth2
show babel neighbor eth2
show babel parameters
show babel route 192.0.2.0/24
show ip route babel
show ipv6 route babel
```

`show babel route` includes Babel's candidate paths. The two route-table commands show the routes Zebra learned from Babel.
