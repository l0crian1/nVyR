# Policy-based routing

Attach a policy to the interface where packets enter the router. Each interface takes one
policy. Rules run from the lowest sequence number to the highest and every configured
match in a rule must hold. A rule with no matches applies to all traffic of its routing
family on the attached interface. Use a source or destination prefix to identify the
address family explicitly, for example `::/0` for IPv6. Without a prefix, pbrd can infer
the family from the gateway. Use separate rules for IPv4 and IPv6.

```text
set policy pbr PARTNER interface eth1.30
set policy pbr PARTNER rule 10 match source-address 10.30.0.0/24 destination-address 198.51.100.0/24
set policy pbr PARTNER rule 10 set next-hop 192.0.2.1 interface eth3
```

Use `set vrf <name>` for a destination lookup in a routing instance, or `set vrf unchanged`
to select the ingress interface's routing table. The `next-hop-vrf` option instead identifies
the routing instance of a specific gateway. Interface-only forwarding is useful on a
point-to-point link. A blackhole action discards matching packets.

## Using firewall groups and DSCP

For a list-backed group, ports, or an exact DSCP match, use the firewall to set a packet
mark before routing. Choose a mark distinct from marks used by other policies. The PBR
rule matches that mark. Subsequent group updates take effect in the firewall directly.

```text
set firewall group address-group ipv4 REGISTRIES address 203.0.113.16
set firewall ipv4 prerouting raw rule 100 inbound-interface eth1.30 destination-address-group REGISTRIES
set firewall ipv4 prerouting raw rule 100 protocol tcp destination-port 443 modify packet-mark 20 action continue
set policy pbr BUILD-EXIT interface eth1.30
set policy pbr BUILD-EXIT rule 10 match packet-mark 20
set policy pbr BUILD-EXIT rule 10 set next-hop 192.0.2.1 interface eth3
```

For DSCP EF use `dscp 46` on the firewall rule. FRR's Linux IPv4 TOS rule can match several
DSCP values and a TOS of zero selects any value.

## Multipath and inspection

```text
set policy next-hop-group TRANSIT member 1 address 192.0.2.1 interface eth3 weight 2
set policy next-hop-group TRANSIT member 2 address 198.51.100.1 interface eth4 weight 1
set policy pbr CLIENTS interface eth1
set policy pbr CLIENTS rule 10 match source-address 10.0.1.0/24
set policy pbr CLIENTS rule 10 set next-hop-group TRANSIT
show pbr map CLIENTS detail
show pbr interface eth1
show pbr nexthop-groups TRANSIT json
```

For policies using a next hop or next-hop group, keep operator-assigned VRF and static
routing table IDs outside FRR's PBR allocation range of 10000 through 11000.

The map's detail view shows the installed rule and Linux table. The next-hop view shows
whether the group is valid and installed. Configuring `disable` on a rule retains its
settings in nVyR and withdraws that sequence from FRR.
