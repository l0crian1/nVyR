# OpenFabric

OpenFabric provides IPv4 and IPv6 link-state routing for leaf/spine fabrics in the default VRF. Give each router a unique system ID in its NET and select the address families on each participating interface. A passive loopback advertises its addresses without sending hellos.

```text
set protocols openfabric net 49.0001.0000.0000.0001.00
set protocols openfabric options fabric-tier 0
set protocols openfabric interface eth2 address-family ipv4-unicast address-family ipv6-unicast
set protocols openfabric interface eth3 address-family ipv4-unicast address-family ipv6-unicast
set protocols openfabric interface lo address-family ipv4-unicast address-family ipv6-unicast passive
```

Tier 0 identifies a leaf. For automatic tier calculation, configure two separated tier-0 leaves so other fabric routers can determine their position. Configure link metrics and hello timers under each interface. Process authentication protects the domain's link-state information. Interface authentication protects neighbor exchanges on the selected link.

Redistribution is configured on the receiving protocol, independently for IPv4 and IPv6. For example, the first command imports Babel IPv4 routes into the fabric using an existing route-map. The second advertises fabric IPv6 routes to Babel neighbors.

```text
set protocols openfabric address-family ipv4-unicast redistribute babel metric 20 route-map BABEL-IN
set protocols babel redistribute ipv6 openfabric
```

Use the neighbor and database views to diagnose adjacency and flooding. The route view displays fabric paths. The IP routing table shows routes selected by Zebra.

```text
show openfabric neighbor detail
show openfabric database
show openfabric flooding
show openfabric route
show ip route openfabric
show ipv6 route openfabric
show log openfabric
```
