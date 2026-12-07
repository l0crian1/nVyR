# Service VRFs and network VRFs

Use a **network VRF** when the router needs another routing table. Common examples are customer routing instances, overlapping customer prefixes, and MP-BGP VPNs. Configure `vrf name BLUE table 100`, attach interfaces with `vrf BLUE`, and use the routing protocol's VRF configuration. Linux keeps these interfaces in the router's default network namespace. Services that understand VRFs can select a routing table there.

Use a **service VRF** when a service needs its own network stack. For example, an SSH listener in a management service VRF can listen on port 22 independently of a listener in the default namespace. Each service VRF has its own loopback, interfaces, routing tables, firewall and sockets. An interface moved there stops receiving traffic in the default namespace. A network namespace isolates networking. Users, the filesystem, the system clock and nVyR configuration authority are still shared with the appliance.

A network VRF and service VRF may share a name. In operational commands, `vrf BLUE` selects the network VRF and `service-vrf BLUE` selects the namespace. Each service VRF starts with its own `lo` and the usual IPv4 and IPv6 localhost addresses. A service VRF has no route to another namespace until the operator provides connectivity.

## A dedicated management VLAN

This example leaves the physical trunk in the default namespace. Only VLAN 20 goes into OOB. The workstation reaches SSH through that VLAN and the configured return route. Use a separate management path while moving the interface carrying an existing session.

```text
set service-vrf name OOB description 'Out-of-band management'
set interfaces ethernet eth2 vif 20 service-vrf OOB
set interfaces ethernet eth2 vif 20 address 192.0.2.10/24
set service-vrf name OOB protocols static route 0.0.0.0/0 next-hop 192.0.2.1
set service-vrf name OOB service ssh listen-address 192.0.2.10
set system management service-vrf OOB
commit
```

The management setting gives diagnostic commands a short selector. For example, `run ping 192.0.2.1 mgmt-vrf` sends the probe from OOB. SSH sessions use the router's existing account roles and configuration daemon. Enabling SSH in OOB leaves SSH in the default namespace under the separate `service ssh` setting.

Use the top-level `service-vrf` leaf on an Ethernet interface, dummy, or virtual Ethernet endpoint to move the whole device. An Ethernet VIF inherits its parent's service VRF unless it has its own placement. Use static addresses on these interfaces. The DHCP clients and prefix delegation currently operate in the default namespace.

## Route between the default namespace and BLUE

A virtual Ethernet pair is a point-to-point Ethernet link. Put one endpoint in each namespace, configure a transit subnet, and install a route on **both** sides. The example uses a loopback at each end so that a successful ping also tests the return route.

```text
set interfaces loopback lo address 192.0.2.1/32
set service-vrf name BLUE interfaces loopback lo address 192.0.2.2/32
set interfaces virtual-ethernet veth100 peer-name veth101
set interfaces virtual-ethernet veth100 address 198.18.10.0/31
set interfaces virtual-ethernet veth101 peer-name veth100
set interfaces virtual-ethernet veth101 service-vrf BLUE
set interfaces virtual-ethernet veth101 address 198.18.10.1/31
set protocols static route 192.0.2.2/32 next-hop 198.18.10.1
set service-vrf name BLUE protocols static route 192.0.2.1/32 next-hop 198.18.10.0
commit
run ping 192.0.2.2 source-address 192.0.2.1 count 3
run ping 192.0.2.1 source-address 192.0.2.2 service-vrf BLUE count 3
```

## Route between BLUE and RED

Continue the previous configuration. This pair joins two named namespaces directly. The default namespace owns neither endpoint.

```text
set service-vrf name RED interfaces loopback lo address 192.0.2.3/32
set interfaces virtual-ethernet veth102 peer-name veth103
set interfaces virtual-ethernet veth102 service-vrf BLUE
set interfaces virtual-ethernet veth102 address 198.18.10.2/31
set interfaces virtual-ethernet veth103 peer-name veth102
set interfaces virtual-ethernet veth103 service-vrf RED
set interfaces virtual-ethernet veth103 address 198.18.10.3/31
set service-vrf name BLUE protocols static route 192.0.2.3/32 next-hop 198.18.10.3
set service-vrf name RED protocols static route 192.0.2.2/32 next-hop 198.18.10.2
commit
run show ip route service-vrf BLUE
run ping 192.0.2.3 source-address 192.0.2.2 service-vrf BLUE count 3
```

To let the default namespace reach RED through BLUE as well, add the routes below. BLUE already knows both endpoint loopbacks. Its forward policy must permit transit across the two pairs. Traffic addressed to a namespace's own loopback goes through that namespace's input policy.

```text
set protocols static route 192.0.2.3/32 next-hop 198.18.10.1
set service-vrf name RED protocols static route 192.0.2.1/32 next-hop 198.18.10.2
commit
run ping 192.0.2.1 source-address 192.0.2.3 service-vrf RED count 3
```

The same design works with IPv6 transit prefixes and `protocols static route6`. When using a link-local gateway, identify its link, for example `set service-vrf name BLUE protocols static route6 2001:db8:3::/64 next-hop fe80::3 interface veth102`.

## Services and firewall policy

Configure `service-vrf name BLUE service dns forwarding` for a DNS cache and listeners in BLUE. Use explicit upstream server addresses reachable there. To synchronize the router's clock using a management uplink, select `system ntp service-vrf OOB` on the existing NTP configuration. All namespaces read the same system time.

Configure `service-vrf name BLUE firewall` to filter traffic traveling through BLUE. Alternatively, configure `set service-vrf name BLUE firewall inherit-from-default-namespace` to apply the default firewall policy there too. Each namespace evaluates its own packets and maintains its own counters. Interface names in inherited rules refer to interfaces visible inside that namespace. Configure source and destination NAT under the namespace's own `nat` or `nat66` tree.

`show interfaces` includes a service VRF column when named namespaces exist. The kernel name of every namespace's loopback is `lo`. Use `show service-vrf BLUE interfaces lo detail`, `show firewall service-vrf BLUE` and `show dns forwarding service-vrf BLUE` to inspect the intended instance.

### Feed updates and packet logs

A list attachment in BLUE gets its own refresh timer. A scheduled or manual refresh uses BLUE's routing table to fetch the source and updates only BLUE's copy of the group. Two namespaces can use the same group name, attachment name, or NFLOG group number independently. An inherited policy gets the same timers and collectors as a locally configured policy. GeoIP groups receive a daily refresh in each namespace where they are configured.

```text
set service-vrf name BLUE firewall group address-group ipv4 BLOCKED from-list PROVIDER source https://feeds.example.org/blocked.txt
set service-vrf name BLUE firewall group address-group ipv4 BLOCKED from-list PROVIDER interval 1h
set service-vrf name BLUE firewall group log-group DENIED snaplen 128
set service-vrf name BLUE firewall ipv4 input filter rule 10 action drop source-address-group BLOCKED log group DENIED
set service-vrf name BLUE firewall global-options connection-tracking logging event new
commit
run update firewall service-vrf BLUE lists
run show log service-vrf BLUE log-group DENIED
run show log service-vrf BLUE conntrack
```

Use a log group on rules whose packet records you want to read separately. Conntrack logs record tracked flows. A stateless filter can log packets to its NFLOG group without creating a conntrack entry. Stateful rules and NAT use conntrack.

Service VRFs share the host kernel, filesystem, user accounts, clock, and configd. They isolate network access to a service. A network VRF is usually the better fit when only the routing table needs to differ or when the instance participates in BGP. The first service VRF implementation supports static routing. Container placement and routing daemons inside service VRFs are deferred.
