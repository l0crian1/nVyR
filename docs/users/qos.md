# Traffic shaping and policing

Apply a named policy to an interface under `qos interface`. An egress policy controls packets leaving that interface. An ingress policer drops packets that exceed its rate and burst allowance. To queue incoming traffic, create an input interface, redirect traffic to it, and attach an egress policy there.

## CAKE on an Internet link

Set the rate just below the link's sustainable throughput so the queue builds on the router. This example shapes uploads and downloads independently.

```text
set qos policy cake WAN-UP bandwidth 45mbit
set qos policy cake WAN-UP diffserv diffserv4
set qos policy cake WAN-UP flow-isolation dual-srchost
set qos policy cake WAN-UP nat
set qos interface eth0 egress WAN-UP

set interfaces input ifb0 description 'WAN download queue'
set qos policy cake WAN-DOWN bandwidth 450mbit
set qos policy cake WAN-DOWN flow-isolation dual-dsthost
set qos policy cake WAN-DOWN nat
set qos interface eth0 ingress redirect ifb0
set qos interface ifb0 egress WAN-DOWN
```

`nat` lets CAKE consult conntrack for the original host addresses. `wash` clears DSCP after CAKE selects the tin. Use `framing`, `overhead`, and `minimum-packet-unit` to account for the link's on-wire size. An explicit overhead or minimum packet size overrides the corresponding framing preset value. `rtt` accepts a value such as `30ms`.

The redirect and its target must be in the same network namespace. If `eth0` belongs to service VRF `EDGE`, configure `set interfaces input ifb0 service-vrf EDGE` as well. Removing the redirect leaves the input interface configured.

## HTB classes

This policy guarantees 10 Mbit/s to voice and 40 Mbit/s to other traffic. Both can borrow up to the parent's 50 Mbit/s when capacity is available. Classes use FQ-CoDel at the leaves by default. A FIFO leaf takes an explicit queue length in packets.

```text
set qos policy shaper BRANCH bandwidth 50mbit
set qos policy shaper BRANCH default-class 20
set qos policy shaper BRANCH class 10 bandwidth 10mbit
set qos policy shaper BRANCH class 10 ceiling 50mbit
set qos policy shaper BRANCH class 10 priority 0
set qos policy shaper BRANCH class 20 bandwidth 40mbit
set qos policy shaper BRANCH class 20 ceiling 50mbit
set qos policy shaper BRANCH class 20 priority 4
set qos policy shaper BRANCH class 20 queue fifo limit 250
set qos policy shaper BRANCH rule 10 match packet-mark 0x30 mask 0xf0
set qos policy shaper BRANCH rule 10 class 10
set qos policy shaper BRANCH rule 20 match dscp ef
set qos policy shaper BRANCH rule 20 class 10
set qos interface eth1 egress BRANCH
```

Rules run in numeric order. The first match selects the class. DSCP matches apply to both IP families and preserve the ECN bits. Packet marks accept decimal or hexadecimal values, and omitting the mask compares all 32 bits. Use `class <id> parent <id>` to nest classes. The default class and the destinations of classification rules must be leaves. Each class's ceiling defaults to its configured bandwidth.

**Software flow offload.** Egress shaping still applies to packets forwarded by a software flowtable. The fast path bypasses ordinary nftables prerouting and forward rules. In a forwarding test, the initial packets matched a mark set in prerouting, then offloaded packets used the default class. For consistent classification, use DSCP already present on the arriving packets or keep flows that rely on the firewall mark on the normal forwarding path.

## Ingress policing

```text
set qos policy policer CUSTOMER bandwidth 100mbit
set qos policy policer CUSTOMER burst 128kbyte
set qos interface eth2 ingress policer CUSTOMER
```

The policer accepts traffic while it has tokens and drops excess packets. Burst sizes use bytes, with 1024 bytes per `kbyte`. An interface can have one ingress action and an independent egress policy.

## Inspecting live traffic

```text
show qos shaper
show qos shaper interface eth1 class 10 detail
show qos cake interface ifb0
show qos policer interface eth2
show qos policer interface eth2 detail
show interfaces input ifb0 statistics
```

The shaper view puts the root first and the numbered default class last. Selecting one class keeps those two rows for context. Queued packets and backlog bytes are current queue occupancy. Packet, byte, drop and overlimit counts are cumulative. CAKE shows the kernel's per-tin statistics. The policer counts all examined packets and bytes, with separate counters for drops and overlimit events. Append `json` to a QoS view for its machine-readable kernel statistics.
