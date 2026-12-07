# Bidirectional Forwarding Detection

Enable BFD on a routing neighbor, interface or static next hop to detect a forwarding failure while the link still has carrier. Both endpoints must participate. Routing protocols create their own sessions and can share one session to the same endpoint. An unreachable peer is an operational state and the configuration can still commit.

## Routing clients

```text
set protocols bfd profile CORE transmit-interval 200 receive-interval 200 detect-multiplier 3
set protocols ospf interface eth2 bfd profile CORE
set protocols bgp neighbor 192.0.2.2 bfd profile CORE
set protocols static route 198.51.100.0/24 next-hop 192.0.2.2 bfd profile CORE
```

Intervals are in milliseconds. Each direction negotiates its detection time using the sender’s transmit interval, the receiver’s minimum receive interval and the sender’s detection multiplier. BGP strict mode also gates session establishment on BFD. OSPFv2 quick mode keeps BFD active while an adjacency forms again. OSPFv3, IS-IS and RIP accept interface profiles. RIP can inherit a process-wide default profile. OpenFabric uses interface BFD with the native timers.

FRR inherits a profile setting when the peer setting equals the native default. For example, a peer configured for 300 ms still inherits a profile transmit interval of 200 ms. Define a second profile to select 300 ms for that peer.

## Explicit sessions

```text
set protocols bfd peer uplink remote-address fe80::2 interface eth2 profile CORE
set vrf name BLUE protocols bfd peer remote-pe remote-address 192.0.2.22 local-address 192.0.2.11 multihop minimum-ttl 250
```

Profiles are shared across routing instances. A peer name identifies the configuration entry. Operational commands select the remote address and, when needed, its session qualifiers. Single-hop IPv6 link-local peers require an interface. Multihop sessions require a local address. Echo is available for single-hop sessions. Passive peers wait for the other endpoint to initiate.

## Authentication

Use `sha-1` for RFC 5880 keyed SHA-1. Both endpoints must agree on the key ID, secret and meticulous mode. Key IDs fit in one byte and secrets can contain 1–20 bytes. Use `hmac-sha-1` only for a peer that uses FRR’s older HMAC format.

```text
set policy key-chain CORE-AUTH key 7 algorithm sha-1 secret <shared-secret>
set protocols bfd profile CORE authentication key-chain CORE-AUTH meticulous
```

## Operational commands

```text
show bfd peers brief
show bfd peer fe80::2 interface eth2 counters
show bfd vrf BLUE peers
show bfd static route
clear bfd peer fe80::2 interface eth2 counters
```
