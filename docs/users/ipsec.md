# IKEv2 site-to-site IPsec

Use an XFRM interface when the routing table should choose which traffic enters the VPN. Assign it addresses and use static routes, BGP or an IGP as on a point-to-point link. The interface ID associates the local Linux interface with the child SA. Each endpoint chooses its own ID. The outer peer still needs underlay reachability.

## Routed example

This is the west router. On the east router, reverse the public endpoints and identities, use `10.24.0.2/30` on the tunnel, and route the west LAN through `10.24.0.1`. Both peers need the same secret. Replace the example value before deployment.

```text
set interfaces ipsec ipsec10 interface-id 10
set interfaces ipsec ipsec10 address 10.24.0.1/30
set vpn ipsec ike-profile SITE proposal 1 encryption aes128gcm16 prf prfsha256 dh-group ecp256
set vpn ipsec esp-profile SITE proposal 1 encryption aes128gcm16
set vpn ipsec peer EAST local-address 192.0.2.1
set vpn ipsec peer EAST remote-address 198.51.100.1
set vpn ipsec peer EAST ike-profile SITE
set vpn ipsec peer EAST authentication local-id @west.example
set vpn ipsec peer EAST authentication remote-id @east.example
set vpn ipsec peer EAST authentication pre-shared-key 'replace-with-a-random-shared-secret'
set vpn ipsec peer EAST child LAN esp-profile SITE
set vpn ipsec peer EAST child LAN interface ipsec10
set vpn ipsec peer EAST child LAN start-action on-demand
set protocols static route 10.25.0.0/16 next-hop 10.24.0.2
```

A ping to `10.24.0.2` triggers negotiation with `on-demand`. Select `initiate` to start negotiation when loading the configuration, or `responder` to wait for the remote peer. The default is `responder`. Setting both peers to `responder` leaves both waiting. Permit UDP 500 and 4500 and native ESP (IP protocol 50) as appropriate on the underlay. `force-udp-encapsulation` carries ESP in UDP even without NAT.

For a floating IPv4 endpoint in the default routing instance, leave the address
unassigned and configure a local route. Route that address back to the router
from the far end. Assigning it to a loopback or dummy interface makes IKE
select that device for outgoing packets.

```text
set protocols local-route 192.0.2.6/32 interface lo
set vpn ipsec peer EAST local-address 192.0.2.6
```

## XFRM with a front-door VRF

On West, `eth1` and the outer path to East are in `WAN`. East's outer
address, `192.0.2.2`, is directly connected. The tunnel and the route to
East's LAN use West's default routing table.

```text
set vrf name WAN table 100
set vrf bind-to-all udp
set interfaces ethernet eth1 vrf WAN
set interfaces ethernet eth1 address 192.0.2.1/30

set interfaces ipsec ipsec10 interface-id 10
set interfaces ipsec ipsec10 source-vrf WAN
set interfaces ipsec ipsec10 address 10.24.0.1/30

set vpn ipsec ike-profile SITE proposal 1 encryption aes128gcm16 prf prfsha256 dh-group ecp256
set vpn ipsec esp-profile SITE proposal 1 encryption aes128gcm16
set vpn ipsec peer EAST local-address 192.0.2.1
set vpn ipsec peer EAST remote-address 192.0.2.2
set vpn ipsec peer EAST ike-profile SITE
set vpn ipsec peer EAST authentication local-id @west.example
set vpn ipsec peer EAST authentication remote-id @east.example
set vpn ipsec peer EAST authentication pre-shared-key 'replace-with-a-random-shared-secret'
set vpn ipsec peer EAST child LAN esp-profile SITE
set vpn ipsec peer EAST child LAN interface ipsec10
set vpn ipsec peer EAST child LAN start-action initiate

set protocols static route 10.25.0.0/16 next-hop 10.24.0.2
```

On East, use `192.0.2.2` as the local endpoint, `192.0.2.1` as the remote
endpoint, and `10.24.0.2/30` on the tunnel. Reverse the IKE identities, use the
same secret, and route West's LAN via `10.24.0.1`.

`source-vrf WAN` selects the underlay for ESP. `bind-to-all udp` lets the
router's unbound UDP listeners, including IKE, receive across VRFs. This is a
separate, system-wide opt-in. If East is reached through an upstream gateway,
put the route to its outer address in `WAN`.

To place the overlay in a named VRF, set `interfaces ipsec ipsec10 vrf <name>`
and configure the route to East's LAN under `vrf name <name> protocols static`.
The overlay can use `WAN` itself or a different VRF. To select a specific
underlay interface, use `source-interface` in place of `source-vrf`. Changing
the XFRM lower device requires deleting and committing the interface before
recreating it.

### Floating endpoint in WAN

To use `192.0.2.6` as West's endpoint, apply these changes on West:

```text
set vrf name WAN address 192.0.2.6/32
set vpn ipsec peer EAST local-address 192.0.2.6
```

On East, change the peer's remote address to `192.0.2.6` and route
`192.0.2.6/32` via `192.0.2.1`. The address must be assigned to West's
`WAN` device for this setup. A local route alone in `WAN` is insufficient.

## VTI and policy-based peers

To use a VTI, replace the XFRM interface in the [routed example](#routed-example) with these commands. The two keys are local XFRM policy marks. Use distinct marks for separate tunnels with overlapping selectors. The address family of the outer endpoints selects VTI or VTI6.

```text
set interfaces vti vti10 source-address 192.0.2.1
set interfaces vti vti10 remote-address 198.51.100.1
set interfaces vti vti10 key inbound 10
set interfaces vti vti10 key outbound 10
set interfaces vti vti10 address 10.24.0.1/30
set vpn ipsec peer EAST child LAN interface vti10
```

For a policy-based VPN, omit the tunnel interface and configure both traffic selectors. Here the ordinary underlay route carries traffic to the remote subnet, and the installed policy encrypts packets matching the local and remote prefixes.

```text
set vpn ipsec peer EAST child LAN local-prefix 10.23.0.0/16
set vpn ipsec peer EAST child LAN remote-prefix 10.25.0.0/16
```

Each side reverses the prefixes. Multiple prefixes and both IP families are supported. On a routed child, omitting both selector lists proposes all IPv4 and IPv6 addresses.

## Routed interface options

Under `interfaces ipsec` and `interfaces vti`, use `link-group` to group tunnel interfaces for firewall rules. The `ip` and `ipv6` trees control the tunnel interface itself. For example, `ip disable-forwarding` disables IPv4 forwarding on that interface, and `ipv6 link-local-address` sets its link-local address.

```text
set interfaces ipsec ipsec10 link-group 42
set interfaces vti vti10 ipv6 link-local-address fe80::10
```

## Intel QuickAssist acceleration

Enable QAT for kernel crypto with `set system acceleration qat` and commit. QAT is off by default. The shipping kernel supports Intel C3xxx, C62x and DH895xCC PCI functions and their virtual functions. A router without a supported device reports a warning and continues using CPU crypto.

ESP proposals determine which traffic can use QAT. On a C3xxx, AES-128-CBC with `integrity sha256` or `integrity sha512` used the accelerator. The same cipher with `integrity sha384`, and `encryption aes128gcm16`, used the CPU. Enabling QAT leaves existing security associations on their current implementation. An eligible child starts using QAT at its next rekey. To switch it sooner, run `rekey vpn ipsec peer <peer> child <child>`.

If a tunnel still uses QAT, `delete system acceleration qat` fails at commit with `QAT is busy`. The tunnel continues forwarding and QAT stays enabled. Disable the affected peer or move it to a software-only proposal and release the old security association before retrying.

```text
show system acceleration qat
show system acceleration qat statistics
show system acceleration qat device 0000:01:00.0 detail
show system acceleration qat device 0000:01:00.0 statistics
```

Statistics count firmware requests and responses across the whole device. Compare counters before and after sending traffic. A dash means the driver has no readable firmware counters for that device.

## Certificate authentication

Place the local PEM certificate, its unencrypted private key and the trusted CA certificate under `/config/auth/ipsec/`. Restrict the directory and private key to root. Configure the identities from the certificates. For the example above, use the following three settings in place of the shared secret.

```text
set vpn ipsec peer EAST authentication certificate local-certificate west.pem
set vpn ipsec peer EAST authentication certificate private-key west-key.pem
set vpn ipsec peer EAST authentication certificate trusted-ca site-ca.pem
```

## Operations

```text
show vpn ipsec peers EAST
show vpn ipsec ike-sa peer EAST
show vpn ipsec child-sa peer EAST
show vpn ipsec policies interface ipsec10
rekey vpn ipsec peer EAST child LAN
reset vpn ipsec peer EAST
restart vpn ipsec
```

`child-sa` shows negotiated transforms and directional traffic counters. `policies` shows the kernel policies, including traps installed before the peer is online. Rekey requests fresh keys for a peer or child. Reset terminates its active SA. Subsequent negotiation follows the configured startup policy and peer behavior. Restart interrupts all active IPsec peers and reloads the committed configuration.
