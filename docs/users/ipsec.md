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

The optional interface `vrf` places the inner tunnel routes in that VRF. By default the outer peer uses the default routing instance. For XFRM, `source-vrf` selects the routing table for encrypted packets and `source-interface` sets the Linux XFRM lower device. Choose one. Linux fixes the lower device at interface creation, so changing it requires deleting and committing the interface before recreating it. strongSwan does not add routes for the remote selectors.

For a floating IPv4 endpoint in the default underlay, configure a local route,
set the peer's `local-address` to that IP, and provide a return route on the far
end. Leave the floating IP unassigned. For example:

```text
set protocols local-route 192.0.2.6/32 interface lo
set vpn ipsec peer EAST local-address 192.0.2.6
```

Assigning the IP to a loopback or dummy interface makes IKE select that device
for its outbound packets. With the local route alone, IKE follows the route to
the peer. The cleartext XFRM interface can be in the default or a named VRF.

For example, `set interfaces ipsec ipsec10 source-vrf WAN` puts the ESP underlay in `WAN`. IKE uses separate UDP sockets. To allow unbound UDP listeners in the default VRF to receive from all VRFs, configure `set vrf bind-to-all udp`. The corresponding TCP setting is `set vrf bind-to-all tcp`. Both default to off. Selecting an underlay leaves those settings untouched.

**XFRM front-door VRF.** Use an IP on the underlay egress interface as the
peer's `local-address`. An unassigned floating IPv4 `/32` with only a local
route in the underlay VRF failed to negotiate. Assigning the `/32` directly to
the underlay VRF device allowed IKE and encrypted traffic with both a default
and a named overlay. nVyR has no configuration command to assign that address
to the VRF device.

## VTI and policy-based peers

To use a VTI, replace the XFRM interface in the example with these commands. The two keys are local XFRM policy marks. Use distinct marks for separate tunnels with overlapping selectors. The address family of the outer endpoints selects VTI or VTI6.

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
