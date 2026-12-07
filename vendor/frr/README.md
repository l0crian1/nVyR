# FRR package changes

`openssl-build.patch` adds the Debian build dependency on `libssl-dev` and selects FRR's supported `--with-crypto=openssl` backend. BFD keyed authentication needs SHA-1 support in both the keychain library and bfdd. The package builder checks the resolved feature in `config.h`.

On Debian, `libfrr` precedes `libcrypto` in ospfd's library lookup order. Both exported functions named `SHA256_Init`, `SHA256_Update` and `SHA256_Final` with different interfaces. OpenSSL called FRR's internal functions during HMAC-SHA-256 setup and OSPFv2 failed to form an authenticated adjacency. The build patch prefixes FRR's three internal symbols with `frr_sha256_`. FRR's cross-reference IDs still use the same algorithm.

## PBR blackhole configuration

`pbr-blackhole.patch` makes the 10.7.1 PBR configuration writer emit the accepted
`set nexthop blackhole` command for a discard next hop. Its operational display
still uses the native label `drop`. The forwarding test in `functionaltests/test_pbr.py`
removes the sequence, replays the writer's text, and checks the discard using marked traffic.

## BFD authentication

`bfd-authentication.patch` backports four FRRouting commits by Abdul Wasey to 10.7.1 under the upstream license.

- [Validate received sequence numbers and resynchronize after a peer restart](https://github.com/FRRouting/frr/commit/266eb3a6464a1785fd1c19d79df1dd208e83202a).
- [Keep an authenticated session down while its keychain has no usable key](https://github.com/FRRouting/frr/commit/53af2d0c4eb1dae65542fe7ce20f84f499538954).
- [Add the distinct SHA-1 keychain algorithm](https://github.com/FRRouting/frr/commit/9c8101df9fd53bce8cebafd39398fe21ccca203a).
- [Use the RFC 5880 keyed SHA-1 wire format](https://github.com/FRRouting/frr/commit/1f66aad7b3a699180f94a3b860fa74509df0f67d).

The backport adapts key selection to the 10.7.1 length checks and omits changes to IS-IS keychain functions introduced after 10.7.1. Recheck these commits when upgrading FRR. The BFD functional test covers wire authentication and key changes.

## FRR reload fixes

`reload-ordering.patch`, `keychain-reload.patch`, `ospf-reload.patch`, and
`rip-reload.patch` modify FRRouting's `tools/frr-reload.py` from tag
`frr-10.7.1`, licensed GPL-2.0-or-later. `COPYING` contains GPL version 2.

Upstream copyright: Copyright (C) 2014 Cumulus Networks, Inc.
nVyR changes: Copyright (c) 2026 L0crian and nVyR contributors.
The patch remains GPL-2.0-or-later and is excluded from the repository's MIT license.

Source: https://github.com/FRRouting/frr/blob/frr-10.7.1/tools/frr-reload.py

Original source SHA-256:
`f8263f841b13382ffd75e0478d2fc75d620df20d89ff217db8b1a4eb9efdb70c`

`reload-ordering.patch` changes BGP list deletion ordering in
`ignore_delete_re_add_lines()`. The upstream optimization moves deletions into
the bulk additions, after replacement commands. This breaks AS-path regex
replacement at an existing sequence and community-list standard/expanded type
changes. Our change keeps bulk execution but places BGP list removals first.
It covers AS-path, community, large-community and extended-community lists.

`build_tools/frr_packages.py` applies the patch while building FRR's Debian
packages with the `pkg.frr.lua` profile. The resulting `frr-pythontools` package
owns `/usr/lib/frr/frr-reload.py`, used by the shared FRR manager; nVyR no longer
ships a separate executable. The source archive is pinned in
`images/frr-sources.lock` and the patch participates in the package cache key.
Reevaluate and remove this patch when an upstream version fixes the ordering.
Regression coverage is in
`tests/test_frr_reload_ordering.py`, `tests/test_policy_live.py`, and the IPv4
and IPv6 AS-path exchange tests in `smoketests/test_bgp_policy.py`.

`keychain-reload.patch` fixes lifetime round-trip defects. The running
configuration pads single-digit days while the file loader collapses whitespace;
the patch normalizes lifetime whitespace in both representations. Removing or
replacing a lifetime emits `no accept-lifetime` or `no send-lifetime`, without
the positive command's time operands, as required by FRR's CLI grammar.
This also prevents unrelated protocol reloads from attempting to change existing
lifetimes. It also corrects `lib/keychain_cli.c`'s removal handlers to address
`./lifetime/accept-lifetime` and `./lifetime/send-lifetime` below the current key.
The original relative paths referred to nonexistent nodes and failed even when
the CLI command was syntactically correct.

Removing a key lifetime also needs to restore the in-memory send or accept window. FRR 10.7.1 used a no-op callback for each lifetime container's deletion. Removing an expired lifetime cleared the displayed configuration while the key remained expired until restart or an explicit new lifetime. The backport resets only the window owned by the removed container. The BFD functional test checks live withdrawal and recovery for both directions.

The native source is also GPL-2.0-or-later, copyright (C) 2000 Kunihiro Ishiguro:
https://github.com/FRRouting/frr/blob/frr-10.7.1/lib/keychain_cli.c

Regression coverage is in `tests/test_frr_reload_ordering.py` and
`tests/test_policy_live.py`. Remove this patch once these defects are fixed upstream.

`ospf-reload.patch` uses the native reset syntax for aggregation timers,
adjacency logging, and OSPFv3 graceful restart. It also removes static OSPFv3
neighbors after their dependent options: resetting a cost or poll interval after
deleting the neighbor otherwise recreates it. These changes affect deletion and
replacement, not the positive configuration grammar. Live coverage is in
`smoketests/test_ospf.py`; reevaluate this patch when upgrading FRR.

The same patch limits the opaque-extension configuration writer to the default
VRF, matching the native commands' scope. Otherwise the global Router Information
setting is written into every VRF process and cannot be replayed there.
`ospfd/ospf_opaque.c` is GPL-2.0-or-later, copyright (C) 2001 KDD R&D Laboratories,
Inc. Source: https://github.com/FRRouting/frr/blob/frr-10.7.1/ospfd/ospf_opaque.c

Area stub/NSSA state is also removed after dependent default-cost settings.

`rip-reload.patch` restores a removed per-interface passive exception to the
target RIP process's passive default. Simply reversing a negative exception
would make that interface passive even when the same reload removes
`passive-interface default`. Resets run after process-default changes, and
explicit replacement exceptions retain their normal handling. Native coverage
in `tests/test_rip_native.py` exercises both transitions and verifies configuration
readback. Reevaluate this patch when upgrading FRR.

`rip-vrf-routemap.patch` fixes the RIP and RIPng route-map creation/deletion
callbacks, which refresh only the default VRF in FRR 10.7.1. A named VRF can
retain an unresolved redistribution map after boot loads the reference before
the map itself; interface map references also miss those callbacks. The patch
refreshes the existing references across all VRFs, preserving native policy
evaluation. `tests/test_rip_native.py` creates, deletes and recreates maps after
both kinds of reference and checks actual route advertisement and withdrawal.
The same default-VRF restriction affects distribute-list updates for prefix
and access lists. Both daemons' list callbacks now also walk every VRF, with
the same deletion/recreation coverage. Interface policy references are cleared
when their RIP instance association changes: otherwise removing an instance,
deleting its policy and recreating it on the same interfaces can retain a
dangling pointer (observed as a RIPng crash in `prefix_list_apply_ext`). A
separate regression exercises this instance deletion/recreation sequence.
The patch also corrects RIPng's poisoned-reverse reset in `frr-reload.py`:
`no ipv6 ripng split-horizon poisoned-reverse` disables split horizon, while
removing the configured override should restore `ipv6 ripng split-horizon`.
Native removal and reload-command regressions cover the implicit default.

The patched native files are GPL-2.0-or-later:

- [`ripd/ripd.c`](https://github.com/FRRouting/frr/blob/frr-10.7.1/ripd/ripd.c),
  copyright (C) 1997–1999 Kunihiro Ishiguro and (C) 2005 6WIND.
- [`ripngd/ripngd.c`](https://github.com/FRRouting/frr/blob/frr-10.7.1/ripngd/ripngd.c),
  copyright (C) 1998–1999 Kunihiro Ishiguro.
- [`ripd/rip_interface.c`](https://github.com/FRRouting/frr/blob/frr-10.7.1/ripd/rip_interface.c)
  and [`ripngd/ripng_interface.c`](https://github.com/FRRouting/frr/blob/frr-10.7.1/ripngd/ripng_interface.c)
  contain the corresponding interface association hooks.

No upstream fix is claimed. Retest map creation and recreation in the default
and named VRFs before removing the patch on a future FRR upgrade.


`isis-reload.patch` restores the native always-padding default when an explicit
IS-IS hello-padding mode is removed. Its native handler changes let existing
table redistribution entries update their metric and route-map and remove the
protocol/level parent after its final table is deleted. Otherwise hidden state
survives readback and blocks a subsequent level change. The common apply-finish
callback now applies table attributes for both families without registering a
phantom table-zero entry; IPv6 table deletion also withdraws its registration.
The route-map callback refreshes redistribution references before re-evaluation,
covering maps created after their references and map deletion/recreation.

The native files are from tag `frr-10.7.1`, licensed GPL-2.0-or-later,
copyright (C) 2001, 2002 Sampo Saaristo / Tampere University of Technology,
and (C) 2018 Volta Networks / Emanuele Di Pascale:
[`isisd/isis_cli.c`](https://github.com/FRRouting/frr/blob/frr-10.7.1/isisd/isis_cli.c)
and [`isisd/isis_nb_config.c`](https://github.com/FRRouting/frr/blob/frr-10.7.1/isisd/isis_nb_config.c).
[`isisd/isis_routemap.c`](https://github.com/FRRouting/frr/blob/frr-10.7.1/isisd/isis_routemap.c)
is also GPL-2.0-or-later, copyright (C) 2013–2015 Christian Franke.
Native round-trip/removal tests are in `tests/test_isis_native.py`; reload reset
coverage is in `tests/test_frr_reload_ordering.py`. Reevaluate this patch on upgrade.

Circuit option resets also precede removal of the final IS-IS address-family
binding and process, so removal does not recreate an interface container missing
its mandatory area tag. The native runtime test verifies advertisement metrics,
route-map withdrawal, table removal and complete interface cleanup.

`bgp-addpath.patch` repairs AddPath receive-limit inheritance. The old handler
propagated the flag but left member limits at zero, producing invalid running
configuration. The patch updates existing/new members, preserves overrides,
restores inherited values, suppresses inherited writer lines, and sends dynamic
capability changes to actual neighbors. It does not change LU's intentionally
shared unicast AddPath transmit strategy. The Paths-Limit decoder and received
state refresh/reset also backport the relevant changes from upstream commits
`7729617471d870aa5d01207a990aa8df96268ac3` and
`dacf6806f52679152ad176ee44eebed6aba8499b` by Donatas Abraitis.
See `tests/test_bgp_lu_native.py` and
FRR-BGP-ADDPATH-001 in the upstream-issues document before removing the patch.

The patched files are [`bgpd/bgpd.c`](https://github.com/FRRouting/frr/blob/frr-10.7.1/bgpd/bgpd.c)
and [`bgpd/bgp_vty.c`](https://github.com/FRRouting/frr/blob/frr-10.7.1/bgpd/bgp_vty.c)
from tag `frr-10.7.1`, licensed GPL-2.0-or-later, copyright (C) 1996–2000
Kunihiro Ishiguro. No upstream acceptance of this patch is claimed.

It also modifies `bgpd/bgp_packet.c` (copyright 1999 Kunihiro Ishiguro and
2017 Cumulus Networks) and `bgpd/bgp_fsm.c`, under the same GPL-2.0-or-later
license; their original notices remain in the source.

`bgp-vpn-static.patch` backports upstream commit
`7e88a5338dcab9a89e6c9bd212234416e8191631`, preserving its attribution. It
finishes nested VPN static tables and clears their parent references when the
BGP instance is deleted. `bgp-vpn-revival.patch` reinitializes EVPN containers
freed during deletion of a default instance retained for its VPN RIB, and
restores EVPN ownership following upstream `ab390ba48bb9f8c5d7650fe066a58945d0a61d14`.
The container reinitialization is a local change, not claimed upstream.
`bgp-vpn-reload.patch` clears configured default-instance settings before
deletion, because the retained VPN object otherwise preserves them on revival.
It uses the existing reload diff and negation handling and removes the parent
last. The additional modified file, `tools/frr-reload.py`, retains its upstream
GPL-2.0-or-later license and copyright notices.

The patched files are `bgpd/bgp_route.c` and `bgpd/bgpd.c` from `frr-10.7.1`,
GPL-2.0-or-later. Original copyright notices remain in the source and the
upstream patch retains its author and sign-off. Native regressions in
`tests/test_bgp_vpn_native.py` cover both families and repeated deletion/revival
with unchanged and changed ASNs. Reevaluate these patches on an FRR upgrade.

`ldp-local-routes.patch` classifies Zebra's local host routes as connected
egress FECs. Otherwise LDP skips their interface-only nexthops, leaving no
binding for interface /32s and /128s advertised by an IGP. It uses the existing
connected-route allocation and withdrawal behavior, without changing OSPF.
The modified `ldpd/ldp_zebra.c` is from `frr-10.7.1`, GPL-2.0-or-later,
copyright (C) 2016 Open Source Routing. Its original notices are retained.
This is a local fix, not an upstream backport.
`tests/test_ldp_native.py` covers address addition/removal/readdition; the shared
OSPFv3 PE–P–PE functional scenario checks actual delivery to an interface /128.
Reevaluate on an FRR upgrade.

`zebra-static-nexthop.patch` keeps a static IPv6 MPLS next hop usable when an
OSPFv3 host route is more specific than its connected subnet. It searches
covering prefixes for the existing selected connected/local route; it does
not enable recursive static-label resolution. It also processes pending MPLS
notifications before deleting a RIB destination, so removing the last connected
address withdraws dependent labels. The modified `zebra/zebra_mpls.c` and
`zebra/zebra_rib.c` are GPL-2.0-or-later, copyright Cumulus Networks (2013) and
Kunihiro Ishiguro (1997, 1998, 1999, 2001), respectively. Original notices remain.
This is a local fix. The native static-MPLS regression verifies next-hop
shadowing, label edits, and connected-subnet withdrawal; the shared routed
scenario verifies IPv6 swap/pop and full-size two-label packet delivery.

`ldp-transport-preference.patch` removes dual-stack neighbor objects after the
existing session shutdown when the transport preference or Cisco interop mode
changes. A session-only reset retained the old transport family and addresses;
new hellos could therefore never select the requested family. Discovery
adjacencies remain available for normal neighbor recreation. Single-stack
neighbors and ordinary operational clears are unchanged.
The modified `ldpd/ldpe.c` is ISC-licensed, copyright Renato Westphal (2013,
2016), Claudio Jeker (2005), Esben Norby (2004, 2008), and Henning Brauer
(2003, 2004); original notices remain in the source. This is a local fix.
The shared routed tests switch IPv4/IPv6 preferences in both directions and
check established sessions and labeled delivery without restarting daemons.


`openfabric-reload.patch` uses fabricd's native reset syntax and removes circuit options before the final address-family binding. See [the reproduction](../../docs/dev/upstream-issues.md#frr-openfabric-reload-removal).
