# Containers

For implementation and testing, see the [developer guide](../dev/containers.md).

nVyR manages rootful Podman containers and Netavark bridge, host-bridge, macvlan and ipvlan networks. Net-admins
and administrators can configure them and download images. Netavark manages
workload interfaces and the bridges it creates. Bridges configured under
`interfaces bridge` stay under nVyR's control when workloads attach to them.
The image ships Podman 6.1.4, Netavark 2.1.0 and Aardvark DNS 2.1.0 together.

## Images and configuration

Download the image so Podman can start the container as soon as the configuration is installed.

```text
add container image docker.io/library/busybox:1.37

configure

set container network SERVICES subnet 172.20.0.0/24 gateway 172.20.0.1
set container network SERVICES subnet fd00:20::/64 gateway fd00:20::1

set container name TEST image docker.io/library/busybox:1.37 command sleep argument infinity
set container name TEST network SERVICES address 172.20.0.10
set container name TEST network SERVICES address fd00:20::10
set container name TEST network SERVICES alias example

set container name TEST environment TZ value America/New_York

set container name TEST volume DATA source TEST/data
set container name TEST volume DATA destination /data

commit
save
```

Image names may omit the registry and tag, for example `add container image
l0crian/segman`. Podman supplies `latest` when the tag is omitted. Short names use
Docker Hub by default. Configure an ordered search list with unique priorities:

```text
set container registry quay.io priority 10
set container registry docker.io priority 20

commit
```

Explicit registry names continue to work. Podman's existing short-name aliases
take precedence over the search list. Lower priorities are searched first; pulls
do not prompt for a registry. Removing all registry entries restores Docker Hub.
This setting does not restart existing containers. Image completion suggests the
names and tags already installed in the router's rootful Podman store.
`container name` and `container network` are anchored. Nested attachments, volumes,
and published ports use separate commands for their settings, following the existing
nested-tag parser convention. `description` is available on networks and containers.

The optional `command` is one executable/command token passed after the image to
Podman; it replaces the image CMD and retains its ENTRYPOINT. `argument` is one
quoted string, split with shell-style quoting. Order and repeated arguments are
preserved. There is no host shell expansion: dollars, percent signs, and shell
operators remain literal arguments. A shell inside the container must be requested
explicitly if the application needs one.

`show containers` lists running and stopped containers, plus configured containers
that have not been created. It combines Podman state with service status so startup
failures remain visible.
In configuration mode, use `run show containers`.

Use `show containers networks name SERVICES` to see the source interface, driver
mode or access VLAN, address allocation method and any allocation ranges.
Each attachment shows the interface inside the workload and the host veth for
nVyR bridge attachments. The same interface names appear in
`show containers name APP detail` and `show containers pod WEB`. Container
detail also reports Podman health and the current service and health states
of its configured dependencies.

`show containers name APP routes` and `show containers pod WEB routes` read
IPv4 and IPv6 kernel routing tables in the running workload's network namespace.
Use the interface, next hop and metric to check competing defaults or a route
through a secondary network. The heading identifies a shared namespace provider.
These commands use the router's copy of iproute2, including for minimal images.

Interactive stdin and a terminal are enabled by default, so images such as Alpine
can keep their default shell running without a command override. Disable either
independently when an application needs closed stdin or separate stdout/stderr:

```text
set container name APP interactive disable
set container name APP tty disable
```

Deleting either `disable` leaf restores that default. Neither setting overrides the
image's command or prevents a process from exiting on its own. Use
`show containers name APP detail` and `show log containers name APP` to inspect
exit status and application output, including after a container exits.

## Choosing a network driver

- **Bridge** is the default. Use it for a private application network, for example
  a web frontend that reaches its database by a network DNS alias. Publish the
  frontend's port on a router address. Clients need only that address, and the
  upstream LAN needs no workload addresses. This is also the driver to use for
  assigning a managed container bridge to a network VRF.
- **Host-bridge** plugs a workload into an existing nVyR bridge as another
  Ethernet port. Use it when the workload belongs on the same LAN as physical
  or VXLAN bridge members. Clients reach its own IP, and a numbered bridge
  can communicate directly with the workload. An access VLAN lets the
  application use an ordinary untagged interface.
- **Macvlan** puts each workload directly on an existing Ethernet segment. Use it
  when a service should look like another host on the VLAN, particularly when
  the upstream DHCP server should lease or reserve its address by MAC. Allow
  multiple source MACs on the switch or hypervisor port. Clients reach the
  service at its own IP and port.
- **IPvlan L2** puts each workload on the upstream subnet while sharing the
  parent's MAC. Choose it when a switch port permits one MAC or when many
  workloads would consume too many switch MAC-table entries. Reserve addresses
  outside the LAN's DHCP pool for Podman to allocate. For direct communication
  between the router and a workload, a managed bridge is usually simpler:
  Linux isolates the parent interface from its direct macvlan and ipvlan L2 children.
- **IPvlan L3 or L3S** fits a routed deployment. Give workloads their own prefix
  and route that prefix to nVyR from upstream. Choose **L3S** when stateful
  firewall policy or connection accounting needs to track both directions.
  Choose **L3** when plain routed delivery is sufficient. Both modes use the
  parent namespace's routing table for egress and suppress workload broadcast
  and multicast.

Containers and pods use the same attachment settings. Attach the pod when its
members should share one IP. Host port publication requires a managed bridge
attachment. On a direct network, clients use the service's workload IP.

## Attaching to a host bridge

For a DHCP client on VLAN 95, configure the uplink as a tagged member and
the workload attachment as an access port. The DHCP server or relay must
already serve VLAN 95.

```text
set interfaces bridge br0 vlan-filtering
set interfaces bridge br0 member interface eth4 vlan 95
set container network SERVICES95 driver host-bridge source-interface br0
set container network SERVICES95 driver host-bridge access-vlan 95
set container network SERVICES95 ipam dhcp
set container name DNS network SERVICES95 interface-name lan0
```

On a plain bridge, omit `access-vlan`. On a filtering bridge, omitting it
leaves the workload port with the bridge's default PVID. A default PVID of
zero gives new ports no VLAN membership. An explicit access
VLAN admits only that VLAN on the workload port. Configure additional named
networks to attach workloads to different VLANs on the same bridge.

For local allocation, configure `subnet`, `gateway` and optionally
`allocation-range` on the network. A pod uses the same attachment syntax
under `container pod <name> network <network>`. DHCP uses upstream DNS.
With host-local addressing, use `disable-dns` on an unnumbered bridge or
when DNS is already provided on the LAN. Aardvark DNS needs a usable address
on the bridge itself.

The router bridge owns its addresses, VRF and uplinks. Netavark creates the
workload veth; removing that workload releases its port. The network supplies
no Podman NAT or port publishing.

## Macvlan networks

Attach a container directly to an upstream VLAN and request an IPv4 DHCP lease:

```text
set container network LAN20 driver macvlan source-interface eth1.20
set container network LAN20 ipam dhcp
set container name APP network LAN20 interface-name lan0
```

Commit allocates a locally administered unicast MAC for each macvlan attachment using bridge, private or VEPA mode.
Use `show container name APP network LAN20` to see it and `save` to keep it
across reboots and image upgrades. A DHCP server can use this MAC for a
hardware-address reservation. For an existing reservation, specify its MAC
before committing:

```text
set container pod SERVICES network LAN20 mac-address 02:00:00:00:20:01
```

Pod members share that attachment. Netavark supplies its own DHCP client ID,
which changes on recreation. For example, Kea's `match-client-id: false` on
the serving subnet lets the same MAC reclaim its lease after a recreation.
The DHCP server supplies the gateway.
For locally managed IPv4 or IPv6 addresses, use `ipam host-local` and configure
the upstream subnet, gateway and an allocation range reserved for these workloads.

```text
set container network LAN95 driver macvlan source-interface eth1.95
set container network LAN95 driver macvlan mode bridge
set container network LAN95 ipam host-local
set container network LAN95 subnet 10.0.95.0/24 gateway 10.0.95.1
set container network LAN95 subnet 10.0.95.0/24 allocation-range 10.0.95.224-10.0.95.239
set container name APP network LAN95 interface-name lan1
```

Macvlan mode defaults to `bridge`, which lets siblings on the same parent
communicate directly. Use `private` to isolate siblings, `vepa` to pass
sibling traffic through an external switch with reflective relay, or `passthru`
to dedicate a parent to one endpoint using the parent's MAC. Linux isolates the host parent from its
macvlan children. Other hosts on the VLAN can reach services at the workload
address. The upstream port must accept each workload's MAC. Omitting the
network driver selects the existing managed bridge.

## IPvlan networks

To run a DNS server directly on VLAN 95 behind a single-MAC switch port,
reserve `10.0.95.224` through `10.0.95.239` outside upstream DHCP. Give
the service the first address and let Podman allocate the rest automatically.

```text
set container network LAN95 driver ipvlan source-interface eth4.95
set container network LAN95 subnet 10.0.95.0/24 gateway 10.0.95.1
set container network LAN95 subnet 10.0.95.0/24 allocation-range 10.0.95.225-10.0.95.239
set container name DNS network LAN95 address 10.0.95.224
```

Netavark defaults to `l2`. IPvlan uses host-local allocation for IPv4 and
IPv6. Each attachment inherits the parent's MAC. Choose macvlan if you need
per-workload MACs or upstream DHCP.

For a routed pod, suppose nVyR reaches the upstream router through `eth4.102`
at `10.0.102.15`. Configure the upstream router with a route for
`192.0.2.0/24` via `10.0.102.15`. Then attach the pod on nVyR:

```text
set container network ROUTED driver ipvlan source-interface eth4.102
set container network ROUTED driver ipvlan mode l3s
set container network ROUTED subnet 192.0.2.0/24
set container pod SERVICES network ROUTED address 192.0.2.20
set container pod SERVICES network ROUTED interface-name lan0
```

The upstream route uses nVyR's **transit address**. Inside the pod, Netavark
installs the workload default route via `192.0.2.1`. IPvlan hands egress to
the parent namespace for routing, so this example requires no gateway with
that address on VLAN 102. For dual stack, add the IPv6 workload prefix to
`ROUTED` and route that prefix toward nVyR upstream as well.

Linux uses one IPvlan mode per parent. Active attachments sharing a parent must agree
on the mode. Use separate lower interfaces, such as `eth4.95` and `eth4.102`,
to mix modes or run macvlan and ipvlan side by side.
For packet-path details, see the [Linux IPvlan driver guide](https://docs.kernel.org/networking/ipvlan.html).

## Networks and published ports

Omit attachment `address` values for automatic allocation. One static IPv4 and one
static IPv6 address can be selected per attachment. Multiple named networks and
DNS aliases are supported on bridges. Managed bridge subnets must be disjoint.
Direct networks on separate parent interfaces can reuse a prefix.

Use `allocation-range` on a subnet to limit automatic addresses for containers
and pods. Each subnet accepts one CIDR prefix or one inclusive `start-end`
range. Omit it on any subnet to keep Podman's normal allocation for that subnet.

```text
set container network SERVICES subnet 172.30.0.0/24 allocation-range 172.30.0.80-172.30.0.95
set container network SERVICES subnet fd00:30::/64 allocation-range fd00:30::80/124
set container name WEB network SERVICES address 172.30.0.10
```

WEB can use the static address `172.30.0.10` outside the automatic pool while
remaining on the same subnet.

Podman container and network names match the configured names without an `nvyr-`
prefix: use `podman inspect TEST` or `podman network inspect SERVICES`. Ownership
is checked using the `nvyr.managed` label; existing unmanaged objects are rejected.

This development change does not migrate earlier `nvyr-` names. Remove the old
container/network configuration and commit using the previous build before updating,
then recreate it with the new naming and attachment IDs. Persistent volume data is
retained when those objects are removed.

Netavark creates each bridge as `pn-<network>` and each host-side veth as
`pc-<container>-<id>`. Attachment `id` defaults directly to `0`, accepts `0` through
`9`, and must be unique among bridge attachments in a container. A second bridge attachment needs another ID:

```text
set container name WEB network SERVICES id 0
set container name WEB network PRIVATE id 1
```

These create `pc-WEB-0` and `pc-WEB-1`, attached to `pn-SERVICES` and `pn-PRIVATE`.
To give the application stable names inside its network namespace, set
`interface-name` on each attachment you want to name:

```text
set container name WEB network SERVICES interface-name wan0
set container name WEB network PRIVATE interface-name lan0
```

Podman assigns the inside name when this setting is omitted. Each explicit name
must be unique within the container or pod. For a shared pod namespace, set
`container pod <pod> network <network> interface-name <name>` once on the pod.

Removing an attachment does not renumber the others. Container names allow at most
10 ASCII characters and network names at most 12, so all generated interface names
fit Linux's 15-byte limit. Names start with a letter or digit and may also contain
underscores and hyphens. Podman's network-mode names (`bridge`, `host`, `none`,
`private`, `slirp4netns`, `pasta`, and `default`) are reserved. Network and container
descriptions remain configuration metadata; nVyR does not set Linux interface
descriptions because Netavark does not expose that option.

A network named `WEB-0` creates bridge `pn-WEB-0`. Container `WEB` attachment
0 uses host veth `pc-WEB-0`. Pods use the same `pc-` prefix. On a
`host-bridge` network only the veth gets a generated name. MACVLAN and IPvlan
attachments use their configured parent.

The 0.6.0 installer migrates exact saved references to known Podman host
interfaces when you retain your configuration. The 0.5.0 installer copies
those references as saved. In that case the new image migrates them on its
first boot. Booting the previous image restores its own names and configuration.

Review wildcard selectors such as `pd-*` before upgrading. The 0.6.0
installer identifies the configuration path that needs attention. On 0.5.0,
review it before installing because that installer cannot flag it. Use
`pn-*` for managed bridges, `pc-*` for host veths, or both where the policy
needs both. Commit and save your changes. Check external scripts, monitoring
and imported lists for old names as well.

```text
set container network PRIVATE subnet 172.21.0.0/24
set container network PRIVATE internal
set container network PRIVATE disable-dns

set container name WEB network SERVICES

set container name WEB port HTTP protocol tcp
set container name WEB port HTTP source-address 10.0.1.1
set container name WEB port HTTP source-port 8080
set container name WEB port HTTP destination-port 80
```

`internal` prevents external routing; `disable-dns` disables Netavark's DNS service
for that network. Published ports support TCP, UDP, and SCTP. Omitting source-address
publishes on all host IPv4 addresses. For an IPv6 publication, specify the router's
IPv6 address and attach the workload to an IPv6 network. Configure shared ports
on the pod when the container belongs to one.

```text
set container pod WEB port HTTPS protocol tcp
set container pod WEB port HTTPS source-address 2001:db8:10::1
set container pod WEB port HTTPS source-port 443
set container pod WEB port HTTPS destination-port 8443
```

Attachments must reference a configured network;
a referenced network cannot be deleted.

Separate bridges are isolated by default. Containers on the same bridge can
communicate; direct traffic between different bridges is blocked by Netavark.
To permit routing between two container networks, explicitly disable isolation
on both networks:

```text
set container network SERVICES isolation disable
set container network PRIVATE isolation disable
```

Deleting `isolation disable` restores the default. This is independent of
`internal`: disabling isolation does not enable external routing on an internal
network. nVyR firewall rules still apply, and Netavark 2.1 permits access through
explicitly published host ports even when bridges are isolated. Changing the
option recreates the affected network and its attached containers during commit.

Host networking is explicitly selected:

```text
set container name DNS allow-host-networking
```

It cannot be combined with network attachments or published ports. A container with
neither an attachment nor host networking gets `network=none`, not a default bridge.

Netavark uses its own nftables table. nVyR's firewall continues to control traffic:
Netavark accepting or publishing traffic does not override a drop in nVyR's chains.
Configure the applicable input/output/forward policy, including translated addresses
where relevant. Host-networked applications share the router's sockets and ports.

### Share another container's network

Use `network-container` when an application needs the network stack of another
managed container. For example, a downloader can use the routes established by
a VPN client. With both workload images and the VPN client's settings configured:

```text
set container name vpnclient network SERVICES
set container name downloader network-container vpnclient
```

Both workloads share interfaces, routes, listening ports and loopback. Configure
network attachments and published ports on the provider. The application keeps
its own process, filesystem and capabilities. Only the VPN client needs the
device and capabilities required by its VPN software.

If the provider belongs to a pod, join that pod with `pod <name>` to share
its network. Podman requires both containers to belong to the same pod in that case.

Restarting or recreating the provider recreates its enabled dependents in the
replacement namespace. Restarting a child leaves its provider and siblings
running. Committing `disable` on the provider stops its dependents; removing
it starts those that are enabled. To block ordinary WAN traffic while the VPN
connects or reconnects, configure the VPN client's kill switch. A running
provider container can have a disconnected tunnel.

### Container dependencies and readiness

Use `depends-on <container>` to configure a systemd relationship with another
managed container. Combine leaves on the same line. For example, these settings
start PostgreSQL with the API and wait until PostgreSQL accepts connections.
The health command runs inside the database container.

```text
set container name postgres health-check command 'pg_isready -q' interval 5s timeout 2s retries 3 start-period 10s
set container name postgres notify healthy startup-timeout 2m
set container name api depends-on postgres required start-after
```

| Leaf | Effect on the configured container |
| --- | --- |
| `start-after` / `start-before` | Order the two services when both have startup jobs. Either can still be started independently. |
| `required` | Pull in the named service. Pair with `start-after` to gate startup on its success. |
| `wanted` | Request startup of the named service and allow it to fail independently. |
| `requisite` | Fail startup if the named service is inactive. Pair with `start-after` when both start at boot. |
| `conflicts` | Starting either stops the other. To select which one starts at boot, disable the other. |
| `binds-to` | Bind this service to the named service's lifetime, including unexpected exits. |
| `part-of` | Follow stop and restart jobs for the named service. |
| `upholds` | Keep the named service running while this service is active. |
| `stop-with` | Propagate stop jobs from the named service to this service. |

An image-provided health check works with `notify healthy` on its own. Use
`health-check` to supply a probe or override individual timings. Podman rejects
`notify healthy` if the image and configuration both lack a probe. A successful
probe releases services waiting on startup. Later health changes follow Podman's
normal health-check behavior. To wait for a VPN before starting a namespace
consumer, enable `notify healthy` on the VPN container and use a probe that checks
the tunnel. The `network-container` setting already supplies the startup order.

The startup timeout defaults to 60 seconds. It covers the whole service startup,
including the wait for a successful probe. The health-check timeout applies to
one probe. Durations accept whole values in ms, s, m, h or d.

## Persistence and resource limits

Relative bind sources resolve beneath `/config/containers/`. Absolute sources can
select existing host files or directories elsewhere. Missing directories beneath
`/config/containers/` are created with mode 0700, including when specified by their
absolute path. If an external bind source is missing, nVyR warns and installs
the definition. Restore the source and run `restart container <name>`. If you
request an owner or mode, the source must exist so nVyR can apply it. During
apply, nVyR rejects symlinks in existing source paths. Use the actual path,
such as `/run/` for a `/var/run/` symlink.
Destinations are absolute file or directory paths and cannot overlap. Add
`read-only` to prohibit container writes. Image-declared anonymous volumes are
disabled; configure persistent directories explicitly.

```text
set container name DNS volume DATA source DNS/data
set container name DNS volume DATA destination /data

set container name DNS volume HOSTS source /etc/hosts
set container name DNS volume HOSTS destination /etc/hosts
set container name DNS volume HOSTS read-only
```

Only `/config/containers/` data participates in its existing image-upgrade transfer.
Mounting an external path does not add it to that transfer. If a host file is
replaced by rename, the running container retains the old file. Restart the
container to mount the current file at that path.

Set ownership and permissions explicitly when the image's services need them:

```text
set container name APP volume DATA owner user redis group redis
set container name APP volume DATA mode 0700

set container name APP volume DATA owner recursive
```

`owner user` and `owner group` accept image account names or numeric UID/GID values.
Names resolve from `/etc/passwd` and `/etc/group` in the selected image without
running its programs. Specify either or both; omitted ownership fields remain
unchanged. Numeric IDs do not require matching image accounts. These settings
change the host source, not the container process identity or host account databases.

`owner recursive` also changes ownership of existing directory contents, without
following symlinks. `mode` accepts three or four octal digits and affects only the
mounted file or top-level directory, never its children. Omitting these settings
preserves existing metadata. Removing them does not reset previous permissions.
Ownership and mode changes are persistent data preparation, including on read-only
mounts; they are not undone when a later container startup fails. Recursive ownership
can take time for large directories. Verify account names against the image you use;
the `redis` example requires that account in the image.

Deleting, disabling, or recreating a container preserves its persistent directories.
Podman keeps workload images in `/var/lib/containers/images` and writable
container layers and runtime records in `/var/lib/containers/storage` on each
installed image. It uses `fuse-overlayfs`
on both live and installed systems.

Starting with the new storage layout, `add system image` copies the workload
image directory directly, including local builds, tags and untagged images.
Podman can use that copy immediately without contacting a registry. Writable
container layers and Podman's runtime database stay with the original
installation. Let native Podman builds or image changes finish before starting
an upgrade. Disable database workloads before an upgrade
when their persistent volume data requires a consistent copy.

**Upgrading from 0.4.0.** Disable each workload, commit and save before running
`add system image`. After boot, pull or load its images, delete the disable
settings, commit and save. For a local-only image, use `podman save` before the
upgrade and `podman load` afterward. The old installer still copies
`/config/podman/storage`, but the new installation uses the new store. Keep
`/config/podman/managed.json` and your configured bind volumes.

Defaults are 512 MiB memory (no additional swap allowance), one CPU, 256 processes/
threads, and `on-failure` restart policy. Override with:

```text
set container name TEST memory 1g cpus 0.5 process-limit 512 restart-policy always
```

Memory accepts whole bytes or binary k/m/g suffixes, from 6 MiB through 1 TiB.
CPU limits accept 0.01–1024 CPUs; process-limit accepts 1–65536. Restart policies
are `no`, `on-failure`, and `always`. Containers retain the image's configured user;
capabilities use Podman's default set. nVyR does not force no-new-privileges;
it can be enabled explicitly. Arbitrary Podman arguments are not exposed.

## Additional container and network options

Netavark owns VRF attachment and MTU configuration for its bridges and endpoints:

```text
set vrf name BLUE table 210

set container network SERVICES vrf BLUE
set container network SERVICES mtu 1400
set container network SERVICES disable-dns
```

The VRF must exist in configuration; dependencies prevent deleting it while a
network references it. VRFs apply before containers. IPv6 networks require an MTU
of at least 1280. Network changes recreate affected networks and their containers.
VRF networks require network-level `disable-dns`: Aardvark DNS 2.1 cannot bind
their bridge addresses. Containers can still use explicit external name servers.

Use network routes when a workload's primary attachment supplies its default
route and a second attachment reaches specific client prefixes. For example,
these settings send replies to GUEST clients through the BLUE VRF:

```text
set container network GUEST vrf BLUE
set container network GUEST disable-dns
set container network GUEST subnet 172.30.0.0/24 gateway 172.30.0.1
set container network GUEST subnet fd00:30::/64 gateway fd00:30::1
set container network GUEST no-default-route
set container network GUEST route 10.30.0.0/16 next-hop 172.30.0.1
set container network GUEST route 2001:db8:30::/48 next-hop fd00:30::1 metric 50
```

Every container or pod joining GUEST receives these routes. The next hop must
be in a configured subnet on GUEST and match the destination's address family.
Omit `metric` to use Netavark's default. `no-default-route` suppresses automatic
IPv4 and IPv6 defaults through GUEST. Removing it restores Netavark's default
route behavior for that network.

To keep both default routes and prefer one network, set their distances:

```text
set container network PRIMARY default-route-distance 10
set container network BACKUP default-route-distance 200
```

Every container or pod attached to both networks prefers PRIMARY for IPv4 and
IPv6 default traffic. The distance is a Linux route metric inside the workload.
Omit it to use Netavark's default. Linux treats an explicit zero as metric 0 for
IPv4 and 1024 for IPv6. A network with `no-default-route` still supplies no
automatic default, regardless of its distance.

Container options are independent of the network-level `disable-dns` setting:

```text
set container name APP host-name app01
set container name APP name-server 1.1.1.1
set container name APP name-server 9.9.9.9

set container name APP capability net-admin
set container name APP capability net-raw
set container name APP device /dev/net/tun
set container name APP device /dev/net/tun permissions rw

set container name APP entrypoint "/usr/local/bin/start"
set container name APP environment-file APP/settings.env

set container name APP tmpfs /tmp size 64m
set container name APP tmpfs /tmp mode 1777
```

Use `set container name APP disable-dns` instead of `name-server` to leave the image's
`/etc/resolv.conf` untouched. This does not block DNS packets. Both DNS options
require a bridge attachment or host networking. When network DNS is enabled,
Aardvark can forward queries to the selected servers.

An omitted entrypoint preserves image metadata. `entrypoint ""` clears it. Quoted
entrypoint text is split into argv without a host shell; `command` and `argument`
remain the arguments following the entrypoint. Deleting the override restores the
image's entrypoint.

Environment files must already exist beneath `/config/containers/`. Only regular
files are accepted and symlinks are rejected in every path component. Generation
snapshots their contents before changing workloads; explicit `environment` values
override file values. Applying changes to a container rereads its file. An edit
to an independent container leaves that snapshot alone. If the file is missing
when the container is applied, nVyR warns and installs the definition with the
file still required. Restore the file and reapply the affected container (for
example, commit its `disable` setting, then delete that setting and commit).
Rollback restores the previous snapshot. Snapshots
are held in root-only runtime files. The persistent inventory retains only their
fingerprints.

Device sources must be character or block devices beneath `/dev`. Their destination
defaults to the same path; `destination` can select another `/dev` path. Permissions
default to `rwm` and can select read (`r`), write (`w`), and mknod (`m`).

Tmpfs data is disposable and defaults to Podman's mount capacity and permissions
when omitted. Size accepts bytes or binary k/m/g suffixes through 1 TiB. Mounts use
noexec, nosuid and nodev. Tmpfs, persistent volumes and device destinations cannot
overlap.

`set container name APP privileged` enables Podman's privileged mode, including
all capabilities and broad device access. It overrides configured
capability restrictions and ignores a configured `no-new-privileges` restriction. Net-admins can configure
this option, so they can grant a container host-root-equivalent access. Prefer
specific capabilities and devices when they satisfy the application.

Named `capability` values add to Podman's default capability set. nVyR does not
maintain a separate list of default capabilities.

Use `capability none` to drop Podman's default set and all other
capabilities. Named capabilities on the same container are then added explicitly:

```text
set container name APP capability none

set container name APP capability net-admin
```

With just the first command, the container has no capabilities. With both, it has
only `NET_ADMIN`. Deleting `capability none` restores Podman's default capability set
alongside any explicitly named capabilities. Privileged mode still grants all
capabilities and overrides these restrictions.

Use `no-new-privileges` to prevent programs from gaining privileges through setuid,
setgid or executable file capabilities. This can prevent `sudo` and similar helpers
inside an image from working; it does not remove capabilities already held by a process.

```text
set container name APP no-new-privileges

delete container name APP no-new-privileges
```

Deleting the option restores Podman's default behavior when the container is recreated
on commit. Privileged mode overrides this option.

## Pods

A pod groups containers that share networking, hostname and IPC namespaces. Its
members use the same IP addresses and can reach each other over `localhost`.
They share the same port space: two members cannot both listen on the same
address and port. Filesystems and resource limits remain separate; configure
volumes on each member when they need shared files.

Create ordinary container networks first. Networks need no special pod settings,
and a network can connect both pods and standalone containers.

```text
set container network SERVICES subnet 172.20.0.0/24 gateway 172.20.0.1

set container pod WEB description "Application and cache"
set container pod WEB host-name web
set container pod WEB network SERVICES address 172.20.0.10

set container pod WEB port HTTPS protocol tcp source-port 443 destination-port 443

set container name APP image example/web:latest
set container name APP pod WEB

set container name CACHE image redis:alpine
set container name CACHE pod WEB
```

Preload the images with `add container image` before committing. In this example,
APP reaches Redis at `127.0.0.1:6379`. The application images still need their own
appropriate settings and persistent storage.

`container pod <name>` is anchored. It supports `description`, `disable`,
`host-name`, `name-server`, `disable-dns`, `allow-host-networking`, `network`, and
`port`. Network attachments support the same `id`, `address`, and `alias` settings
as standalone containers. A pod can attach to VRF networks through the network's
existing `vrf` setting.

```text
set container network BACKEND subnet 172.21.0.0/24

set container pod WEB network SERVICES id 0
set container pod WEB network BACKEND id 1
set container pod WEB network BACKEND address 172.21.0.10 alias web-backend
```

These attachments create `pc-WEB-0` and `pc-WEB-1`. Attachment IDs default to `0`,
must be unique within the pod, and range from `0` to `9`. Pod names follow the
same ten-character limit as containers, and pod and container names must be
distinct. The container name `pod` is reserved for pod operational commands.
Quadlet also reserves `<pod>-infra` for its infrastructure container.
Existing bridge/veth name collision checks apply to pods too. Netavark creates
the shared connections; members do not each create another veth.

A member's `pod` setting conflicts with its own `network`, `port`,
`allow-host-networking`, `host-name`, `name-server`, and `disable-dns`. Set those
on the pod. Images, commands, environment, volumes, capabilities, devices, memory,
CPU allowances and restart policies stay on the individual containers. An
unattached pod has isolated networking; host networking must be explicit and
cannot be combined with attachments or published ports.

```text
set container pod WEB name-server 1.1.1.1

set container name APP memory 256m cpus 0.5
set container name CACHE memory 128m cpus 0.5
```

Changing a pod or one of its networks recreates the affected pod and its members.
Changing only one container recreates that member and preserves its siblings.
`set container pod WEB disable` stops the pod and every member; removing it starts
members that are not individually disabled. A referenced pod cannot be deleted
until its member references are removed. Failed commits restore the previous
pod and member configuration through the existing container rollback pipeline.

```text
show containers pods
show containers pod WEB
show containers name APP detail
show system services container name WEB

restart container pod WEB
```

The pod view shows shared addresses, published ports, and member states, including
failed services that never created a native container. Restart waits for the pod
and enabled member services to start. Pod namespaces remain alive when individual
members exit, allowing their configured restart policies to work independently.

## Connecting to a container

Network administrators can open `/bin/sh` in a running managed container, or run
a quoted shell command inside it:

```text
connect container TEST

connect container TEST send-command "hostname; ip address"
```

Exit the shell to return to the nVyR prompt. The image must contain `/bin/sh`.
Commands run as the container's configured user; they do not start a stopped
container or evaluate shell expressions on the router. Pod members use their
container names just like standalone containers.

## Updates and recovery

```text
update container image name docker.io/library/busybox:1.37
update container image container TEST
```

Both update forms and `add` pull the image into local Podman storage. The output
identifies a new download, a changed image (old and new IDs), or an up-to-date image.
The running container continues serving on its current image. Run
`restart container TEST` to recreate it from the updated local tag. Boot uses the
same configured reference. Neither operation needs to pull from the registry.
An explicit image digest in configuration continues to select that exact image.

To remove an image from local storage, use its name and tag or the image ID from
`show containers images`. IDs also work for untagged images.

```text
delete container image docker.io/library/busybox:1.37
delete container image 277de5039b89
```

Deletion checks image references in the running configuration, including disabled
containers. A refusal lists the containers using the reference. An unused alias
can be removed while another tag for the same image is configured. Podman's
normal, non-forced removal also protects images used by existing containers. Pulls perform no automatic
cleanup.

Configuration changes recreate affected containers. A network change stops its
consumers before recreating the network. Systemd applies the configured stop
dependencies. To start another service with a provider when the provider is
created again, configure `wanted` or `required` on the provider.

A successful commit installs the definitions and queues startup. A failed start
or health check leaves the configuration in place and independent workloads can
start. Use [container operations](container-operations.md) and
[container logs](logging.md#container-logs) to inspect failures.

If installing the configuration fails, rollback restores the previous definitions
and configured image references. An operation journal records affected names so
boot recovery can clean up an interrupted apply.

## Container user and group

`uid` and `gid` select the process identity **inside the workload container**.
Both default to `auto`: retain the image user and the selected user's primary
group. Numeric values range from 0 through 4294967294. These settings do not
allocate host users, change host account IDs or configure user-namespace mapping.
There is no reserved CLI-session UID/GID block.

```text
set container name APP uid 1000 gid 1000
```

Bind-mounted files still need permissions appropriate to the container's runtime
identity. Internal CLI sessions use a separate Podman store and do not appear in
`show containers`, image suggestions or workload inventory commands.

Attach credentials with `container name <name> secret <secret-name>`. See [Podman secrets](container-operations.md#podman-secrets) for environment variables, file mounts and rotation.

## Rootless containers and pods

Create a service account, then give its private Podman network and pod the same
owner. The example publishes TCP port 8080 on the router. Containers in the pod
inherit its account and network.

```text
set system service-account apps
set container network webnet service-account apps
set container network webnet subnet 10.88.42.0/24
set container pod webpod service-account apps
set container pod webpod network webnet
set container pod webpod port http protocol tcp
set container pod webpod port http source-port 8080
set container pod webpod port http destination-port 80
set container name web pod webpod
set container name web image docker.io/library/nginx:alpine
commit
run add container image docker.io/library/nginx:alpine service-account apps
run restart container web
```

For a standalone container, set `container name web service-account apps`.
Omit the account to use the system Podman store. A private bridge, namespace
provider and dependent containers must share one owner. Access to a router
bridge, physical macvlan/ipvlan uplink, or host VRF requires a rootful network.
The private bridge is inside the account's networking namespace. Remote clients
use the router's published port. When moving a service between accounts, an
existing TCP connection in `TIME_WAIT` can temporarily prevent Podman from
binding the same published port. In testing, the default restart policy brought
the service back within a minute.

Each account has its own images, secrets and private Linux group. Use
`show containers images service-account apps` or
`show containers secrets service-account apps` to inspect that store.
`add container secret api-key service-account apps` reads the value without
echo, and `set container name web secret api-key mount` attaches it.
The normal show, connect and restart commands select the owner from configuration.

Container UID 0 maps to the service account. Container UIDs 1 through 65536
map to that account's reserved block of 65536 host IDs. GIDs use the same
mapping. The existing container `uid` and `gid` options select the process
identity inside that namespace. Relative volume sources and environment files
for the account live under `/config/service-volumes/<account-uid>/`.
Absolute bind paths require ordinary host access for the mapped identity.

Saving and retaining the configuration across an image upgrade preserves the
account UID, subordinate IDs, volume ownership, and its private images and secrets.
