# Container operations

For implementation and testing, see the [developer guide](../dev/container-operations.md).

Inspect running, stopped and failed containers, their networks and images. These
commands complement [container configuration](containers.md).

## Commands

```text
show containers
show containers name DNS
show containers name DNS detail

show containers statistics
show containers statistics name DNS
show containers statistics name DNS follow

show containers networks
show containers networks name LAN

show containers images

restart container DNS
```

## Podman secrets

Create a secret in operational mode. The prompt hides input and stores the text exactly as entered, without adding a newline.

```text
add container secret DNS_API
```

Attach it in configuration mode. Each container chooses how it receives the value. These examples give one container an environment variable and a second container a read-only file.

```text
set container name UPDATER secret DNS_API env DNS_API_KEY
set container name MONITOR secret DNS_API mount
```

The default file is `/run/secrets/DNS_API`, owned by UID and GID 0 with mode 0444. Set `mount target`, `uid`, `gid` or `mode` to customize it. A pod member uses the same per-container commands. Other members have to reference the secret independently.

For a multiline or binary secret, import a file by absolute path. The operator must have permission to read it. File imports preserve all bytes, including a trailing newline. Podman accepts 1 through 511999 bytes. An environment attachment needs a value suitable for a process environment. Use a mount for binary data.

```text
add container secret CLIENT_CERT from-file /home/operator/client.pem
show containers secrets
update container secret DNS_API
restart container UPDATER
restart container MONITOR
```

Restart each consumer to rotate a mounted secret or the environment of its running application. A newly launched `podman exec` process can already receive the updated environment variable while the main process still has the old value. Remove all configured references, including disabled containers, before running `delete container secret DNS_API`. A missing secret produces a commit warning. Create it and restart the affected container.

Podman's file driver stores values in a root-protected, unencrypted store. The consuming process can read its own secret. nVyR configuration, revisions and Quadlets contain only the reference and attachment options. An image installation that retains configuration copies the secret store into the new image. Factory defaults omit it. Booting the previous image restores that image's copy, including any older values it held.

## Container status and detail

`show containers` combines running configuration from configd, Podman inventory and
systemd service state. It includes exited containers and configured containers
that have not been created, including startup failures. Unmanaged Podman
containers are also visible and identified as unmanaged. Pending candidate
configuration does not appear in this operational view.

The default and name-filtered views are tables. `detail` adds the command,
timestamps, exit status, image ID, restart count, network addresses, mounts and
resource limits. Environment values and arbitrary inspection metadata are not
included. Managed restart counts come from systemd's automatic-restart counter;
unmanaged counts come from Podman. They are not a lifetime history of manual
restart operations.

## Networks and images

Network inventory includes the native bridge, VRF, subnets, gateways and attached
containers. A named network also shows its container addresses. Missing
configured networks remain visible. Image inventory correlates current container
image IDs, rather than assuming a moving image tag identifies the running image.

## Resource usage

Statistics take a single snapshot unless `follow` is selected. Follow refreshes
until Ctrl+C. A concurrent image or configuration operation causes a clear
retry message rather than an indefinite display wait.

## Managed restart

`restart container` requires net-admin or administrator. It restarts the
generated systemd service, allowing a failed startup to be retried even when no
native container exists. It recreates the workload from the current local image matching
the configured reference. Disabled containers, unmanaged objects, missing
generated units and interrupted container transactions cannot be restarted this
way. Startup failures are reported without a success message.
