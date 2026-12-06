container:
  kind: node
  description: Podman containers and Netavark networks
  script:
    name: container
    priority: 70
  children:

    registry:
      kind: tag_node
      anchor: true
      description: Ordered image search registries; Docker Hub when none are configured
      hints:
        registry: Registry hostname or IPv4 address, optionally followed by :port; for example docker.io
      validators:
        container-registry: {}
      children:

        priority:
          kind: leaf_node
          description: Search order, lowest first; must be unique
          hints:
            1-65535: Search order, lowest first; must be unique
          validators:
            integer-range: {minimum: 1, maximum: 65535}

    network:
      kind: tag_node
      anchor: true
      description: Named Netavark network
      dependency: container-network
      validators:
        container-network-name: {}
      hints:
        name: Network name (at most 12 characters)
      children:

        include_schema:
        - file: container/service-account.yaml.i

        description:
          kind: leaf_node
          description: Network description
          hints:
            text: Network description; quote spaces
          validators:
            text: {}

        driver:
          kind: node
          description: Network driver (bridge by default)
          children:
            bridge:
              kind: leaf_node
              description: Create a managed Linux bridge
              valueless: true

            host-bridge:
              kind: node
              description: Attach workload veths to a configured router bridge
              children:

                source-interface:
                  kind: leaf_node
                  description: Existing nVyR bridge
                  depends: interface
                  reapply-on-change:
                  - default-pvid
                  - vlan-filtering
                  validators:
                    regex: {pattern: 'br[0-9]+'}
                  suggestors:
                    config-path: {path: 'interfaces bridge'}
                  hints:
                    brN: Configured bridge interface

                access-vlan:
                  kind: leaf_node
                  description: Access VLAN for untagged workload traffic on a VLAN-filtering bridge
                  validators:
                    integer-range: {minimum: 1, maximum: 4094}
                  hints:
                    1-4094: Access VLAN ID

            macvlan:
              kind: node
              description: Attach workloads directly to a parent Ethernet interface
              children:
                source-interface:
                  kind: leaf_node
                  description: Parent Ethernet or VLAN interface
                  depends: interface
                  validators:
                    regex: {pattern: '[a-zA-Z][a-zA-Z0-9_.-]{0,14}'}
                  suggestors:
                    interfaces: {}
                  hints:
                    interface: Parent interface

                mode:
                  kind: leaf_node
                  description: Delivery between macvlan interfaces sharing a parent
                  choices:
                    bridge: Allow direct communication between siblings
                    private: Isolate siblings on the same parent
                    vepa: Forward sibling traffic through the upstream switch
                    passthru: Give a single endpoint exclusive use of the parent
                  validators:
                    list: {values: 'bridge private vepa passthru'}

            ipvlan:
              kind: node
              description: Attach workloads using the parent interface's MAC address
              children:

                source-interface:
                  kind: leaf_node
                  description: Parent Ethernet or VLAN interface
                  depends: interface
                  validators:
                    regex: {pattern: '[a-zA-Z][a-zA-Z0-9_.-]{0,14}'}
                  suggestors:
                    interfaces: {}
                  hints:
                    interface: Parent interface

                mode:
                  kind: leaf_node
                  description: IP delivery mode (l2 by default)
                  choices:
                    l2: Place workloads on the upstream subnet
                    l3: Route workload prefixes through the parent
                    l3s: Route workload prefixes with symmetric connection tracking
                  validators:
                    list: {values: 'l2 l3 l3s'}

        ipam:
          kind: leaf_node
          description: Address allocation method
          choices:
            host-local: Allocate addresses from configured network subnets
            dhcp: Obtain an IPv4 lease from the upstream DHCP server
          validators:
            list: {values: 'host-local dhcp'}

        internal:
          kind: leaf_node
          description: Isolate this network from external networks
          valueless: true

        isolation:
          kind: node
          description: Block direct traffic between separate container bridges by default
          children:

            disable:
              kind: leaf_node
              description: Allow inter-bridge routing when the other network also disables isolation
              valueless: true

        disable-dns:
          kind: leaf_node
          description: Disable container DNS on this network
          valueless: true

        no-default-route:
          kind: leaf_node
          description: Omit automatic default routes through this network for all attached workloads
          valueless: true

        default-route-distance:
          kind: leaf_node
          description: Linux route metric for automatic default routes through this network
          hints:
            0-4294967295: Lower metrics are preferred; Linux treats zero as 1024 for IPv6
          validators:
            integer-range: {minimum: 0, maximum: 4294967295}

        route:
          kind: tag_node
          anchor: true
          description: Install a static route in all workloads attached to this network
          hints:
            prefix: IPv4 or IPv6 destination prefix without host bits
          validators:
            ip-prefix: {}
          children:

            next-hop:
              kind: leaf_node
              description: Gateway for this route
              hints:
                address: Same-family IP address on one of this network's subnets
              validators:
                inet-address: {}

            metric:
              kind: leaf_node
              description: Route metric
              hints:
                0-4294967295: Route metric; lower values are preferred
              validators:
                integer-range: {minimum: 0, maximum: 4294967295}

        vrf:
          kind: leaf_node
          description: Attach the Netavark bridge to this configured VRF
          hints:
            name: Configured VRF name for the container bridge
          depends: vrf
          validators:
            regex: {pattern: '[a-zA-Z][a-zA-Z0-9_.-]{0,14}'}
          suggestors:
            config-path: {path: 'vrf name'}

        mtu:
          kind: leaf_node
          description: Bridge and container interface MTU
          hints:
            68-65535: Bridge and container interface MTU in bytes
          validators:
            integer-range: {minimum: 68, maximum: 65535}

        subnet:
          kind: tag_node
          description: IPv4 or IPv6 network prefix
          hints:
            prefix: IPv4 or IPv6 network prefix without host bits, at least four addresses; for example 10.0.1.0/24 or fd00:1::/64
          validators:
            container-subnet: {}
          children:

            gateway:
              kind: leaf_node
              description: Gateway address inside this subnet
              hints:
                address: IPv4 or IPv6 gateway address inside this subnet
              validators:
                inet-address: {}

            allocation-range:
              kind: leaf_node
              description: Pool for automatic address allocation within this subnet
              hints:
                prefix: IPv4 or IPv6 pool in CIDR notation
                start-end: Inclusive first and last addresses
              validators:
                mode: OR
                ip-prefix: {}
                ip-range: {}

    pod:
      kind: tag_node
      anchor: true
      description: Containers sharing networking, hostname and IPC namespaces
      dependency: container-pod
      hints:
        name: Pod name (at most 10 characters; distinct from container names)
      validators:
        regex: {pattern: '[a-zA-Z0-9][a-zA-Z0-9_-]{0,9}'}
      children:

        include_schema:
        - file: container/service-account.yaml.i
        - file: container/network-settings.yaml.i
          as: null

        description:
          kind: leaf_node
          description: Pod description
          hints:
            text: Pod description; quote spaces
          validators:
            text: {}

        disable:
          kind: leaf_node
          description: Stop the pod and all its member containers
          valueless: true

    name:
      kind: tag_node
      anchor: true
      dependency: container-name
      description: Managed container
      validators:
        container-name: {}
      hints:
        name: Container name (at most 10 characters)
      children:

        include_schema:
        - file: container/service-account.yaml.i
        - file: container/network-settings.yaml.i
          as: null

        pod:
          kind: leaf_node
          description: Join a configured pod and use its networking and hostname
          hints:
            name: Configured pod name
          depends: container-pod
          validators:
            regex: {pattern: '[a-zA-Z0-9][a-zA-Z0-9_-]{0,9}'}
          suggestors:
            config-path: {path: 'container pod'}

        description:
          kind: leaf_node
          description: Container description
          hints:
            text: Container description; quote spaces
          validators:
            text: {}

        depends-on:
          kind: tag_node
          anchor: true
          description: Service dependencies on another managed container
          depends: container-name
          validators:
            container-name: {}
          suggestors:
            config-path: {path: 'container name'}
          hints:
            name: Referenced container
          children:

            start-after:
              kind: leaf_node
              description: Start after this container when both are starting
              valueless: true

            start-before:
              kind: leaf_node
              description: Start before this container when both are starting
              valueless: true

            required:
              kind: leaf_node
              description: Start the named container as a required dependency
              valueless: true

            wanted:
              kind: leaf_node
              description: Try to start the named container as an optional dependency
              valueless: true

            requisite:
              kind: leaf_node
              description: Require the named container to be active without starting it
              valueless: true

            conflicts:
              kind: leaf_node
              description: Prevent the two containers from running together
              valueless: true

            binds-to:
              kind: leaf_node
              description: Bind the workload lifetime to the named container
              valueless: true

            part-of:
              kind: leaf_node
              description: Follow stop and restart requests for the named container
              valueless: true

            upholds:
              kind: leaf_node
              description: Keep the named container running while this container is active
              valueless: true

            stop-with:
              kind: leaf_node
              description: Follow stop requests for the named container
              valueless: true

        notify:
          kind: leaf_node
          description: When to report the container ready to systemd
          choices:
            healthy: Wait until the container passes its health check
          validators:
            list: {values: 'healthy'}

        health-check:
          kind: node
          anchor: true
          description: Override the image health check or its timings
          children:

            command:
              kind: leaf_node
              description: Shell command executed inside the container
              hints:
                command: A single quoted health check command
              validators:
                text: {}

            interval:
              kind: leaf_node
              description: Time between checks (zero disables automatic checks)
              hints:
                duration: Whole duration in ms, s, m, h or d
              validators:
                kernel-duration: {minimum: 0, maximum: 9223372036854, milliseconds: true}

            timeout:
              kind: leaf_node
              description: Maximum time for one check
              hints:
                duration: Whole duration in ms, s, m, h or d
              validators:
                kernel-duration: {minimum: 1, maximum: 9223372036854, milliseconds: true}

            retries:
              kind: leaf_node
              description: Consecutive failures before marking the container unhealthy
              hints:
                1-2147483647: Number of consecutive failed health checks
              validators:
                integer-range: {minimum: 1, maximum: 2147483647}

            start-period:
              kind: leaf_node
              description: Grace period for failures during startup
              hints:
                duration: Whole duration in ms, s, m, h or d
              validators:
                kernel-duration: {minimum: 0, maximum: 9223372036854, milliseconds: true}

        startup-timeout:
          kind: leaf_node
          description: Maximum time for the systemd service to start
          hints:
            duration: Whole duration in ms, s, m, h or d
          validators:
            kernel-duration: {minimum: 1, maximum: 9223372036854, milliseconds: true}
          default: {mode: direct, value: 60s}

        network-container:
          kind: leaf_node
          description: Share the network namespace of another managed container
          depends: container-name
          hints:
            name: Container providing the network namespace
          validators:
            container-name: {}
          suggestors:
            config-path: {path: 'container name'}

        image:
          kind: leaf_node
          description: Image name with optional registry, tag or digest; add it before commit
          hints:
            image: Image reference; for example alpine, alpine:latest or docker.io/library/alpine:latest
          validators:
            container-image: {}
          suggestors:
            container-images: {}

        capability:
          kind: leaf_node
          description: Add a Linux capability; none drops defaults before adding named capabilities
          choices:
            none: Drop all default capabilities; retain only explicitly named capabilities
          hints:
            capability: Linux capability name; for example net-admin or net-raw
          multi: true
          validators:
            container-capability: {}
          suggestors:
            container-capabilities: {}

        no-new-privileges:
          kind: leaf_node
          description: Prevent gaining privileges through setuid, setgid or file capabilities when executing programs
          valueless: true

        privileged:
          kind: leaf_node
          description: Grant privileged host access, including all capabilities and devices
          valueless: true

        environment-file:
          kind: leaf_node
          description: Environment file relative to /config/containers; explicit environment values override it
          hints:
            path: File relative to /config/containers; for example alpine/environment
          validators:
            container-source: {}

        entrypoint:
          kind: leaf_node
          description: Override image entrypoint; quoted argv, or an empty string to clear
          hints:
            command: Entrypoint and arguments as one quoted string; use "" to clear the image entrypoint
          validators:
            container-entrypoint: {}

        device:
          kind: tag_node
          anchor: true
          description: Host character or block device exposed to the container
          hints:
            /dev/path: Host device path; for example /dev/net/tun
          validators:
            container-device: {}
          children:

            destination:
              kind: leaf_node
              description: Device path inside container; defaults to the source path
              hints:
                /dev/path: Device path inside the container; for example /dev/net/tun
              validators:
                container-device: {}

            permissions:
              kind: leaf_node
              description: Device read, write and mknod permissions
              choices:
                r: Read the device
                w: Write the device
                m: Create device nodes
                rw: Read and write the device
                rm: Read and create device nodes
                wm: Write and create device nodes
                rwm: Read, write and create device nodes
              validators:
                list: {values: 'r w m rw rm wm rwm'}
              default: {mode: direct, value: rwm}

        tmpfs:
          kind: tag_node
          anchor: true
          description: Temporary in-memory filesystem at this container path
          hints:
            /path: Absolute mount directory inside the container; for example /run/cache
          validators:
            container-destination: {}
          children:

            size:
              kind: leaf_node
              description: Maximum bytes, with optional k, m or g binary suffix
              hints:
                size: Positive byte count up to 1 TiB; optional binary k, m or g suffix, for example 64m
              validators:
                container-tmpfs-size: {}

            mode:
              kind: leaf_node
              description: Octal filesystem permissions, for example 1777
              hints:
                octal-mode: Three or four octal digits; for example 755 or 1777
              validators:
                regex: {pattern: '[0-7]{3,4}'}

        disable:
          kind: leaf_node
          description: Stop the container without deleting its configuration or persistent data
          valueless: true

        command:
          kind: leaf_node
          description: Executable passed to the image entrypoint in place of its default command
          hints:
            executable: Executable replacing the image command; for example /bin/sh
          validators:
            text: {}

        argument:
          kind: leaf_node
          description: Quoted argument string, shell-style quoting without shell execution
          hints:
            arguments: Arguments as one quoted string; for example "-c 'sleep infinity'"
          validators:
            container-arguments: {}

        interactive:
          kind: node
          description: Keep container stdin open by default
          children:

            disable:
              kind: leaf_node
              description: Stop keeping container stdin open
              valueless: true

        tty:
          kind: node
          description: Allocate a container terminal by default
          children:

            disable:
              kind: leaf_node
              description: Disable the terminal and preserve separate stdout and stderr
              valueless: true

        secret:
          kind: tag_node
          anchor: true
          description: Attach a named Podman secret to this container
          validators:
            container-secret-name: {}
          suggestors:
            container-secrets: {}
          hints:
            name: Podman secret name
          children:

            env:
              kind: leaf_node
              description: Expose the secret as this environment variable
              validators:
                regex: {pattern: '[a-zA-Z_][a-zA-Z0-9_]*'}
              hints:
                variable: Environment variable name

            mount:
              kind: node
              description: Mount a secret file (default /run/secrets/<name>)
              children:

                target:
                  kind: leaf_node
                  description: Absolute file path inside the container
                  validators:
                    container-destination: {}
                  hints:
                    /path: Absolute file path

                uid:
                  kind: leaf_node
                  description: File owner inside the container (default 0)
                  validators:
                    integer-range: {minimum: 0, maximum: 4294967294}
                  hints:
                    uid: Numeric user ID

                gid:
                  kind: leaf_node
                  description: File group inside the container (default 0)
                  validators:
                    integer-range: {minimum: 0, maximum: 4294967294}
                  hints:
                    gid: Numeric group ID

                mode:
                  kind: leaf_node
                  description: File permission bits (default 0444)
                  validators:
                    regex: {pattern: '0?[0-7]{3}'}
                  hints:
                    mode: Octal permissions such as 0400 or 0440

        environment:
          kind: tag_node
          description: Environment variable
          hints:
            variable: Environment variable name; for example TZ or APP_PORT
          validators:
            regex: {pattern: '[a-zA-Z_][a-zA-Z0-9_]*'}
          children:

            value:
              kind: leaf_node
              description: Environment variable value
              hints:
                text: Environment variable value; quote spaces
              validators:
                text: {}

        restart-policy:
          kind: leaf_node
          description: Systemd container restart policy
          choices:
            'no': Do not automatically restart
            on-failure: Restart after a failed exit
            always: Restart after any exit
          validators:
            list: {values: 'no on-failure always'}
          default: {mode: direct, value: on-failure}

        uid:
          kind: leaf_node
          description: User ID inside the container; auto preserves the image user
          hints:
            auto: Use the user configured by the image
            0-4294967294: Numeric user ID inside the container
          validators:
            mode: OR
            list: {values: auto}
            integer-range: {minimum: 0, maximum: 4294967294}
          default: {mode: direct, value: auto}

        gid:
          kind: leaf_node
          description: Group ID inside the container; auto preserves the selected user's group
          hints:
            auto: Use the selected user's primary group
            0-4294967294: Numeric group ID inside the container
          validators:
            mode: OR
            list: {values: auto}
            integer-range: {minimum: 0, maximum: 4294967294}
          default: {mode: direct, value: auto}

        memory:
          kind: leaf_node
          description: Memory limit in bytes, with optional k, m or g binary suffix
          hints:
            size: Memory from 6 MiB to 1 TiB; optional binary k, m or g suffix, for example 512m
          validators:
            container-memory: {}
          default: {mode: direct, value: 512m}

        cpus:
          kind: leaf_node
          description: CPU allowance, including fractional CPUs
          hints:
            cpus: CPU allowance from 0.01 to 1024, with up to two decimal places; for example 0.5
          validators:
            container-cpus: {}
          default: {mode: direct, value: '1'}

        process-limit:
          kind: leaf_node
          description: Maximum processes and threads in the container
          hints:
            1-65536: Maximum processes and threads in the container
          validators:
            integer-range: {minimum: 1, maximum: 65536}
          default: {mode: direct, value: '256'}

        volume:
          kind: tag_node
          description: Host file or directory bind mount
          hints:
            name: Name identifying this bind mount, up to 48 characters; for example DATA
          validators:
            regex: {pattern: '[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}'}
          children:

            source:
              kind: leaf_node
              description: Absolute host path or relative path below /config/containers
              hints:
                path: Host file or directory; for example /etc/hosts or alpine/data
              validators:
                container-volume-source: {}

            destination:
              kind: leaf_node
              description: Absolute file or directory path inside the container
              hints:
                /path: Absolute mount destination; for example /etc/hosts or /var/lib/app
              validators:
                container-destination: {}

            read-only:
              kind: leaf_node
              description: Mount without write access
              valueless: true

            mode:
              kind: leaf_node
              description: Octal permissions on the source file or top-level directory only
              hints:
                octal: Three or four octal digits; for example 0700 or 0750
              validators:
                regex: {pattern: '[0-7]{3,4}'}

            owner:
              kind: node
              description: Ownership of the persistent host source, using image accounts or numeric IDs
              anchor: true
              children:

                user:
                  kind: leaf_node
                  description: Source owner; resolve names in the container image
                  hints:
                    user: Image user name or numeric UID; for example redis or 1000
                  validators:
                    container-volume-owner: {}

                group:
                  kind: leaf_node
                  description: Source group; resolve names in the container image
                  hints:
                    group: Image group name or numeric GID; for example redis or 1000
                  validators:
                    container-volume-owner: {}

                recursive:
                  kind: leaf_node
                  description: Apply configured ownership to directory contents without following symlinks
                  valueless: true
