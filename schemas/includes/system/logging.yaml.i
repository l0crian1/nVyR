logging:
  kind: node
  anchor: true
  description: Log sources, remote collectors and local file rotation
  script:
    name: logging
    priority: 1
    watch-before:
    - system service-account * uid
    watch:
    - service-vrf name *
  children:

    level:
      kind: leaf_node
      description: Least severe system message retained (default info)
      choices:
        emerg: System unusable
        alert: Immediate action required
        crit: Critical conditions
        err: Errors
        warn: Warnings
        notice: Normal but significant events
        info: Informational messages
        debug: Debugging details
      validators:
        list: {values: 'emerg alert crit err warn notice info debug'}

    rotation:
      kind: node
      anchor: true
      description: Rotation shared by all local log files
      children:

        size:
          kind: leaf_node
          description: Rotate files at this size; checked each minute (default 25m)
          validators:
            regex: {pattern: '[1-9][0-9]{0,5}[kmg]'}
          hints:
            size: Size in k, m or g (powers of 1024)

        count:
          kind: leaf_node
          description: Number of rotated archives retained (default 10)
          hints:
            1-1000: Number of rotated archives retained (default 10)
          validators:
            integer-range: {minimum: 1, maximum: 1000}

    service:
      kind: tag_node
      anchor: true
      description: Override the global threshold for a service
      choices:
        system: General system services
        kernel: Linux kernel messages
        authentication: Login, authentication and privilege changes
        firewall-lists: Firewall list and CSV imports
        configd: Configuration daemon
        netlinkd: Interface management daemon
        bgp: FRRouting BGP daemon
        static: FRRouting static routing daemon
        zebra: FRRouting routing manager
        ospf: FRRouting OSPF daemon
        rip: FRRouting RIP daemon
        ripng: FRRouting RIPng daemon
        isis: FRRouting IS-IS daemon
        openfabric: FRRouting OpenFabric daemon
        dhcp-server: Kea DHCPv4 servers
        dhcpv6-server: Kea DHCPv6 servers
        ntp: Chrony time service
        lldp: LLDP discovery service
        dns-forwarding: Unbound DNS forwarding services
        ssh: Secure Shell service
      validators:
        list: {values: 'system kernel authentication configd netlinkd bgp static zebra ospf rip ripng isis openfabric dhcp-server dhcpv6-server ntp ssh dns-forwarding lldp firewall-lists'}
      children:

        level:
          kind: leaf_node
          description: Least severe message retained for this service
          choices:
            emerg: System unusable
            alert: Immediate action required
            crit: Critical conditions
            err: Errors
            warn: Warnings
            notice: Normal but significant events
            info: Informational messages
            debug: Debugging details
          validators:
            list: {values: 'emerg alert crit err warn notice info debug'}

    remote:
      kind: tag_node
      anchor: true
      description: Forward selected logs to a syslog collector
      validators:
        regex: {pattern: '[A-Za-z0-9][A-Za-z0-9_-]{0,62}'}
      hints:
        name: Collector name
      children:

        address:
          kind: leaf_node
          description: Collector address or DNS name
          validators:
            mode: OR
            inet-address: {}
            dns-name: {}
          hints:
            address: IPv4 address, IPv6 address or hostname

        transport:
          kind: leaf_node
          description: Syslog transport (default TCP)
          choices:
            udp: UDP datagrams
            tcp: TCP stream
            tls: TLS with server identity verification
          validators:
            list: {values: 'udp tcp tls'}

        port:
          kind: leaf_node
          description: Destination port (default 514 or 6514 for TLS)
          validators:
            integer-range: {minimum: 1, maximum: 65535}
          hints:
            1-65535: Syslog destination port

        source:
          kind: leaf_node
          multi: true
          description: Forward this source (default all enabled sources)
          choices:
            system: General system services
            kernel: Linux kernel messages
            authentication: Login, authentication and privilege changes
            firewall-lists: Firewall list and CSV imports
            configd: Configuration daemon
            netlinkd: Interface management daemon
            bgp: FRRouting BGP daemon
            static: FRRouting static routing daemon
            zebra: FRRouting routing manager
            ospf: FRRouting OSPF daemon
            rip: FRRouting RIP daemon
            ripng: FRRouting RIPng daemon
            isis: FRRouting IS-IS daemon
            openfabric: FRRouting OpenFabric daemon
            dhcp-server: Kea DHCPv4 servers
            dhcpv6-server: Kea DHCPv6 servers
            ntp: Chrony time service
            lldp: LLDP discovery service
            dns-forwarding: Unbound DNS forwarding services
            ssh: Secure Shell service
            firewall: Firewall and NAT packet logs
            conntrack: Connection tracking events
            container: Application output and container unit messages
            task: Scheduled task output
          validators:
            list: {values: 'system kernel authentication configd netlinkd bgp static zebra ospf rip ripng isis openfabric dhcp-server dhcpv6-server ntp ssh dns-forwarding lldp firewall-lists firewall conntrack container task'}

        tls:
          kind: node
          anchor: true
          description: TLS trust and server identity
          children:

            ca-certificate:
              kind: leaf_node
              description: PEM CA bundle (default system trust store)
              validators:
                regex: {pattern: '/[^\x00-\x1f]+'}
              hints:
                path: Absolute path to a CA certificate bundle

            server-name:
              kind: leaf_node
              description: Verify this DNS identity instead of the destination address
              validators:
                dns-name: {}
              hints:
                hostname: DNS name in the server certificate
