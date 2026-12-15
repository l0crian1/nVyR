firewall:
  kind: node
  description: Installed firewall rules, groups, and flowtables
  command: ['firewall.nvyr.op', 'show']
  children: # firewall

    port-mirroring:
      kind: node
      description: Mirror rules, interface bindings and packet counters
      command: ['port_mirroring.nvyr.op', 'show']
      children:

        interface:
          kind: tag_node
          description: Source interface
          validators:
            static-interface: {}
          hints:
            name: Source interface
          suggestors:
            config-path: {path: firewall port-mirroring interface}
          command: ['port_mirroring.nvyr.op', 'show', '--interface', '@5']
          children:

            ingress:
              kind: node
              description: Ingress rules
              command: ['port_mirroring.nvyr.op', 'show', '--interface', '@5', '--direction', 'ingress']

            egress:
              kind: node
              description: Egress rules
              command: ['port_mirroring.nvyr.op', 'show', '--interface', '@5', '--direction', 'egress']

    service-vrf:
      kind: tag_node
      description: Installed firewall policy and counters in a service namespace
      validators:
        regex: {pattern: '(?!default$)[a-zA-Z][a-zA-Z0-9_.-]{0,14}'}
      suggestors:
        config-path: {path: 'service-vrf name'}
      hints:
        name: Service VRF name
      command: ['firewall.nvyr.op', 'show', '--namespace', '@4']


    domain-group:
      kind: node
      description: DNS-backed firewall group lookups
      command: ['domain_groups.nvyr.op', 'show']
      children:

        ipv4:
          kind: tag_node
          optional_value: true
          description: IPv4 domain groups, optionally filtered by name
          command: ['domain_groups.nvyr.op', 'show', '--family', 'ipv4', '--name', '@5']
          validators:
            regex: {pattern: '[A-Za-z_][A-Za-z0-9_-]{0,62}'}
          suggestors:
            config-path: {path: 'firewall group domain-group ipv4'}
          hints:
            name: Domain group name

        ipv6:
          kind: tag_node
          optional_value: true
          description: IPv6 domain groups, optionally filtered by name
          command: ['domain_groups.nvyr.op', 'show', '--family', 'ipv6', '--name', '@5']
          validators:
            regex: {pattern: '[A-Za-z_][A-Za-z0-9_-]{0,62}'}
          suggestors:
            config-path: {path: 'firewall group domain-group ipv6'}
          hints:
            name: Domain group name

    geoip:
      kind: node
      description: DB-IP country and ASN database status and configured group selectors
      command: ['geoip.nvyr.op', 'show']
      children:

        region:
          kind: tag_node
          description: List the country codes and names included in a GeoIP region
          command: ['geoip.nvyr.op', 'region', '@5']
          validators:
            geoip-region: {}
          suggestors:
            geoip-regions: {}
          hints:
            region: Named GeoIP region

    include_schema:
    - file: operational/firewall_trace_show.yaml.i
    - file: operational/firewall_detail.yaml.i
      add:
        /command: ['firewall.nvyr.op', 'show', '--detail']
    - file: operational/firewall_bridge.yaml.i
    - file: operational/firewall_ipv4.yaml.i
    - file: operational/firewall_ipv6.yaml.i
    - file: operational/firewall_inet.yaml.i
    - file: operational/firewall_groups.yaml.i
    - file: operational/firewall_state_policy.yaml.i

    zone:
      kind: node
      description: Installed zone interface mappings and directional policies
      command: ['firewall.nvyr.op', 'show', '--section', 'zone']
      children:

        include_schema:
        - file: operational/firewall_detail.yaml.i
          add:
            /command: ['firewall.nvyr.op', 'show', '--section', 'zone', '--detail']

        ipv4:
          kind: tag_node
          optional_value: true
          description: IPv4 zone policies, optionally scoped to a source zone
          command: ['firewall.nvyr.op', 'show', '--section', 'zone', '--family', 'ipv4', '--zone_name', '@5']
          validators:
            regex: {pattern: '[A-Za-z_][A-Za-z0-9_-]{0,62}'}
          hints:
            name: Source zone name
          suggestors:
            config-path: {path: 'firewall zone'}
          children:

            include_schema:
            - file: operational/firewall_detail.yaml.i
              add:
                /command: ['firewall.nvyr.op', 'show', '--section', 'zone', '--family', 'ipv4', '--zone_name', '@5', '--detail']

        ipv6:
          kind: tag_node
          optional_value: true
          description: IPv6 zone policies, optionally scoped to a source zone
          command: ['firewall.nvyr.op', 'show', '--section', 'zone', '--family', 'ipv6', '--zone_name', '@5']
          validators:
            regex: {pattern: '[A-Za-z_][A-Za-z0-9_-]{0,62}'}
          hints:
            name: Source zone name
          suggestors:
            config-path: {path: 'firewall zone'}
          children:

            include_schema:
            - file: operational/firewall_detail.yaml.i
              add:
                /command: ['firewall.nvyr.op', 'show', '--section', 'zone', '--family', 'ipv6', '--zone_name', '@5', '--detail']

    flowtable:
      kind: tag_node
      optional_value: true
      description: Installed flowtables
      command: ['firewall.nvyr.op', 'show', '--section', 'flowtable', '--group_name', '@4']
      validators:
        regex: {pattern: '[A-Za-z_][A-Za-z0-9_-]{0,62}'}
      hints:
        name: Configured flowtable name
      suggestors:
        config-path: {path: 'firewall flowtable'}
      children: # flowtable

        include_schema:
        - file: operational/firewall_detail.yaml.i
          add:
            /command: ['firewall.nvyr.op', 'show', '--section', 'flowtable', '--group_name', '@4', '--detail']
