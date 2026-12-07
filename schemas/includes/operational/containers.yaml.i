update:
  kind: node
  access: net-admin
  description: Update resources
  children:

    include_schema:
    - file: operational/wireguard-update.yaml.i

    firewall:
      kind: node
      description: Firewall data sources
      children:

        include_schema:
        - file: operational/firewall_list_updates.yaml.i

        service-vrf:
          kind: tag_node
          description: Refresh data sources in a service VRF
          validators:
            regex: {pattern: '(?!default$)[a-zA-Z][a-zA-Z0-9_.-]{0,14}'}
          suggestors:
            config-path: {path: 'service-vrf name'}
          hints:
            name: Service VRF name
          children:
            lists:
              kind: node
              description: Refresh lists in this service VRF
              unattended: true
              stream: true
              command: ['firewall_lists.nvyr.op', 'refresh', '@4']
            domain-group:
              kind: node
              description: Refresh domain-group in this service VRF
              unattended: true
              stream: true
              command: ['domain_groups.nvyr.op', 'update', '--namespace', '@4']
            geoip:
              kind: node
              description: Refresh geoip in this service VRF
              unattended: true
              stream: true
              command: ['geoip.nvyr.op', 'update', '--namespace', '@4']


        geoip:
          kind: node
          description: Check DB-IP for changed country and ASN data and refresh address-groups
          unattended: true
          command: ['geoip.nvyr.op', 'update']
          stream: true

        domain-group:
          kind: node
          description: DNS-backed firewall group lookups
          unattended: true
          command: ['domain_groups.nvyr.op', 'update']
          stream: true
          children:

            ipv4:
              kind: tag_node
              optional_value: true
              description: IPv4 domain groups, optionally filtered by name
              unattended: true
              command: ['domain_groups.nvyr.op', 'update', '--family', 'ipv4', '--name', '@5']
              stream: true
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
              unattended: true
              command: ['domain_groups.nvyr.op', 'update', '--family', 'ipv6', '--name', '@5']
              stream: true
              validators:
                regex: {pattern: '[A-Za-z_][A-Za-z0-9_-]{0,62}'}
              suggestors:
                config-path: {path: 'firewall group domain-group ipv6'}
              hints:
                name: Domain group name

    container:
      kind: node
      description: Container resources
      children:

        secret:
          kind: tag_node
          description: Replace a named Podman secret
          hints:
            name: Podman secret name
          validators:
            container-secret-name: {}
          suggestors:
            container-secrets: {}
          command: ['containers.nvyr.op', 'update_secret', '@4']
          stream: true
          children:

            service-account:
              kind: tag_node
              description: Select the Podman store belonging to this service account
              suggestors:
                config-path: {path: 'system service-account'}
              hints:
                name: Service account
              command: ['containers.nvyr.op', 'update_secret', '@4', '--service-account', '@6']
              stream: true
              children:
                from-file:
                  kind: leaf_node
                  description: Read the value from a file accessible to the operator
                  hints:
                    /path: Absolute path on the router
                  command: ['containers.nvyr.op', 'update_secret', '@4', '--service-account', '@6', '--from-file', '@8']
                  stream: true

            from-file:
              kind: leaf_node
              description: Read the exact bytes of a file accessible to the operator
              hints:
                /path: Absolute path on the router
              command: ['containers.nvyr.op', 'update_secret', '@4', '--from-file', '@6']
              stream: true

        image:
          kind: node
          description: Download an updated image without restarting containers
          children:

            name:
              kind: tag_node
              description: Image name with optional registry, tag or digest
              hints:
                image: Image reference; for example alpine, alpine:latest or docker.io/library/alpine:latest
              validators:
                container-image: {}
              suggestors:
                container-images: {}
              command: ['containers.nvyr.op', 'update', '@5']
              stream: true
              children:

                service-account:
                  kind: leaf_node
                  description: Select the Podman store belonging to this service account
                  suggestors:
                    config-path: {path: 'system service-account'}
                  hints:
                    name: Service account
                  command: ['containers.nvyr.op', 'update', '@5', '--service-account', '@7']
                  stream: true

            container:
              kind: leaf_node
              description: Update the image referenced by a configured container
              hints:
                name: Configured container name
              suggestors:
                config-path: {path: 'container name'}
              command: ['containers.nvyr.op', 'update_container', '@5']
              stream: true
