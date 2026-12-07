distribute-list:
  kind: node
  description: Filter Babel advertisements by address family
  anchor: true
  children:

    ipv4:
      kind: node
      description: Filter IPv4 updates
      anchor: true
      children:

        in:
          kind: node
          description: Filter received prefixes
          anchor: true
          children:

            access-list:
              kind: leaf_node
              description: Configured IPv4 access-list
              depends: policy-access-list-ipv4
              validators:
                regex: {pattern: '[A-Za-z_][A-Za-z0-9_.-]{0,127}'}
              suggestors:
                config-path: {path: 'policy access-list ipv4'}
              hints:
                name: Configured access-list

            prefix-list:
              kind: leaf_node
              description: Configured IPv4 prefix-list
              depends: policy-prefix-list-ipv4
              validators:
                regex: {pattern: '[A-Za-z_][A-Za-z0-9_.-]{0,127}'}
              suggestors:
                config-path: {path: 'policy prefix-list ipv4'}
              hints:
                name: Configured prefix-list

        out:
          kind: node
          description: Filter advertised prefixes
          anchor: true
          children:

            access-list:
              kind: leaf_node
              description: Configured IPv4 access-list
              depends: policy-access-list-ipv4
              validators:
                regex: {pattern: '[A-Za-z_][A-Za-z0-9_.-]{0,127}'}
              suggestors:
                config-path: {path: 'policy access-list ipv4'}
              hints:
                name: Configured access-list

            prefix-list:
              kind: leaf_node
              description: Configured IPv4 prefix-list
              depends: policy-prefix-list-ipv4
              validators:
                regex: {pattern: '[A-Za-z_][A-Za-z0-9_.-]{0,127}'}
              suggestors:
                config-path: {path: 'policy prefix-list ipv4'}
              hints:
                name: Configured prefix-list

    ipv6:
      kind: node
      description: Filter IPv6 updates
      anchor: true
      children:

        in:
          kind: node
          description: Filter received prefixes
          anchor: true
          children:

            access-list:
              kind: leaf_node
              description: Configured IPv6 access-list
              depends: policy-access-list-ipv6
              validators:
                regex: {pattern: '[A-Za-z_][A-Za-z0-9_.-]{0,127}'}
              suggestors:
                config-path: {path: 'policy access-list ipv6'}
              hints:
                name: Configured access-list

            prefix-list:
              kind: leaf_node
              description: Configured IPv6 prefix-list
              depends: policy-prefix-list-ipv6
              validators:
                regex: {pattern: '[A-Za-z_][A-Za-z0-9_.-]{0,127}'}
              suggestors:
                config-path: {path: 'policy prefix-list ipv6'}
              hints:
                name: Configured prefix-list

        out:
          kind: node
          description: Filter advertised prefixes
          anchor: true
          children:

            access-list:
              kind: leaf_node
              description: Configured IPv6 access-list
              depends: policy-access-list-ipv6
              validators:
                regex: {pattern: '[A-Za-z_][A-Za-z0-9_.-]{0,127}'}
              suggestors:
                config-path: {path: 'policy access-list ipv6'}
              hints:
                name: Configured access-list

            prefix-list:
              kind: leaf_node
              description: Configured IPv6 prefix-list
              depends: policy-prefix-list-ipv6
              validators:
                regex: {pattern: '[A-Za-z_][A-Za-z0-9_.-]{0,127}'}
              suggestors:
                config-path: {path: 'policy prefix-list ipv6'}
              hints:
                name: Configured prefix-list
