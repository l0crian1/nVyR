extension-header:
  kind: node
  anchor: true
  description: IPv6 extension header presence
  children:

    hop-by-hop:
      kind: leaf_node
      description: Hop-by-hop options
      validators:
        list: {values: exists missing}
      choices:
        exists: Header or option is present
        missing: Header or option is absent

    destination-options:
      kind: leaf_node
      description: Destination options
      validators:
        list: {values: exists missing}
      choices:
        exists: Header or option is present
        missing: Header or option is absent

    routing:
      kind: leaf_node
      description: Routing header
      validators:
        list: {values: exists missing}
      choices:
        exists: Header or option is present
        missing: Header or option is absent

    mobility:
      kind: leaf_node
      description: Mobility header
      validators:
        list: {values: exists missing}
      choices:
        exists: Header or option is present
        missing: Header or option is absent
