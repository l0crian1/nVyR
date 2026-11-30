ip-option:
  kind: node
  anchor: true
  description: IPv4 header option presence
  children:

    loose-source-route:
      kind: leaf_node
      description: Loose source and record route
      validators:
        list: {values: exists missing}
      choices:
        exists: Header or option is present
        missing: Header or option is absent

    strict-source-route:
      kind: leaf_node
      description: Strict source and record route
      validators:
        list: {values: exists missing}
      choices:
        exists: Header or option is present
        missing: Header or option is absent

    record-route:
      kind: leaf_node
      description: Record route
      validators:
        list: {values: exists missing}
      choices:
        exists: Header or option is present
        missing: Header or option is absent

    router-alert:
      kind: leaf_node
      description: Router alert
      validators:
        list: {values: exists missing}
      choices:
        exists: Header or option is present
        missing: Header or option is absent
