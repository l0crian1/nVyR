bfd:
  kind: node
  description: Bidirectional Forwarding Detection
  access: net-admin
  children:

    include_schema:
    - file: operational/bfd-clear-sessions.yaml.i
      as: null

    vrf:
      kind: tag_node
      validators:
        regex: {pattern: '[A-Za-z_][A-Za-z0-9_.-]{0,14}'}
      hints:
        value: Routing instance
      description: Routing instance
      children:

        include_schema:
        - file: operational/bfd-clear-sessions.yaml.i
          as: null
