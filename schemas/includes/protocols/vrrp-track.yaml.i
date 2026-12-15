children:

  track:
    kind: node
    description: Adjust availability or priority when a link goes down
    children:

      interface:
        kind: tag_node
        description: Link to track
        depends: interface
        validators:
          regex: {pattern: '[A-Za-z][A-Za-z0-9_.-]{0,14}'}
        suggestors:
          interfaces: {}
        hints:
          interface: Interface name
        children:

          decrement:
            kind: leaf_node
            description: Subtract from election priority on link loss
            validators:
              integer-range: {minimum: 1, maximum: 253}
            hints:
              number: 1 through 253
