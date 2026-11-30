fragment:
  kind: node
  anchor: true
  description: Match individual fragments at ingress
  children:

    dont-fragment:
      kind: leaf_node
      description: IPv4 Don't Fragment bit
      validators:
        list: {values: set clear}
      choices:
        set: Bit is one
        clear: Bit is zero

    more-fragments:
      kind: leaf_node
      description: More Fragments bit
      validators:
        list: {values: set clear}
      choices:
        set: Bit is one
        clear: Bit is zero

    offset:
      kind: node
      description: Fragment offset in eight-byte units
      children:

        eq:
          kind: leaf_node
          negatable: true
          description: Match offsets equal to this value in eight-byte units
          hints: {0-8191: Fragment offset in eight-byte units}
          validators:
            integer-range: {minimum: 0, maximum: 8191}

        lt:
          kind: leaf_node
          description: Match offsets less than this value in eight-byte units
          hints: {0-8191: Fragment offset in eight-byte units}
          validators:
            integer-range: {minimum: 0, maximum: 8191}

        gt:
          kind: leaf_node
          description: Match offsets greater than this value in eight-byte units
          hints: {0-8191: Fragment offset in eight-byte units}
          validators:
            integer-range: {minimum: 0, maximum: 8191}
