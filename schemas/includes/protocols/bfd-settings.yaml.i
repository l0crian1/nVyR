children:

  transmit-interval:
    kind: leaf_node
    description: Desired control transmit interval in milliseconds
    validators:
      integer-range: {minimum: 10, maximum: 4294967}
    hints:
      10-4294967: Desired control transmit interval in milliseconds

  receive-interval:
    kind: leaf_node
    description: Minimum control receive interval in milliseconds
    validators:
      integer-range: {minimum: 10, maximum: 4294967}
    hints:
      10-4294967: Minimum control receive interval in milliseconds

  detect-multiplier:
    kind: leaf_node
    description: Missed control packets before detection
    validators:
      integer-range: {minimum: 1, maximum: 255}
    hints:
      1-255: Missed control packets before detection

  minimum-ttl:
    kind: leaf_node
    description: Minimum accepted multihop packet TTL
    validators:
      integer-range: {minimum: 1, maximum: 254}
    hints:
      1-254: Minimum accepted multihop packet TTL

  passive:
    kind: leaf_node
    description: Wait for the remote peer to initiate BFD
    valueless: true

  log-session-changes:
    kind: leaf_node
    description: Log session state transitions
    valueless: true

  disable:
    kind: leaf_node
    description: Administratively shut down the BFD session
    valueless: true

  echo:
    kind: node
    description: Enable echo mode
    anchor: true
    children:

      transmit-interval:
        kind: leaf_node
        description: Desired echo transmit interval in milliseconds
        validators:
          integer-range: {minimum: 10, maximum: 4294967}
        hints:
          10-4294967: Desired echo transmit interval in milliseconds

      receive-interval:
        kind: leaf_node
        description: Minimum echo receive interval in milliseconds
        validators:
          mode: OR
          list: {values: disabled}
          integer-range: {minimum: 10, maximum: 4294967}
        hints:
          10-4294967: Minimum echo receive interval in milliseconds
        choices: {disabled: Advertise no echo receive capability}

  authentication:
    kind: node
    description: Authenticate BFD control packets
    anchor: true
    children:

      key-chain:
        kind: leaf_node
        description: Authentication keychain
        validators:
          regex: {pattern: '[A-Za-z_][A-Za-z0-9_.-]{0,127}'}
        hints:
          name: Authentication keychain
        depends: policy-key-chain
        reapply-on-change: [key]
        suggestors:
          config-path: {path: 'policy key-chain'}

      meticulous:
        kind: leaf_node
        description: Increment the sequence number on every packet
        valueless: true
