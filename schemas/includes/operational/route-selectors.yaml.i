children: # Native FRR route selectors

  babel:
    kind: node
    description: Routes learned through Babel
    command: ['static.nvyr.op', 'show', '@line']

  bgp:
    kind: node
    description: Routes learned through BGP
    command: ['static.nvyr.op', 'show', '@line']

  connected:
    kind: node
    description: Directly connected networks
    command: ['static.nvyr.op', 'show', '@line']

  kernel:
    kind: node
    description: Routes learned from the kernel
    command: ['static.nvyr.op', 'show', '@line']

  local:
    kind: node
    description: Routes to addresses owned by this router
    command: ['static.nvyr.op', 'show', '@line']

  ospf:
    kind: node
    description: Routes learned through OSPFv2
    command: ['static.nvyr.op', 'show', '@line']

  ospf6:
    kind: node
    description: Routes learned through OSPFv3
    command: ['static.nvyr.op', 'show', '@line']

  tag:
    kind: leaf_node
    description: Routes with a specific route tag
    hints:
      1-4294967295: Route tag
    validators:
      integer-range: {minimum: 1, maximum: 4294967295}
    command: ['static.nvyr.op', 'show', '@line']

  rip:
    kind: node
    description: Routes learned through RIP
    command: ['static.nvyr.op', 'show', '@line']

  ripng:
    kind: node
    description: Routes learned through RIPNG
    command: ['static.nvyr.op', 'show', '@line']

  isis:
    kind: node
    description: Routes learned through IS-IS
    command: ['static.nvyr.op', 'show', '@line']

  openfabric:
    kind: node
    description: Routes learned through OpenFabric
    command: ['static.nvyr.op', 'show', '@line']
