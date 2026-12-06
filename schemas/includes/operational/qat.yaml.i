acceleration:
  kind: node
  description: Hardware acceleration
  children:

    qat:
      kind: node
      description: Intel QuickAssist configuration and device state
      command: ['qat.nvyr.op', 'show']
      children:

        statistics:
          kind: node
          description: Device-wide firmware request and response counts
          command: ['qat.nvyr.op', 'show', '--statistics']

        device:
          kind: tag_node
          description: Inspect a QuickAssist PCI function
          hints:
            pci-address: PCI domain, bus, slot and function
          validators:
            regex: {pattern: '[0-9a-f]{4}:[0-9a-f]{2}:[0-1][0-9a-f]\.[0-7]'}
          suggestors:
            qat-devices: {}
          command: ['qat.nvyr.op', 'show', '--device', '@6']
          children:

            detail:
              kind: node
              description: PCI identity, kernel driver and NUMA node
              command: ['qat.nvyr.op', 'show', '--device', '@6', '--detail']

            statistics:
              kind: node
              description: Device-wide firmware request and response counts
              command: ['qat.nvyr.op', 'show', '--device', '@6', '--statistics']
