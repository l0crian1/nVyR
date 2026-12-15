vrrp:
  kind: node
  description: Virtual router state and election priorities
  command: ['vrrp.nvyr.op', 'show']
  children:

    group:
      kind: leaf_node
      description: Inspect a VRRP group
      validators:
        regex: {pattern: '[A-Za-z_][A-Za-z0-9_.-]{0,62}'}
      hints:
        name: VRRP group name
      suggestors:
        config-path: {path: 'protocols vrrp group'}
      command: ['vrrp.nvyr.op', 'show', '--group', '@4']

    sync-group:
      kind: leaf_node
      description: Inspect a VRRP sync-group
      validators:
        regex: {pattern: '[A-Za-z_][A-Za-z0-9_.-]{0,62}'}
      hints:
        name: VRRP group name
      suggestors:
        config-path: {path: 'protocols vrrp sync-group'}
      command: ['vrrp.nvyr.op', 'show', '--sync-group', '@4']
