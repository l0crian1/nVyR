vpn:
  kind: node
  description: Virtual private networks
  children:

    ipsec:
      kind: node
      description: Restart the IKE daemon and reload all IPsec configuration
      command: ['ipsec.nvyr.op', 'restart']
