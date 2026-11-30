bridge:
  kind: node
  description: Native Ethernet bridge filtering
  children:
    name:
      include_schema:
      - file: firewall/name_ipv4.yaml.i
        as: null
        replace:
          /description: Named bridge chain
          /dependency: firewall-chain-bridge
          /children/rule:
            include_schema:
            - file: firewall/rule_bridge.yaml.i
              as: null

    prerouting:
      kind: node
      description: Ethernet bridge prerouting hook
      children:
        filter:
          kind: node
          description: Bridge filtering rules and default verdict
          children:
            include_schema:
            - file: firewall/defaults.yaml.i
              as: null
            - file: firewall/rule_bridge.yaml.i
              remove:
              - /children/outbound-interface-kind
              - /children/outbound-interface
              - /children/outbound-bridge
              - /children/outbound-interface-group
              - /children/outbound-link-group

    input:
      kind: node
      description: Ethernet bridge input hook
      children:
        filter:
          kind: node
          description: Bridge filtering rules and default verdict
          children:
            include_schema:
            - file: firewall/defaults.yaml.i
              as: null
            - file: firewall/rule_bridge.yaml.i
              remove:
              - /children/outbound-interface-kind
              - /children/outbound-interface
              - /children/outbound-bridge
              - /children/outbound-interface-group
              - /children/outbound-link-group

    forward:
      kind: node
      description: Ethernet bridge forward hook
      children:
        filter:
          kind: node
          description: Bridge filtering rules and default verdict
          children:
            include_schema:
            - file: firewall/defaults.yaml.i
              as: null
              remove:
              - /default-action/choices/reject
              replace:
                /default-action/validators/list/values: accept drop
            - file: firewall/rule_bridge.yaml.i
              remove:
              - /children/action/choices/reject
              - /children/reject-response
              replace:
                /children/action/validators/list/values: accept drop jump continue return

    output:
      kind: node
      description: Ethernet bridge output hook
      children:
        filter:
          kind: node
          description: Bridge filtering rules and default verdict
          children:
            include_schema:
            - file: firewall/defaults.yaml.i
              as: null
              remove:
              - /default-action/choices/reject
              replace:
                /default-action/validators/list/values: accept drop
            - file: firewall/rule_bridge.yaml.i
              remove:
              - /children/inbound-interface-kind
              - /children/inbound-interface
              - /children/inbound-port-pvid
              - /children/inbound-bridge
              - /children/inbound-interface-group
              - /children/inbound-link-group
              - /children/action/choices/reject
              - /children/reject-response
              replace:
                /children/action/validators/list/values: accept drop jump continue return

    postrouting:
      kind: node
      description: Ethernet bridge postrouting hook
      children:
        filter:
          kind: node
          description: Bridge filtering rules and default verdict
          children:
            include_schema:
            - file: firewall/defaults.yaml.i
              as: null
              remove:
              - /default-action/choices/reject
              replace:
                /default-action/validators/list/values: accept drop
            - file: firewall/rule_bridge.yaml.i
              remove:
              - /children/inbound-interface-kind
              - /children/inbound-interface
              - /children/inbound-port-pvid
              - /children/inbound-bridge
              - /children/inbound-interface-group
              - /children/inbound-link-group
              - /children/action/choices/reject
              - /children/reject-response
              replace:
                /children/action/validators/list/values: accept drop jump continue return
