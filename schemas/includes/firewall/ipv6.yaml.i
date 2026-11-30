ipv6:
  kind: node
  description: IPv6 firewall settings
  children: # ipv6

    include_schema:
    - file: firewall/source-validation.yaml.i
    - file: firewall/ingress_ipv6.yaml.i
    - file: firewall/name_ipv6.yaml.i

    input:
      kind: node
      description: Traffic destined for this router
      children: # input

        include_schema:
        - file: firewall/filter_ipv6.yaml.i
          remove:
          - /children/rule/children/outbound-interface-kind
          - /children/rule/children/modify/children/tcp-mss/choices
          replace:
            /children/rule/children/modify/children/tcp-mss/validators:
              integer-range: {minimum: 1, maximum: 65535}

    forward:
      kind: node
      description: Traffic forwarded through the router
      children: # forward

        include_schema:
        - file: firewall/filter_ipv6.yaml.i
          replace:
            /children/rule/children/action/validators/list/values: accept drop reject jump continue return offload
          add:
            /children/rule/children/action/choices/offload: Offload matching flows to a configured flowtable
            /children/rule/children/offload-target:
              include_schema:
              - file: firewall/offload-target.yaml.i
                as: null

    output:
      kind: node
      description: Traffic originating from this router
      children: # output

        include_schema:
        - file: firewall/filter_ipv6.yaml.i
          remove:
          - /children/rule/children/inbound-interface-kind
        - file: firewall/output_raw_ipv6.yaml.i

    prerouting:
      kind: node
      description: Incoming IPv6 traffic before routing
      children: # prerouting

        include_schema:
        - file: firewall/raw_ipv6.yaml.i
