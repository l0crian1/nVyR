bridge:
  kind: node
  description: Ethernet bridge firewall rules and groups
  command: ['firewall.nvyr.op', 'show', '--family', 'bridge']
  children: # bridge

    include_schema:
    - file: operational/firewall_detail.yaml.i
      add:
        /command: ['firewall.nvyr.op', 'show', '--family', 'bridge', '--detail']

    input:
      kind: node
      description: Input firewall rules
      command: ['firewall.nvyr.op', 'show', '--family', 'bridge', '--hook', 'input']
      children: # input

        include_schema:
        - file: operational/firewall_detail.yaml.i
          add:
            /command: ['firewall.nvyr.op', 'show', '--family', 'bridge', '--hook', 'input', '--detail']

        filter:
          kind: node
          description: Installed filter rules
          command: ['firewall.nvyr.op', 'show', '--family', 'bridge', '--hook', 'input', '--stage', 'filter']
          children: # filter

            limits:
              kind: node
              description: Installed rule limits and runtime state
              command: ['firewall.nvyr.op', 'runtime', 'limit', '--family', 'bridge', '--hook', 'input', '--stage', 'filter']

            quotas:
              kind: node
              description: Installed rule quotas and runtime state
              command: ['firewall.nvyr.op', 'runtime', 'quota', '--family', 'bridge', '--hook', 'input', '--stage', 'filter']

            include_schema:
            - file: operational/firewall_detail.yaml.i
              add:
                /command: ['firewall.nvyr.op', 'show', '--family', 'bridge', '--hook', 'input', '--stage', 'filter', '--detail']
            - file: operational/firewall_rule.yaml.i
              add:
                /command: ['firewall.nvyr.op', 'show', '--family', 'bridge', '--hook', 'input', '--stage', 'filter', '--rule', '@7']
                /children/limit/command: ['firewall.nvyr.op', 'runtime', 'limit', '--family', 'bridge', '--hook', 'input', '--stage', 'filter', '--rule', '@7']
                /children/quota/command: ['firewall.nvyr.op', 'runtime', 'quota', '--family', 'bridge', '--hook', 'input', '--stage', 'filter', '--rule', '@7']
                /children/detail/command: ['firewall.nvyr.op', 'show', '--family', 'bridge', '--hook', 'input', '--stage', 'filter', '--rule', '@7', '--detail']
                /suggestors:
                  config-path: {path: 'firewall bridge input filter rule'}

    forward:
      kind: node
      description: Forward firewall rules
      command: ['firewall.nvyr.op', 'show', '--family', 'bridge', '--hook', 'forward']
      children: # forward

        include_schema:
        - file: operational/firewall_detail.yaml.i
          add:
            /command: ['firewall.nvyr.op', 'show', '--family', 'bridge', '--hook', 'forward', '--detail']

        filter:
          kind: node
          description: Installed filter rules
          command: ['firewall.nvyr.op', 'show', '--family', 'bridge', '--hook', 'forward', '--stage', 'filter']
          children: # filter

            limits:
              kind: node
              description: Installed rule limits and runtime state
              command: ['firewall.nvyr.op', 'runtime', 'limit', '--family', 'bridge', '--hook', 'forward', '--stage', 'filter']

            quotas:
              kind: node
              description: Installed rule quotas and runtime state
              command: ['firewall.nvyr.op', 'runtime', 'quota', '--family', 'bridge', '--hook', 'forward', '--stage', 'filter']

            include_schema:
            - file: operational/firewall_detail.yaml.i
              add:
                /command: ['firewall.nvyr.op', 'show', '--family', 'bridge', '--hook', 'forward', '--stage', 'filter', '--detail']
            - file: operational/firewall_rule.yaml.i
              add:
                /command: ['firewall.nvyr.op', 'show', '--family', 'bridge', '--hook', 'forward', '--stage', 'filter', '--rule', '@7']
                /children/limit/command: ['firewall.nvyr.op', 'runtime', 'limit', '--family', 'bridge', '--hook', 'forward', '--stage', 'filter', '--rule', '@7']
                /children/quota/command: ['firewall.nvyr.op', 'runtime', 'quota', '--family', 'bridge', '--hook', 'forward', '--stage', 'filter', '--rule', '@7']
                /children/detail/command: ['firewall.nvyr.op', 'show', '--family', 'bridge', '--hook', 'forward', '--stage', 'filter', '--rule', '@7', '--detail']
                /suggestors:
                  config-path: {path: 'firewall bridge forward filter rule'}

    output:
      kind: node
      description: Output firewall rules
      command: ['firewall.nvyr.op', 'show', '--family', 'bridge', '--hook', 'output']
      children: # output

        include_schema:
        - file: operational/firewall_detail.yaml.i
          add:
            /command: ['firewall.nvyr.op', 'show', '--family', 'bridge', '--hook', 'output', '--detail']

        filter:
          kind: node
          description: Installed filter rules
          command: ['firewall.nvyr.op', 'show', '--family', 'bridge', '--hook', 'output', '--stage', 'filter']
          children: # filter

            limits:
              kind: node
              description: Installed rule limits and runtime state
              command: ['firewall.nvyr.op', 'runtime', 'limit', '--family', 'bridge', '--hook', 'output', '--stage', 'filter']

            quotas:
              kind: node
              description: Installed rule quotas and runtime state
              command: ['firewall.nvyr.op', 'runtime', 'quota', '--family', 'bridge', '--hook', 'output', '--stage', 'filter']

            include_schema:
            - file: operational/firewall_detail.yaml.i
              add:
                /command: ['firewall.nvyr.op', 'show', '--family', 'bridge', '--hook', 'output', '--stage', 'filter', '--detail']
            - file: operational/firewall_rule.yaml.i
              add:
                /command: ['firewall.nvyr.op', 'show', '--family', 'bridge', '--hook', 'output', '--stage', 'filter', '--rule', '@7']
                /children/limit/command: ['firewall.nvyr.op', 'runtime', 'limit', '--family', 'bridge', '--hook', 'output', '--stage', 'filter', '--rule', '@7']
                /children/quota/command: ['firewall.nvyr.op', 'runtime', 'quota', '--family', 'bridge', '--hook', 'output', '--stage', 'filter', '--rule', '@7']
                /children/detail/command: ['firewall.nvyr.op', 'show', '--family', 'bridge', '--hook', 'output', '--stage', 'filter', '--rule', '@7', '--detail']
                /suggestors:
                  config-path: {path: 'firewall bridge output filter rule'}

    prerouting:
      kind: node
      description: Prerouting firewall rules
      command: ['firewall.nvyr.op', 'show', '--family', 'bridge', '--hook', 'prerouting']
      children: # prerouting

        include_schema:
        - file: operational/firewall_detail.yaml.i
          add:
            /command: ['firewall.nvyr.op', 'show', '--family', 'bridge', '--hook', 'prerouting', '--detail']

        filter:
          kind: node
          description: Installed filter rules
          command: ['firewall.nvyr.op', 'show', '--family', 'bridge', '--hook', 'prerouting', '--stage', 'filter']
          children: # filter

            limits:
              kind: node
              description: Installed rule limits and runtime state
              command: ['firewall.nvyr.op', 'runtime', 'limit', '--family', 'bridge', '--hook', 'prerouting', '--stage', 'filter']

            quotas:
              kind: node
              description: Installed rule quotas and runtime state
              command: ['firewall.nvyr.op', 'runtime', 'quota', '--family', 'bridge', '--hook', 'prerouting', '--stage', 'filter']

            include_schema:
            - file: operational/firewall_detail.yaml.i
              add:
                /command: ['firewall.nvyr.op', 'show', '--family', 'bridge', '--hook', 'prerouting', '--stage', 'filter', '--detail']
            - file: operational/firewall_rule.yaml.i
              add:
                /command: ['firewall.nvyr.op', 'show', '--family', 'bridge', '--hook', 'prerouting', '--stage', 'filter', '--rule', '@7']
                /children/limit/command: ['firewall.nvyr.op', 'runtime', 'limit', '--family', 'bridge', '--hook', 'prerouting', '--stage', 'filter', '--rule', '@7']
                /children/quota/command: ['firewall.nvyr.op', 'runtime', 'quota', '--family', 'bridge', '--hook', 'prerouting', '--stage', 'filter', '--rule', '@7']
                /children/detail/command: ['firewall.nvyr.op', 'show', '--family', 'bridge', '--hook', 'prerouting', '--stage', 'filter', '--rule', '@7', '--detail']
                /suggestors:
                  config-path: {path: 'firewall bridge prerouting filter rule'}

    postrouting:
      kind: node
      description: Postrouting firewall rules
      command: ['firewall.nvyr.op', 'show', '--family', 'bridge', '--hook', 'postrouting']
      children: # postrouting

        include_schema:
        - file: operational/firewall_detail.yaml.i
          add:
            /command: ['firewall.nvyr.op', 'show', '--family', 'bridge', '--hook', 'postrouting', '--detail']

        filter:
          kind: node
          description: Installed filter rules
          command: ['firewall.nvyr.op', 'show', '--family', 'bridge', '--hook', 'postrouting', '--stage', 'filter']
          children: # filter

            limits:
              kind: node
              description: Installed rule limits and runtime state
              command: ['firewall.nvyr.op', 'runtime', 'limit', '--family', 'bridge', '--hook', 'postrouting', '--stage', 'filter']

            quotas:
              kind: node
              description: Installed rule quotas and runtime state
              command: ['firewall.nvyr.op', 'runtime', 'quota', '--family', 'bridge', '--hook', 'postrouting', '--stage', 'filter']

            include_schema:
            - file: operational/firewall_detail.yaml.i
              add:
                /command: ['firewall.nvyr.op', 'show', '--family', 'bridge', '--hook', 'postrouting', '--stage', 'filter', '--detail']
            - file: operational/firewall_rule.yaml.i
              add:
                /command: ['firewall.nvyr.op', 'show', '--family', 'bridge', '--hook', 'postrouting', '--stage', 'filter', '--rule', '@7']
                /children/limit/command: ['firewall.nvyr.op', 'runtime', 'limit', '--family', 'bridge', '--hook', 'postrouting', '--stage', 'filter', '--rule', '@7']
                /children/quota/command: ['firewall.nvyr.op', 'runtime', 'quota', '--family', 'bridge', '--hook', 'postrouting', '--stage', 'filter', '--rule', '@7']
                /children/detail/command: ['firewall.nvyr.op', 'show', '--family', 'bridge', '--hook', 'postrouting', '--stage', 'filter', '--rule', '@7', '--detail']
                /suggestors:
                  config-path: {path: 'firewall bridge postrouting filter rule'}

    name:
      kind: tag_node
      optional_value: true
      description: Named firewall chains
      command: ['firewall.nvyr.op', 'show', '--family', 'bridge', '--named', '--chain_name', '@5']
      validators:
        regex: {pattern: '[A-Za-z_][A-Za-z0-9_-]{0,62}'}
      hints:
        name: Named firewall chain in this address family
      suggestors:
        config-path: {path: 'firewall bridge name'}
      children: # name

        limits:
          kind: node
          description: Installed rule limits and runtime state
          command: ['firewall.nvyr.op', 'runtime', 'limit', '--family', 'bridge', '--named', '--chain_name', '@5']

        quotas:
          kind: node
          description: Installed rule quotas and runtime state
          command: ['firewall.nvyr.op', 'runtime', 'quota', '--family', 'bridge', '--named', '--chain_name', '@5']

        include_schema:
        - file: operational/firewall_detail.yaml.i
          add:
            /command: ['firewall.nvyr.op', 'show', '--family', 'bridge', '--named', '--chain_name', '@5', '--detail']
        - file: operational/firewall_rule.yaml.i
          add:
            /command: ['firewall.nvyr.op', 'show', '--family', 'bridge', '--named', '--chain_name', '@5', '--rule', '@7']
            /children/limit/command: ['firewall.nvyr.op', 'runtime', 'limit', '--family', 'bridge', '--named', '--chain_name', '@5', '--rule', '@7']
            /children/quota/command: ['firewall.nvyr.op', 'runtime', 'quota', '--family', 'bridge', '--named', '--chain_name', '@5', '--rule', '@7']
            /children/detail/command: ['firewall.nvyr.op', 'show', '--family', 'bridge', '--named', '--chain_name', '@5', '--rule', '@7', '--detail']


    group:
      kind: node
      description: Groups installed in the bridge table, including copies of shared groups
      command: ['firewall.nvyr.op', 'show', '--family', 'bridge', '--section', 'bridge-group']
      children:
        include_schema:
        - file: operational/firewall_detail.yaml.i
          add:
            /command: ['firewall.nvyr.op', 'show', '--family', 'bridge', '--section', 'bridge-group', '--detail']
