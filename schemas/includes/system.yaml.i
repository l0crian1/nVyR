system:
  kind: node
  description: System settings
  children: # system

    management:
      kind: node
      description: Management routing context
      script: {name: service-vrf, priority: 3}
      children:

        include_schema:
        - file: generic/service-vrf.yaml.i

    include_schema:
    - file: system/cpu.yaml.i
    - file: system/acceleration.yaml.i
    - file: system/task.yaml.i
    - file: system/login.yaml.i
    - file: system/service-account.yaml.i
    - file: system/host-name.yaml.i
    - file: system/static-host-mapping.yaml.i
    - file: system/time-zone.yaml.i
    - file: system/name-server.yaml.i
    - file: system/configuration.yaml.i
    - file: system/ntp.yaml.i
    - file: system/logging.yaml.i
