dummy:
  include_schema:
  - file: interfaces/common.yaml.i
    add:
      /service-vrf:
        include_schema:
        - file: generic/service-vrf.yaml.i
          as: null
    remove:
    - /ipv6/children/interface-identifier
  kind: tag_node
  dependency: interface
  anchor: true
  description: Dummy interface instance
  validators:
    regex: {pattern: 'dum[0-9]+'}
  suggestors:
    interfaces: {prefix: dum}
  script:
    name: dummy
    priority: 10
  hints:
    dumN: Dummy interface name
