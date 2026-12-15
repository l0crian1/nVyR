input:
  kind: tag_node
  dependency: interface
  anchor: true
  description: Input interface for queueing redirected traffic
  validators:
    regex: {pattern: 'ifb[0-9]{1,12}'}
  hints:
    ifbN: Input interface name
  script: {name: input, priority: 10}
  children:

    include_schema:
    - file: generic/description.yaml.i
    - file: generic/disable.yaml.i
    - file: interfaces/mtu.yaml.i
    - file: generic/service-vrf.yaml.i
