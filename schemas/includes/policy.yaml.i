policy:
  kind: "node"
  description: "Reusable routing policies"
  script:
    name: "policy"
    priority: 35
  children:

    include_schema:
    - file: policy/pbr.yaml.i
    - file: policy/next-hop-group.yaml.i
    - file: policy/key-chain.yaml.i
    - file: policy/access-list.yaml.i
    - file: policy/prefix-list.yaml.i
    - file: policy/as-path-list.yaml.i
    - file: policy/community-list.yaml.i
    - file: policy/large-community-list.yaml.i
    - file: policy/extended-community-list.yaml.i
    - file: policy/route-map.yaml.i
