include_schema:
- file: firewall/map_bridge.yaml.i
  remove:
  - /children/result-type
  - /children/default-result
  - /children/entry/children/result
  replace:
    /dependency: firewall-match-group-bridge
    /description: Named bridge match-group
    /hints/name: Match-group name
    /children/entry/description: Unordered match-group entry identified by a name or number
  add:
    /children/dynamic:
      include_schema:
      - file: firewall/dynamic.yaml.i
        as: null
