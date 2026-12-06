service-account:
  kind: tag_node
  anchor: true
  description: Linux identity for a service
  dependency: service-account
  script:
    name: service-account
    priority: 2
  validators:
    regex: {pattern: '(?!(?:root|nvyr-dev)$)[a-z_][a-z0-9_-]{0,30}'}
  hints:
    name: Linux service account name
  children:

    uid:
      kind: leaf_node
      description: Stable numeric user and private group ID (assigned automatically when omitted)
      validators:
        integer-range: {minimum: 1000, maximum: 64999}
      hints:
        uid: Numeric ID from 1000 to 64999

    description:
      kind: leaf_node
      description: Purpose of this service account
      validators:
        text: {}
      hints:
        text: Description
