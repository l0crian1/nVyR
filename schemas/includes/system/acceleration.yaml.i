acceleration:
  kind: node
  description: System hardware acceleration
  children:

    qat:
      kind: leaf_node
      valueless: true
      description: Enable Intel QuickAssist kernel crypto acceleration
      script: {name: qat, priority: 3}
