ecn:
  kind: leaf_node
  description: Explicit Congestion Notification codepoint
  validators:
    list: {values: not-ect ect0 ect1 ce}
  choices:
    not-ect: Transport is not ECN capable
    ect0: ECN-capable transport (ECT 0)
    ect1: ECN-capable transport (ECT 1)
    ce: Congestion experienced
