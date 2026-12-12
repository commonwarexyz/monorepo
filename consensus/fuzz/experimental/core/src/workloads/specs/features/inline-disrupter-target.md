# The workload on the Inline disrupter target

Status: accepted; contract in [REQUIREMENTS.md](../REQUIREMENTS.md), R5, R6, R11, R17.

## Intent

The Inline disrupter target is the Deferred disrupter target with standard marshal in Inline mode: the same input, nodes, faults and checks. Inline marshal gives the verdict of the application at verify, before the node votes, and its certify only waits for the block to be stored (`consensus/src/simplex/marshal/standard/inline.rs`). The workload gives this target the two checks at the deliveries, under the faults of a disrupter.

## Decisions

- It is a workload target of the list in R17.
- Its basic target, `exp_marshal_e2e_standard_inline_cert_mock_disrupter`, is added to the harness first, with no change to the run of an existing target (R17).
- A disrupter builds no block, so no round has two blocks with different validity. The comparison and the ring check still check every delivery of an honest block under the faults of a disrupter (R6, R11).
- The certification check of the basic target does not compare the verdicts of two nodes in Inline mode. The comparison at the delivery is the check that sees a wrong verdict (R5, R6): [../design/README.md](../design/README.md), choice 39.
