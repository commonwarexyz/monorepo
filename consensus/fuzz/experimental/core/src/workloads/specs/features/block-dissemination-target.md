# The first target: block dissemination

Status: accepted; contract in [REQUIREMENTS.md](../REQUIREMENTS.md), R10, R11, R17, R24.

## Intent

The basic target has a Byzantine leader that decides who gets its block: it can hold the block back, give it to all honest nodes but one, or give two different blocks of one round to two groups of honest nodes.

The last case is where verdict reuse can happen: a node holds a verdict for one block and is asked to certify the other. With the ring, the two blocks can differ in validity, so a reused verdict is a wrong verdict, and the checks see it.

## Decisions

- This is the first workload target, built before the others (R17).
- The Byzantine leader keeps every behaviour of the basic target and gets one more: the operation of each of its blocks, valid or forged (R10).
- The target runs every fault of its basic target (R11). The one exception is in [late-delivery-runs.md](late-delivery-runs.md).
- Which runs check progress is in [liveness.md](liveness.md).
- The names of the target and of its input, and what the input decides, are a matter of the design: [../design/README.md](../design/README.md).
- Fuzzing and coverage measure reachability of two blocks of one round that differ in validity, each verified by an honest node (R24).
