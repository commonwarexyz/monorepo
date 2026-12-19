# Workloads with built-in checks for marshal fuzzing: requirements

These are the accepted requirements, guided by `INTENTS.md`. Executable scenarios in the fuzz crates' tests interpret them. Proposed features remain separate until their behavior is agreed and incorporated into this contract.

A **workload target** is a fuzz target that this feature adds. Its **basic target** is the existing marshal fuzz target that it extends: the same nodes and the same faults, with blocks that carry no meaning.

A **proposer** is the node that builds a block; a **Byzantine block** is a block of a Byzantine proposer. The **start key** of an operation is the first key that it reads. A **delivery** is the hand-over of a finalized block to the application of a node, in the order of the chain. The **ring state of a node** is the ring state of the last block delivered to it.

The **ring state of a block** is the ring after its operation is applied to the ring state of its parent; the ring state of the genesis block is the first ring.

The **comparison** checks a read set against a ring state: it passes when each of the three keys of the read set holds, in that ring state, the value that the read set says. The **ring check** checks that a ring state is still one cycle: starting at key 0 and following the next keys visits every key once and comes back to key 0 after exactly as many steps as the ring has keys. These are the two checks of the workload.

A **verdict** is the answer of a node on a block: accept or refuse. **Verdict reuse** is the error that the workload makes visible: a node certifies one block with the verdict that it computed for another block. The **liveness check** is the check of a basic target that the honest nodes still make progress after the faults end. A **test** is a Rust test of the fuzz crates, within the categories in R24. It is not a fuzz target.

## The ring

R1. Every run MUST have one ring. The input gives its size, from 4 to 32 keys.

R2. Every block that a run builds MUST carry exactly one ring operation.

R3. The feature MUST NOT change the code under test.

R4. The operation of an honest proposer MUST match the ring state of the parent block and MUST keep the ring one cycle. Every key MUST have practically the same chance to be its start key: of the 2^64 inputs of the draw, the numbers for two keys differ by at most one.

R5. A block is valid when its parent is valid and its read set passes the comparison with the ring state of that parent; the genesis block is valid. An honest node MUST accept a block only when the block is valid.

R6. When a block is delivered to an honest node for the first time, the node MUST make the comparison of the read set of the block with the ring state of its parent, apply the operation, and make the ring check on the result. A run MUST fail when one of the two checks fails.

R7. A block that is delivered to an honest node again MUST be the block that the node holds at that height, and it MUST NOT be applied again. A run MUST fail when another block comes at that height, or when a delivery skips a height.

R8. At the end of a run, the ring check MUST run again on the ring state of every honest node. It MUST NOT replace the checks at the deliveries.

R9. Every run MUST begin with the first ring on every honest node that starts at genesis: a fixed value for the size of the run, made with no operation and no message. A workload target MUST NOT skip this setup, and MUST NOT run the checks without the operations.

R10. A Byzantine block MUST carry a valid or a forged operation. Honest nodes MUST verify it as every other block. The workload MUST NOT check a Byzantine node: not its ring state, its verdicts or its deliveries.

## Faults

R11. The ring MUST behave the same in every workload target and under every fault of its target: no fault changes how an operation is built, judged, applied or checked. A workload target MUST run every fault of its basic target. Only a clause of this contract turns a fault off, with its reason; R12 and R25 are the only ones.

R12. A late-delivery run is a run of the first target in which the Byzantine leader delivers its block late to one node. In every late-delivery run, every operation of a Byzantine block MUST be valid, and the degraded network, links that lose messages until the network heals, MUST be off. The reason: the empty input, which is such a run, is then connected, reliable and live.

R13. The empty input of the first target MUST keep the baseline of its basic target: a late-delivery run in which every ring operation is valid and the liveness check runs.

## Liveness

R14. The workload MUST add safety checks only: the comparison and the ring check. It MUST NOT check the progress of a workload.

R15. A workload target MUST keep the liveness check of its basic target, in the runs in which the basic target makes it. One exception: a run in which a Byzantine block carries a forged operation MUST check safety only, as the basic target does for a Byzantine block that the honest nodes refuse. Only a block that honest nodes refuse for its operation counts: a Byzantine block with a header fault, which honest nodes refuse for its header, such as a parent field that names no block, MUST NOT make the run safety-only (decided 2026-12-07).

## The targets

R16. Every workload target MUST be a new fuzz target. The feature MUST NOT change an existing fuzz target or an existing test: each saved input of an existing target gives the same run as before.

R17. The feature MUST add exactly one workload target for each of these basic targets, and no other workload target apart from the fault-composed targets of R27. The name of a workload target is the name of its basic target with `_ring` at the end.

| Basic target | Marshal mode | Workload target |
|---|---|---|
| `exp_marshal_e2e_standard_deferred_cert_mock_block_dissemination` | Deferred | `exp_marshal_e2e_standard_deferred_cert_mock_block_dissemination_ring` |
| `exp_marshal_e2e_standard_app_cert_mock_twins` | Deferred or Inline, chosen by the input | `exp_marshal_e2e_standard_app_cert_mock_twins_ring` |
| `exp_marshal_e2e_coding_app_cert_mock_twins` | coding | `exp_marshal_e2e_coding_app_cert_mock_twins_ring` |
| `exp_marshal_e2e_standard_deferred_cert_mock_disrupter` | Deferred | `exp_marshal_e2e_standard_deferred_cert_mock_disrupter_ring` |
| `exp_marshal_e2e_standard_inline_cert_mock_disrupter` | Inline | `exp_marshal_e2e_standard_inline_cert_mock_disrupter_ring` |

The **first target** is the workload target on the block-dissemination target. The **standard Twins target**, the **coding Twins target**, the **Deferred disrupter target** and the **Inline disrupter target** are the workload targets on the other four.

The basic target `exp_marshal_e2e_standard_inline_cert_mock_disrupter` does not exist yet. It MUST be added before the workload targets are built: the basic target `exp_marshal_e2e_standard_deferred_cert_mock_disrupter` with Inline marshal, and the same input, nodes, faults and checks. Adding it MUST NOT change a run of an existing fuzz target.

The first target MUST be built before any other workload target.

R18. A workload target MUST run on the deterministic runtime, as its basic target does, and the same input MUST give the same run.

## A node that starts from a floor

R19. In the standard Twins target, an honest node can start from its floor: a finalized block above genesis. Such a node MUST start with the ring state of its floor block, taken as trusted from an honest node that started at genesis and has applied that block. The state MUST be found by the floor block itself, not by its height.

R20. Above its floor, such a node MUST apply every operation with the comparison and the ring check, as every honest node does. The floor block itself, when it is delivered to the node, MUST be the block of the state that the node started with, and it MUST NOT be applied.

## Failure text

R21. A failure of the workload MUST say which rule broke and MUST print the state that was compared. A failure of the ring check MUST print the whole ring, the ring size, and for each Byzantine block whether its operation was valid or forged.

R22. A switch MUST print these values at the start of a run, for every Byzantine block that the input fixes before the run. A Byzantine block that is made only during the run MUST appear only in the failure text.

## False alarms

R23. The workload MUST NOT make a check fail on correct code, and the comparison and the ring check MUST NOT be made weaker.

## Reach

R24. For each workload target whose Byzantine identity builds blocks, reachability of two blocks of one round that differ in validity, each verified by an honest node, MUST be measured through fuzzing and coverage. The `cargo test` suite MUST NOT require a fixed input to reach particular events or positive counters, pin stored results of a run, or search for a seed. Tests are limited to pure unit tests of harness logic, live repeatability or equivalence, deterministic planted-fault controls that assert only an invariant ID or panic prefix, and fast smoke tests.

## The two instances in the Twins targets

R25. In the standard and the coding Twins targets, both instances of the Byzantine identity MUST build and propose their own blocks, each to the honest nodes that its half of the Twins split reaches. The second instance of the basic target builds no block, so these targets replace it; the reason is R24, which needs two blocks of one round. The basic Twins targets MUST keep their own second instance.

## A node that restarts

R26. When an honest node restarts inside a run, the workload MUST keep the ledger the node had before the restart: every block it held, with the ring state after it. It MUST NOT start a second ledger at genesis for the node. Every delivery after the restart MUST be checked against that ledger. A block at a height the node holds MUST be the block it holds and applies nothing (the redelivery rule; at height 0 the delivery-order rule). A block above it MUST come at the next height (the delivery-order rule), pass the comparison with the ring state the node held, and keep the ring one cycle (the ring check, at the delivery and at the end of the run).

## Fault-composed targets

R27. The ring together with other fault methods MUST run in fault-composed targets: each a new fuzz target with a corpus of its own, which runs a workload target of R17 under the fault wrappers its basic run supports. The workload targets of R17 MUST NOT change. There MUST be one fault-composed target for each of these workload targets:

| Workload target | Fault wrapper | Fault-composed target |
|---|---|---|
| `exp_marshal_e2e_standard_deferred_cert_mock_disrupter_ring` | `FaultEnvelope`: clogs, slow links, a crash and restart | `exp_marshal_e2e_standard_deferred_cert_mock_disrupter_ring_compound` |
| `exp_marshal_e2e_standard_inline_cert_mock_disrupter_ring` | `FaultEnvelope`: clogs, slow links, a crash and restart | `exp_marshal_e2e_standard_inline_cert_mock_disrupter_ring_compound` |
| `exp_marshal_e2e_standard_deferred_cert_mock_block_dissemination_ring` | `Clogged`: clogs only, as its basic run arms no crash | `exp_marshal_e2e_standard_deferred_cert_mock_block_dissemination_ring_clog` |
| `exp_marshal_e2e_standard_app_cert_mock_twins_ring` | `Clogged`: clogs | `exp_marshal_e2e_standard_app_cert_mock_twins_ring_clog` |
| `exp_marshal_e2e_coding_app_cert_mock_twins_ring` | `Clogged`: clogs | `exp_marshal_e2e_coding_app_cert_mock_twins_ring_clog` |

R28. The empty input of a fault-composed target MUST give no fault and run the fault-free baseline of its workload target; a compound target, like the basic compound targets, clears the degraded links of an input with no fault axis. Every forged-operation rule (R15) and every invariant of the underlying target MUST remain enforced, including RD-2 on the four standard targets; the coding Twins clog target makes the checks of its basic coding Twins target and reads no ingress-drop counter.

## Out of scope

- A check of the progress of a workload.
- The Sideband targets, Simplex, and glue. The glue fuzz crate does not depend on the consensus fuzz core: when glue needs the workload, it copies the small shared part.
- A measure of what a workload target finds: no fuzzing campaign with a planted fault, and no comparison with its basic target.
