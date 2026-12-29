# The workload on the coding Twins target

Status: accepted; contract in [REQUIREMENTS.md](../REQUIREMENTS.md), R3, R10, R15, R17, R22, R24, R25.

## Intent

Marshal has three modes: Deferred, Inline and coding. In coding, a block is erasure coded into shards, and a node rebuilds it before it verifies it (`consensus/src/simplex/marshal/coding/mod.rs`). The first target and the Deferred disrupter target run Deferred, the Inline disrupter target runs Inline, and the standard Twins target runs Deferred or Inline, as its input says. This target brings the ring to coding.

As in the standard Twins target, the Byzantine identity runs as two instances with one signing key. In the basic target they are a full coding engine and a double voter that signs a proposal it observed and a conflicting commitment (`end_to_end/twins/coding.rs`); here both are full coding engines. A Byzantine block of this target is made during the run, on a parent that the run produced.

## Decisions

- It is a workload target of the list in R17.
- Both instances build and propose their own blocks, each to its half of the Twins split (R25). So one round can have two Byzantine blocks that differ in validity (R24).
- Every block that the Byzantine identity builds carries a valid or a forged operation. The workload does not check the two instances; honest nodes verify their blocks (R10).
- A block of an instance is made only during the run, so it appears only in the failure text (R22).
- A run in which an instance builds a forged operation or a block with a header fault keeps the liveness check of the basic target (R15): honest nodes refuse that block, for its operation or for its header, and finalize without it.
- The operation rides in the timestamp of the block, as in the other targets: the coding block of the fuzz application wraps the same block (`end_to_end/coding_stack.rs`, `CodingB`), so no code under test changes (R3).
- No node of this target starts from a floor: its basic target has no floor start. [floor-start.md](floor-start.md) does not apply here.
- Fuzzing and coverage measure reachability of two blocks of one round that differ in validity, each verified by an honest node (R24).
