# Liveness

Status: accepted; contract in [REQUIREMENTS.md](../REQUIREMENTS.md), R14, R15.

## Intent

The workload is a safety method: it shows a node that accepts or delivers a block it should refuse. A check of progress under faults fails for reasons that are not bugs.

FoundationDB removed the rate check of its Cycle workload for this reason: "it is a magnet for rare failures in typical cases where Cycle is combined with error injection" ([commit `082ac9fe91`](https://github.com/apple/foundationdb/commit/082ac9fe91d5472f3494b7694d1039c4d819b4ab)). So the workload adds no check of progress, and each workload target keeps the liveness check that its basic target already makes.

## Decisions

- The workload adds safety checks only: the comparison and the ring check (R14).
- A workload target keeps the liveness check of its basic target, in the runs in which the basic target makes it (R15). The basic target decides this from its input. For the first target the code of that decision is in `run_standard_disrupter` (`consensus/fuzz/experimental/marshal/src/marshal/end_to_end/runner.rs`) and `Liveness::sampled` (`consensus/fuzz/experimental/marshal/src/marshal/end_to_end/invariants.rs`).
- A run in which a Byzantine block carries a forged operation checks safety only (R15). Honest nodes refuse that block, so its view can end without a block, and a stall is then no bug. The basic target does the same for a Byzantine block that its application refuses.
- A Byzantine block with a header fault does not make the run safety-only, even when its operation is forged (R15). Honest nodes refuse it for its header and never judge its operation, and the basic target keeps its liveness check for such a block.
- A run in which every operation of a Byzantine block is valid keeps the liveness check of the basic target (R15).
- The decision is a part of the run, so the same input gives the same decision (R18).
