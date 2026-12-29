# The workload on the standard Twins target

Status: accepted; contract in [REQUIREMENTS.md](../REQUIREMENTS.md), R5, R10, R15, R17, R22, R24, R25.

## Intent

In the standard Twins target the Byzantine identity runs as two instances with one signing key, for the whole run. In the basic target only the first instance builds blocks; here both do. A Byzantine block of this target is made during the run, on a parent that the run produced. A forged operation can then be more than a wrong read set on genesis: it can be the read set of an older block, or an operation that was valid on another branch.

## Decisions

- Both instances build and propose their own blocks, each to its half of the Twins split (R25). So one round can have two Byzantine blocks that differ in validity (R24).
- Every block that the Byzantine identity builds carries a valid or a forged operation (R10).
- The two instances are Byzantine by definition, so the workload does not check them: not their ring state, and not their verdicts. Honest nodes verify their blocks (R10).
- It is a workload target of the list in R17.
- The input names the marshal mode of a run: Deferred or Inline (R17). In an Inline run the verdict is given at verify, and the comparison at the delivery is the check that sees a wrong verdict (R5): [../design/README.md](../design/README.md), choice 39.
- A block of an instance is made only during the run, so it appears only in the failure text (R22).
- A run in which an instance builds a forged operation keeps the liveness check of the basic target (R15): honest nodes refuse that block and finalize without it.
- An honest node of this target can start from a floor: [floor-start.md](floor-start.md).
- Fuzzing and coverage measure reachability of two blocks of one round that differ in validity, each verified by an honest node (R24).
