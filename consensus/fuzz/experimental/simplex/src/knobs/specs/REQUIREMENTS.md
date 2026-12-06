# Knob randomization for Simplex fuzzing: requirements

These are the accepted requirements, guided by `INTENTS.md`. Executable scenarios in the fuzz crate's tests interpret them. Proposed features remain separate until their behavior is agreed and incorporated into this contract.

The **old target** is the Simplex fuzz target that this feature starts from; it runs every knob at its default. The **new target** is the one fuzz target that this feature adds. The knobs of the new target are the values for which an alternative is written; `design/knobs.md` lists them. The **scenario** of a run is what the input decides in the old target too: the cluster, its faulty engines and its network. Of the knobs, the input decides only the plan.

## Knobs and plans

R1. Every value that an engine reads when it starts, and that is not a knob, MUST be the value of the old target, in every run.

R2. Each knob MUST have only two values: its default and its one alternative.

R3. Every plan MUST be legal: every honest engine accepts its values and starts.

R4. Every campaign run MUST change at least one knob, and usually exactly one: over random inputs, about 85% of plans hold one alternative, and two given knobs take their alternatives together in about 1 plan of 256.

## The run

R5. All honest engines of a run MUST run the same values: the plan, and the number of views ahead that an engine may vote.

R6. Every run of the new target MUST run every safety check of the old target.

R7. A safety check that depends on a knob MUST use the value of that knob in the plan.

R8. The new target MUST NOT fail a run only for lack of progress: no finalized block, or a view that ends without a block.

R9. With every knob at its default, the scenario of the empty input MUST finalize a block on every honest engine; a test outside the campaign shows it.

## Failure and replay

R10. A failed run MUST report its plan: each knob with its value.

R11. The new target MUST run on the deterministic runtime, as the old target does, and the same input MUST give the same run: the same plan, messages and result.

R12. A failed run MUST have a triage re-run: the same input and the same scenario, with every knob at its default. The switch for a re-run MUST NOT be a part of the input, and a re-run MUST report its plan when it starts.

## The old target and the safety checks

R13. The feature MUST add exactly one fuzz target, and MUST NOT change any other fuzz target or any existing test: they keep every default, and each saved input of the old target gives the same run as before.

R14. An alternative MUST NOT make a safety check fail on correct code, and a safety check MUST NOT be made weaker for an alternative: under every plan it catches every planted fault that it catches in the old target.

## Proof of value

R15. The new target MUST catch a planted setting-dependent bug that the old target misses: at least two bugs, one hour for each target on each bug, from no saved inputs.

## Out of scope

- Progress under a plan that holds an alternative: only the old target checks progress, with every default.
- Different knob values on different honest engines in one run.
- A second alternative for a knob, or a range of values.
- Other fuzz targets and other fuzzing methods: they follow only after R15 passes.
- A print of the plan at the start of every run.
