# Triage re-run

Status: accepted; contract in [REQUIREMENTS.md](../REQUIREMENTS.md), R12.

## Intent

The first question about a failed input is whether the failure needs its plan. The engineer runs the same input again with every knob at its default. A failure that goes away depends on a knob; a failure that stays does not.

## Decisions

- A re-run is the same input and the same scenario with every knob at its default (R12). The schedule is a part of the input, so it is the same too (R11).
- The switch is not a part of the input (R12). A byte of the input would let a campaign run every default, against R4.
- A re-run reports its plan when it starts, also when it passes (R12). A re-run that passes must still show that it ran every default.
- A re-run makes every safety check, as every run does (R6).
- A failure that goes away is not always a bug of the engine: the alternative can be wrong for a safety check (R14). [../design/knobs.md](../design/knobs.md) has the procedure for that case.
- The name of the switch is a matter of the design: [../design/interface.md](../design/interface.md).
