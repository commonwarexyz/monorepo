# Failure report

Status: accepted; contract in [REQUIREMENTS.md](../REQUIREMENTS.md), R10.

## Intent

When a campaign run fails, the engineer who triages it must see at once which knobs had their alternative. Without the plan, a setting-dependent bug looks like every other failure.

## Decisions

- A failed run reports its plan: each knob with its value (R10). Every crash log of the fuzzer then holds the plan.
- A triage re-run reports its plan when it starts (R12).
- The words of the report are a matter of the design: [../design/interface.md](../design/interface.md).
