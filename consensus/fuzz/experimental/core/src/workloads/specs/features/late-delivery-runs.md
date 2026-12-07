# Late-delivery runs and the empty input

Status: accepted; contract in [REQUIREMENTS.md](../REQUIREMENTS.md), R12, R13.

## Intent

The baseline of the basic target is a run in which the Byzantine leader delivers its block late to one node. The empty input, and every input that is too short to choose another run, gets this baseline, so a campaign starts from it.

The baseline of the workload target must be a run in which the ring lives: operations are applied on every honest node, and the honest nodes make progress. A campaign that starts from a run that stalls, or that refuses its first block, learns little about the ring.

## Decisions

- In every late-delivery run, every operation of a Byzantine block is valid (R12). This holds for all late-delivery runs, not only for the empty input.
- In every late-delivery run the degraded network is off (R12). The basic target already fixes two of its own values in these runs, the application and the height offset; the workload target fixes one more. Without this rule the empty input would run over lossy links: the basic target decodes the empty input with the degraded network on.
- This is one of the two places where a workload target turns a fault off (R11); the other is the second instance of the two Twins targets (R25). A further place needs a new clause of the contract, with its reason.
- Liveness is checked where the basic target checks it (R15): not every late-delivery run checks progress. [liveness.md](liveness.md) says which do.
- The empty input keeps the baseline of the basic target (R13).
