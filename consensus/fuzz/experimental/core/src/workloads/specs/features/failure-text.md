# Failure text

Status: accepted; contract in [REQUIREMENTS.md](../REQUIREMENTS.md), R21, R22.

## Intent

When a workload check fails, the engineer who triages the input must see at once which rule broke and on which state. FoundationDB's Cycle check names its reason and prints the ring when it fails. Here the ring size and the Byzantine operations differ from input to input, so the text holds them too.

## Decisions

- A failure of the workload says which rule broke and prints the state that was compared (R21).
- A failure of the ring check prints the whole ring, the ring size, and for each Byzantine block whether its operation was valid or forged (R21).
- A switch prints these values at the start of a run, for every Byzantine block that the input fixes before the run (R22). A run that passes can then show its values too.
- A Byzantine block that is made only during the run appears only in the failure text (R22). In the two Twins targets every Byzantine block is made during the run.
- The words of the text and the name of the switch are a matter of the design: [../design/interface.md](../design/interface.md).
