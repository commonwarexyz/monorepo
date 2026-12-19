# Marshal scenarios: the post-GST settle ends at progress

This note covers the post-GST settle of
`exp_marshal_e2e_standard_deferred_cert_mock_scenarios`
(`consensus/fuzz/experimental/marshal/src/marshal/end_to_end/scenario.rs`,
`run_scenario` and `SETTLE`).

## Decision

Decision, 2026-12-19: the settle after GST is no longer a fixed 60 s sleep. It
ends as soon as every correct node:

1. meets its progress target (`ScenarioOutcome::target`: one block past the
   height it held at GST, or that height at the single-epoch boundary), and
2. holds the highest height any correct node held at GST.

`SETTLE` (60 s) stays the upper bound. The checks do not change: the safety
check (`invariants::check_all_blocks`), the phase check
(`check_scenario_phases`) and the progress check (`check_scenario_progress`)
run after the settle as before, over the shorter history described below, and a
run whose correct nodes do not progress waits the whole bound and fails with
`marshal scenario: no post-GST progress`.

Why: every input waited the full 60 simulated seconds, although the progress
check needs only one more block per correct node, so even the empty input spent
most of its time in an idle cluster.

## What the checks see less of

The checks read a shorter post-GST history:

- The safety check judges every block delivered before the settle ends, but no
  longer the blocks the healed cluster finalizes after that: the steady state
  that follows recovery.
- The phase check counts post-GST honest drops and backfill withholds over a
  shorter window.

Why this is acceptable: after GST every link is healed and no correct-message
rule is armed, so the remaining run is a synchronous cluster with one byzantine
node, which the other marshal end-to-end targets also exercise. The
attack each template scripts happens before GST, and its effect on the
post-GST run is the recovery that condition 2 waits for.

## Why the exit waits for the GST frontier

Condition 1 alone would end the settle once a node that lagged at GST delivered
one more block, before it fetched the rest of the chain it missed. That catch-up
is the part of the post-GST run closest to the pre-GST attack (backfill of
certificates and blocks the attack withheld), so the safety check must still
see it. Condition 2 keeps it. It adds no failure of its own: if it is not met,
the settle runs to the bound, as before.

## Verification

- `marshal::end_to_end::scenario::tests::a_stalled_scenario_fails_at_the_settle_bound`:
  the connected scenario passes; with every link from both block holders
  delayed past the end of the run (the byzantine node's notarize votes are
  withheld, so no notarization can form), it fails with the progress check's
  message.
- The existing scenario tests (`clogged_connected_scenario_passes`,
  `split_notarization_byzantine_withholds`, `split_notarization_controls`) run
  unchanged.
