# Chaos: the full safety suite runs at episode end

This note covers the safety checks of `exp_simplex_cert_mock_chaos`
(`consensus/fuzz/experimental/simplex/src/chaos/runner.rs`, `paced_enact`,
`check_overwritable_state`, `record_stop` and `check_safety_at`).

## Decision

Decision, 2026-12-19: the full safety suite no longer runs at every step
boundary. It runs once, at the end of the episode (`check_safety_at`), or
before the terminal liveness gate reports a failure, so a safety violation is
never hidden behind a liveness panic. Every step boundary still runs the checks
that read overwritable state (`check_overwritable_state`), and records the
length of every audit log as a stop point (`record_stop`). At the end, the
audit checks whose verdict a later event can reverse are judged at every stop
point, on the log prefixes recorded then (`invariants::check_at_stops`). The
stop points are exactly the step boundaries where the full suite used to run,
so no check is judged at a moment it was not judged before.

Why: an episode has 12 or more steps, and the suite read audit logs that only
grow, so it took about half of the target's time.

## Where each check runs

| Check | Reads | Runs |
|---|---|---|
| Basic replica-state suite (`invariants::check` over the summary reporters) | notarization, nullification and finalization certificate maps | every step, episode end |
| Vote invariants over the summaries (`invariants::check_vote_invariants`) | the same certificate maps, plus the vote, fault and leader maps | every step, episode end |
| Timeout triggers lead to a nullify (`check_timeout_triggers`) | audit logs | episode end, judged at every stop point |
| Certificate backing (`finalization_certificate_quorum_certified`, `notarization_certificate_quorum_accepted`) | audit logs | episode end, judged at every stop point |
| Other audit-history invariants (`check_fuzz_invariants_at`) | audit logs; the first leader recorded per view | episode end |
| Audit-log ordering (`summaries`) | sequence and generation of each audit event | episode end |
| Finalized-payload uniqueness (`watch::Checker`) | the `finalizes` vote map | episode end |
| Fault evidence, invalid certificates, invalid reports | the fault map; two counters | episode end |
| Exact proposals and honest accusations (`check_recorded_vote_invariants`) | audit logs | episode end |

The mock reporter keeps one notarization and one nullification certificate per
view, and a later report of the same view replaces it. A check over those maps
sees a replaced certificate only until the replacement, so it stays at every
step.

## Why the end check still fails on the same input

Every check moved to the end reads only data that is never changed or removed:
audit events (appended, with a sequence and generation fixed when recorded), the
vote and fault maps (entries are only added), the leader map (the first leader
of a view is kept), and the invalid-report counters (they only increase).

1. A per-event audit check walks one log in order and judges an event only
   against the events before it in the same log. A longer log gives that event
   the same verdict.
2. A conflict check (two notarizations or finalizations of one round, context
   leaders that disagree, two genesis parents, two exact proposals of one
   signer, two finalized payloads of one view, a fault report naming a correct
   signer) collects sets that only grow, so a conflict stays.
3. The leader cross-check compares each context leader with the leader the
   reporters recorded for that view, or, with no record, with the configured
   elector. A record can appear later, but view 1 never gets one, and for every
   other view this fallback runs only for a scheduled elector, which elects the
   same leader with or without a certificate.
4. Two checks can be reversed by a later event: a timeout trigger is exempted
   by a later exit certificate, and a certificate is backed by evidence
   recorded later. They are judged at each stop point on the prefix of every log
   recorded by then, which is what a full check at that step boundary saw. The
   timeout check judges only the latest incarnation of a log; at a stop point
   that is the incarnation of the prefix's last event, as it was for a check at
   that step.

A violation is reported at episode end, not at its step. With
`CONSENSUS_FUZZ_LOG` set, the decision log still names every step. A failure
that panics earlier in the episode, a harness error or the durability check of
a durable restart, is reported in place of an audit violation recorded before
it; the terminal liveness gate is the one earlier verdict that runs the full
suite first.

## What a step check failed that the end check passes

The check that a rejected certification is never used as a parent reads every
certification request of the log: a request from a later generation makes the
proposal pending again. A full check between a use and such a request failed;
the end check passes it, as the invariant defines. Every other check fails at
episode end on every input on which a full check at a step boundary failed.

## Verification

- `chaos::runner::tests::a_violation_at_a_step_fails_the_episode`: a proposal
  request for a round another validator leads, recorded at the first step
  boundary, fails the episode with the audit invariant's message; the same
  episode passes unplanted.
- `chaos::runner::tests::a_violation_is_reported_before_a_liveness_failure`:
  the same record at the terminal liveness gate, which then times out, fails
  with the audit invariant's message, not the liveness message.
- `a_later_timeout_exit_fails_an_earlier_stop_point` and
  `later_acceptance_backing_fails_an_earlier_stop_point` (in
  `simplex/src/invariants.rs`): a scripted log that passes as a whole fails
  when a stop point falls before the event that would exempt or back it.
- The planted controls of the durable restart and of the honest-block check,
  and the invalid-certificate controls of
  `simplex/src/integration/invalid_certificates_acceptance.rs`, run unchanged.
