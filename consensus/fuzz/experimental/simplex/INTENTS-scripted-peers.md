# Intents: one real Simplex engine against scripted peers

The decisions behind a new Simplex fuzz target, `exp_simplex_cert_mock_scripted_peers`. One real
engine (`n0`) runs on the deterministic runtime against three scripted signers on its channels:
two follow a small set of honest rules, and one (`Z`) is Byzantine. The fuzz input is a typed
script of `Z`'s actions over an honest baseline, so the fuzzer controls the order, duplicates and
timing of the messages that reach `n0`.

Background: the scripted target `exp_simplex_secp256r1_proposal_switch` showed that exact control
of message order at one engine catches an order bug (the vote-and-certificate race fixed in
#4447) that the randomized multi-engine targets missed. Two throwaway prototypes measured the
wider form: a typed script reached that bug from an empty corpus without fixed opening steps, and
constraining `Z`'s messages to what `n0`'s filters accept raised the share of them that `n0`
verified from 57% to 75% (one explicit rule function: 73% to 87%). A grammar-based generator was
measured as well and gave no gain over a typed script.

All decisions below were taken on 2026-11-29.

## Hypothesis and intention

1. Order-sensitive vote and certificate bookkeeping at one engine can go wrong for a sequence of
   individually valid messages that the randomized targets rarely produce. A target in which the
   fuzzer chooses, message by message, what a Byzantine signer sends to one real engine, and in
   which those messages pass the engine's admission checks, can show such failures.
2. Byzantine messages must be accepted to be useful: a message that the engine drops at decoding,
   signature, signer, epoch, view-window or unknown-proposal checks exercises only that check.
   The target constrains `Z`'s messages so that they pass these checks while staying adversarial,
   and it measures the accepted share.

## Scope of the first version

3. A new target in `consensus/fuzz/experimental/simplex/`, with its code in a new module.
   `exp_simplex_secp256r1_proposal_switch` and the shared fuzz core stay as they are.
4. The certificate mock signing scheme only.
5. Three views, term length one. The number of views and the term length are fixed, not taken
   from the input.
6. One real engine `n0` and three scripted signers: two that follow the honest rules of point 9,
   and `Z`.
7. Out of scope: restarts of `n0`, marshal, other signing schemes, stable terms (term length above
   one), a fourth view, real engines as the honest peers.

## The script

8. The Byzantine alphabet is derived from `n0`'s admission rules for the certificate mock scheme:
   every way one signed message of `Z` can differ from the honest baseline at the batcher and the
   voter (which vote, which proposal, when, how often). The alphabet is written down and frozen
   before the acceptance gate runs. The order bug of point 1 is a control, not the source of the
   alphabet.
9. The honest signers follow a small model: they vote for what the leader showed, build a
   certificate only from votes that exist, and nullify without a quorum. The known gaps of this
   model are listed in the specification. A configuration that would reach a known gap is
   excluded: the run is capped before an unsupported transition.
10. The acceptance rules for `Z`'s messages are one explicit function, applied before the run:
    a valid signature from a real signer, the right epoch, a view inside the admission window,
    references only to proposals `n0` knows, and equivocation timed so that `n0` does not block
    `Z` before the action that needs it.
11. After `Z` equivocates as leader, `n0` blocks it when the honest certificate for the other
    proposal arrives. This is accepted: `Z` is silent for the rest of the run, and the driver
    stops sending its messages once `n0` has blocked it. Both behaviours live in the new module.
12. The empty input and the all-zero input both decode to the three-view honest baseline with no
    Byzantine action. Every deviation is opted into by non-empty fields. An acceptance test proves
    from `n0`'s own counters that `n0` notarizes and finalizes every view of the baseline.
13. The entry keeps a typed `fuzz_target!` input.

## Input layout

14. Two layouts are compared on the same scheme and alphabet before the build is accepted: one
    input byte per Byzantine action, and expansion through the usual `FuzzRng`. `FuzzRng` is
    chosen only if it is no worse than the direct layout on every point: the catch rate of the
    put-back bug and of the encoding controls (point 18), the accepted share (point 19), and the
    locality of a one-byte mutation. Locality is the decoded-script edit distance: with the sample
    size and the mutation method fixed before the comparison, the median and the 95th percentile
    of the number of actions that one one-byte mutation changes; `FuzzRng` qualifies only if
    neither exceeds the direct layout's value. A chosen `FuzzRng` layout states its action-count
    field, its maximum number of actions, and what the empty and all-zero inputs decode to.
    Otherwise the layout is one byte per action.

## Randomness

15. The input drives only the script. The runtime's seed is fixed, so that one script always
    gives one run. This is a deliberate exception to the fuzzing guide's rule that runtime entropy
    comes from the input.
16. Script randomness (if `FuzzRng` is chosen) and the runtime seed are separate streams. The gate
    has one extra row, for information only, in which only the runtime seed is derived from a
    tagged hash of the input. That row is reported apart and cannot pass a failed normal gate.

## Checks

17. Two checks, neither of which needs a fault bound: every certificate `n0` sends verifies for
    its own subject, and `n0`'s reporter counts no invalid certificate. Not in the first version:
    audit checks on `n0`'s own votes, a check that skipped views are nullified, and a progress
    check.

## Acceptance

18. The gate runs from an empty corpus with libFuzzer's default flags, five seeds of 300 seconds
    per row, and reports the input-length limits each run reached:
    - the unchanged code: 5 of 5 seeds with no failure;
    - the order bug of point 1 put back, with no fixed opening steps: at least 3 of 5;
    - two encoding controls, the input bytes shuffled and a neutral default: at least 3 of 5 each,
      every crash input decoded, and the blind rate on 3,000 random inputs;
    - the negative controls of the two checks still fire;
    - a second put-back bug, chosen independently of the target design, that must violate one of the two checks,
      with its plant and trigger frozen before the build review: at least 3 of 5. If it misses,
      the general target stops, and a separately named regression target for the order bug of
      point 1 is decided on its own.
19. At least 70% of `Z`'s messages are verified by `n0`, separately on the corpora of the clean
    runs and on 2,000 random inputs. Every message lost after the accepted block of point 11
    counts against the share. The share is reported per admission stage, with stages defined for
    the certificate mock's batch verification. A layout whose split frequency fails either set is
    rejected.
20. The local gate alone decides acceptance and completion. After the target has run for a week
    on the continuous fuzzing service, the input lengths, the corpus lengths and the accepted
    share are read once, for information.

## What a green gate does not show

21. That the fuzzer finds an order bug nobody wrote down; reach beyond the input-length limit;
    anything about other signing schemes, restarts or marshal; agreement between several real
    engines; that coverage guides the search better than random choice.

## Decisions on the questions the specification left open

22. Whether the order bug of point 1 can be reached on the certificate mock (a scheme that verifies
    votes in batches) is measured before the build: the bug is put back and its known trigger is
    run on the certificate mock. If it cannot fire, the order-bug row of point 18 and the scheme
    are decided again then.
23. A script that breaks the acceptance rules of point 10 is repaired: the offending message is
    dropped or moved, and every input runs.
24. `Z` leads view 1, an honest signer leads view 2, and `n0` leads view 3.
25. The measurement of point 22 showed that the order bug of point 1 cannot fire on the
    certificate mock: the stale vote waits unverified in the batch buffer and is dropped when the
    proposal changes. The certificate mock stays the scheme of the first target. The order-bug row
    of point 18 uses another put-back order bug that the certificate mock can reach; finding it is
    the next step.
26. The order-bug row of point 18 uses the same put-back as point 1, reached through another
    order that the certificate mock allows: `n0`'s own notarize vote is the stale vote. `Z` shows
    proposal A to `n0`, the honest finalization of proposal B arrives, then the honest notarize
    votes for B. A panic of `n0` counts as a catch.
27. The script may reorder honest messages: one action lets the honest finalization arrive
    before the honest notarize votes. The honest signers also send the finalization they can
    build. No message is forged.
28. The fixed runtime seed stands. Where an order needs several messages to reach `n0` at the same
    instant, the driver delivers them together, so the order does not depend on the seed.
29. The share of point 19 counts `Z`'s messages that `n0` recorded after its admission checks
    (decode, signer, epoch, view window, known proposal, duplicate, blocked peer). On the batch
    path `n0` records a network vote after admission and before batch verification, and keeps no
    per-vote record after verification; `Z`'s signatures are valid by construction. One record per
    vote makes the count unambiguous.
