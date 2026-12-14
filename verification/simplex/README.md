# Simplex voting and certificate rules, proved in Lean

The claims run the voter's [signing reservations](../../consensus/src/simplex/actors/voter/signing.rs)
and [proposal slot](../../consensus/src/simplex/actors/voter/slot_core.rs), the journal's
[publication and recovery decisions](../../consensus/src/simplex/recovery.rs), the
[parent-span](../../consensus/src/simplex/parent_span.rs) and
[finality](../../consensus/src/simplex/finality.rs) rules, and the batcher's
[synchronous construction worker](../../consensus/src/simplex/collector_rules.rs).
The [Lean entry point](lean/CommonwareSimplex.lean) checks the extracted claims, the laws of
the extracted [lawful trait](#lawful-traits) implementations, and their proof dependencies.

## What an auditor reads

| File | Review |
| --- | --- |
| [`claims.rs`](../../consensus/src/simplex/formal/claims.rs) | Every claim and its conditions. |
| [`claims/inputs.rs`](../../consensus/src/simplex/formal/claims/inputs.rs) | Every quantified input, including the finite evidence supplied for each certificate or history. |
| [`claims/terms.rs`](../../consensus/src/simplex/formal/claims/terms.rs) | The statement IDs and which votes conflict. |
| [`environment.rs`](../../consensus/src/simplex/formal/environment.rs) | Module declarations. |
| [`environment/model.rs`](../../consensus/src/simplex/formal/environment/model.rs) and [`model/`](../../consensus/src/simplex/formal/environment/model) | How the claims represent journal replay, admitted votes, certificate receipts, ancestry, term boundaries, and delivery. |
| [`environment/harness.rs`](../../consensus/src/simplex/formal/environment/harness.rs) | Focused production selector adapters for proposal evidence and the same-term timeout lookup, and the [lawful](#lawful-traits) fault model and epoch strategy over production's arithmetic. |
| [`fuzz.rs`](../../consensus/src/simplex/formal/fuzz.rs) and [`tests.rs`](../../consensus/src/simplex/formal/tests.rs) | Arbitrary claim dispatch and native exercises of the production decisions. |

## Ranked claim index

The claims appear in this order in the Rust source.

| Rank | Claim | Property | Kind |
| --- | --- | --- | --- |
| 1 | [`causal_rotating_prefix`](../../consensus/src/simplex/formal/claims.rs#L35) | Independently observed rotating-epoch output logs agree by prefix. | Safety |
| 2 | [`finalized_rotating_prefix`](../../consensus/src/simplex/formal/claims.rs#L60) | Finalized paths in a rotating epoch agree through the earlier tip. | Safety |
| 3 | [`fixed_epoch_contains_height`](../../consensus/src/simplex/formal/claims.rs#L88) | A successful fixed epoch lookup returns the interval containing the height. | Safety |
| 4 | [`certified_quorum_exclusion`](../../consensus/src/simplex/formal/claims.rs#L106) | Incompatible statements in one round cannot both have quorum certificates. | Safety |
| 5 | [`finalization_has_matching_notarization`](../../consensus/src/simplex/formal/claims.rs#L119) | Finalization has a matching notarization received by an honest finalizer. | Safety |
| 6 | [`signer_discipline`](../../consensus/src/simplex/formal/claims.rs#L131) | Incompatible round-local signing reservations are excluded. | Safety |
| 7 | [`crash_preserves_vote_discipline`](../../consensus/src/simplex/formal/claims.rs#L189) | A published vote still constrains same-round signing after a crash and replay. | Safety |
| 8 | [`replay_preserves_signing_reservations`](../../consensus/src/simplex/formal/claims.rs#L205) | Replaying a local vote restores its signing reservations. | Safety |
| 9 | [`durable_anchor_survives_floor`](../../consensus/src/simplex/formal/claims.rs#L246) | The recovered frontier and durable anchor both cover the startup floor and prior anchor. | Safety |
| 10 | [`publication_waits_for_sync`](../../consensus/src/simplex/formal/claims.rs#L266) | Freshly appended votes wait for journal sync before publication. | Safety |
| 11 | [`pruning_preserves_anchor`](../../consensus/src/simplex/formal/claims.rs#L277) | Pruning preserves a durable finalization anchor. | Safety |
| 12 | [`skipped_vote_stays_retired`](../../consensus/src/simplex/formal/claims.rs#L290) | The signing fence covers the view of a vote skipped beneath the startup floor. | Safety |
| 13 | [`vote_subjects_follow_round_evidence`](../../consensus/src/simplex/formal/claims.rs#L307) | Live and replayed votes select the proposal bound by their evidence. | Safety and liveness |
| 14 | [`withhold_finalize_on_equivocation`](../../consensus/src/simplex/formal/claims.rs#L346) | The voter withholds finalization of a conflicting replacement proposal. | Safety |
| 15 | [`stable_cover_exclusion`](../../consensus/src/simplex/formal/claims.rs#L373) | Stable-term finalization excludes a covering nullification. | Safety |
| 16 | [`stable_term_finalize_heals`](../../consensus/src/simplex/formal/claims.rs#L393) | A covering finalization lifts a same-term nullify block. | Safety and liveness |
| 17 | [`handoff_finality_requires_parent`](../../consensus/src/simplex/formal/claims.rs#L430) | An early leader still needs explicit predecessor evidence to finalize after replay. | Safety |
| 18 | [`handoff_finality_has_anchored_signer`](../../consensus/src/simplex/formal/claims.rs#L496) | The child's notarization and finalization quorums share an honest signer with authenticated parent evidence. | Safety |
| 19 | [`conditional_collector_progress`](../../consensus/src/simplex/formal/claims.rs#L535) | A scheduled collector with enough valid votes issues a certificate under the assembly contract. | Liveness |
| 20 | [`permissive_signing`](../../consensus/src/simplex/formal/claims.rs#L569) | Compatible vote orders allow nullify retries and finalization without a prior local notarize. | Liveness |
| 21 | [`finalize_other_notarized_subject`](../../consensus/src/simplex/formal/claims.rs#L590) | Certificate-first replay allows finalization of the certified proposal despite a local notarize for another subject. | Liveness |
| 22 | [`sync_releases_publication`](../../consensus/src/simplex/formal/claims.rs#L612) | Successful sync releases the publication guard. | Liveness |

## Implementor interface

[impl-spec.rs](../../consensus/src/simplex/formal/impl-spec.rs) defines executable
assume-guarantee contracts. A client extracts a claim over its **actual inputs and
successful events** that discharges the relevant premise. Calling an implication
that returns true on an inapplicable input is insufficient. Bind equality labels
to the full concrete values; compare times only within the corresponding causal
history. [Interfaces.lean](lean/CommonwareSimplex/Interfaces.lean) proves the
consequences for the extracted functions.

| Goal | Commonware guarantee | Evidence the implementor supplies |
| --- | --- | --- |
| Multi-epoch consistency | At any shared output index above genesis, `epoch_outputs_at` returns equal payloads when it returns a pair. The lookup walks ordinary rotating histories and reuses single-epoch output agreement. | Bind each real observation to a returned element. Supply consecutive authenticated epochs, their committees and trusted genesis, full closed segments including the authenticated boundary, and a common payload-to-execution interpretation. The single-epoch evaluator stops at each observer’s first represented finalization. Real publication, replay and execution ancestry must refine these segments. Independently timed prefixes may have different lengths in the final segment. |
| Epoch parameter agreement | Two engines satisfying `Entry::binds_engine` on the same boundary and policy agree on all six parameters. | Bind the full floor, ordered participants, polynomial and timestamp to the authenticated boundary. Use the same namespace, activation schedule and effective override, and check the actual installed configuration. The application selector describes standard inline/deferred mode. |
| Scheme upgrades and startup | `Authority::allows` preserves a key on same-epoch upgrades or advances exactly one authenticated rotation. `Checkpoint::permits_restart` constrains reinstalling a trusted key. | Establish provenance from the configured anchor, including all authenticated DKG transitions to any checkpoint. A fallback hit or historical bootstrap exception supplies no fresh authority. Prove capability monotonicity if required of the provider. |
| Sign/verify and application modes | Full and identity-only verifiers that refine the same honest reference certificate accept the same transcript. Inline and deferred witness gates bind fresh finality to an earlier positive application verdict. An unavailable verifier abstains. | Prove honest threshold assembly, crypto round trip, complete transcript and vote attribution. Bind proposal/parent/state, clock and DKG context to the same deterministic verdict. Show honest build validity and eventual availability separately. |
| Epoch-height binding | The admitted certificate's epoch is the fixed-height quotient with a representable last height. For any strategy with the `contains_height` law, the signed epoch's bounds contain the height. | [Existing Tempo implementation](#certificate-ingestion-across-fixed-epochs) discharges the Rust guard for live RPC and archive-tip admission. Other ingress paths need their own evidence. An implementor of `LawfulEpochAdmission` proves its `binds_epoch` [law](#lawful-traits). |
| Crash and persistence | An acknowledged floor bound to a matching canonical receipt remains covered and has the same hash on successful reopen. | Establish event ordering, the real masked durable frontier, ancestry at the queried height, WAL replay and recovery of acknowledged writes. Check restart at partial-write cuts. |
| Follower forkchoice | A target authorized by the epoch verifier and a matched pair of completed syncs is submitted only after both syncs. | Check those witnesses at every actual submission. Ordinary Marshal Tip delivery may precede both syncs; the stronger premise is open for that path. |
| Catch-up and configuration | Completed service rounds reach a fixed target within the initial epoch gap. Finite checks cover retention cutoffs, timeout inequalities, and sender/receiver/transport frame bounds including the mux prefix. | Establish fair and authenticated successor fetch/installation, pending-ack service and repair beyond retention. Prove actual codec bounds and positivity of the configured leader/retry durations. Safety of admission alone implies no fair round occurs. |

## Lawful traits

[impl-spec.rs](../../consensus/src/simplex/formal/impl-spec.rs) declares traits whose names
start with `Lawful`. Their provided methods returning `bool` are laws: a law holds for an
implementation when it returns true on every input. Required methods, including those
returning `bool` such as `admits`, carry no obligation.

| Trait | Required methods | Laws |
| --- | --- | --- |
| `LawfulFaults` | `max_faults`, `quorum` | For a nonempty committee the quorum is attainable, equals the size less the tolerated faults, exceeds the faults, leaves more honest members than faults, and any two quorums share an honest member. |
| `LawfulEpocher` | `containing`, `bounds` | A successful lookup returns the bounds of its epoch and they contain the height. Epochs do not decrease with height. An epoch starts right after its predecessor ends. |
| `LawfulEpochAdmission` | `epocher`, `admits` | An admitted certificate is signed for the epoch containing the block's height (`admission_binds_epoch`). |

`#check_lawful ns` in the trusted [Check.lean](../lean/CommonwareVerification/Check.lean)
finds every extracted implementation of such a trait under the namespace `ns`. For each law
it requires that the implementation leaves the law at the trait's default and has a theorem
`<implementation>.<law>.holds`, depending only on Lean's standard axioms, stating that the
law returns true for all arguments. The only hypotheses are that the methods of a generic
implementation's parameters return. It fails when it finds no implementation or a law
without that theorem. `lawful% implementation law` writes the statement. A consumer may
rely on the laws of an implementation only after this check has covered it; a law of a
generic parameter is an unproved method like any other.

[harness.rs](../../consensus/src/simplex/formal/environment/harness.rs) implements
`LawfulFaults` for `ThreeFPlusOne` with `max_faults_3f1` and `quorum_size` from
[threshold.rs](../../utils/src/faults/threshold.rs), which `N3f1` calls. It implements
`LawfulEpocher` for `FixedEpochs` with `containing` and `bounds` from
[fixed_epoch.rs](../../consensus/src/types/fixed_epoch.rs), which `FixedEpocher` calls.
The production types take generic integers and height and epoch wrappers that the
extraction does not cover, so these adapters stand in for them: that `N3f1` and
`FixedEpocher` only convert their arguments around the same calls is read from their source.
A `FixedEpochs` of length below two, which `FixedEpocher::new` rejects, supports no height.
[Lawful.lean](lean/CommonwareSimplex/Lawful.lean) proves their laws, and two corollaries for
an implementor of `LawfulEpochAdmission` whose `binds_epoch` law is checked:
`admitted_height_in_epoch` over any strategy with `contains_height`, and
`fixed_admitted_epoch`, the height's quotient, over `FixedEpochs`. The guarantee
`admitted_epoch_contains_height` states the first in Rust for every implementation, with
both laws as its hypothesis.

## Certificate ingestion across fixed epochs

[FixedEpocher::containing](../../consensus/src/types.rs) calls the
[extracted epoch lookup](../../consensus/src/types/fixed_epoch.rs).
[impl-spec.rs](../../consensus/src/simplex/formal/impl-spec.rs) exports two executable
statements through the verification crate. Implementors call `admission_binds_epoch`
with their admission result, independent lookup, and signed epoch.
`accepted_certificate_epoch` states what follows when that obligation holds.
The [Lean proof](lean/CommonwareSimplex/EpochBinding.lean) checks the extracted
Rust implication for every input and specializes it to successful admissions. The implementation must feed
the configured epoch length, the ingested block's height, and the same
certificate's signed epoch to the check. Successful ingestion then implies
that the certificate epoch is the height divided by the configured epoch
length, rounded down. An epoch whose inclusive upper height overflows
cannot supply a successful lookup.

## Evidence supplied to the claims

The committee models assign each index to one signer in the same epoch and committee. Share
authentication binds a signer, round, and full statement. A proposal ID binds its parent view
and payload. The exclusion and crash models grant the evidence needed to reach each signing
attempt, then compare the actual proposal selected by the production slot with the advertised
share subject. In the crash model the issued vote is the replay input, and the claim compares both actual issued
statements. Only the signing locks carry over to the later attempt, whose slot evidence is projected again. A nullify has no proposal
subject and the inputs fix its round. Byzantine participants can supply shares independently of
these transitions.

The matching-notarization model supplies the certified proposal independently of the finalization
subject. It checks that the notarization has enough shares before admission and the finalize
attempt. It then drives the production finalize selector, with an optional local notarize replayed
after the certificate, and tests the selected subject against the advertised share. The standalone
subject claim drives a live and a recovered slot with independently supplied proposal and
notarization IDs, including differing IDs. The shared matching witness can also take explicitly
attributed finalize shares and report an honest finalizer and a timely honest notarizer from
that finalizer’s own receipt. It binds both shares to the requested subject and reports their
issuance times and the finalizer’s admission time.

The replay projection assumes that a successful sync is durable, unpruned synced entries replay,
and an I/O error is fatal. The startup floor authenticates a finalization in the same epoch and
applies before replay. The durable frontier claim uses the actor's startup entry check and the
state's monotone frontier update. The publication proof uses the actor's append, stage, and sync
ordering.
Signing discipline ranges over both generic deadline types and every starting signing state.
That claim consumes its input by value so the reservation runs on the full supplied state.

The rotating-history claims start at a common floor. `finalized_rotating_prefix` takes two
proposed paths and a crossing edge. `causal_rotating_prefix` takes two finite ordinary
issuance histories, receives their authenticated share origins and local causal times, and
grants positive application verdicts. Each admitted prefix supplies the certified parent and
the nullification receipts for the intervening views. The model runs the voter's ordinary
parent selection and skip walk. Local builds use the same captured-parent acceptance as
`State::proposed`. The peer path resolves the requested parent and checks its bound payload
as `State::verification_matches` does. Both paths drive the actual proposal slot through the
corresponding build or verification transition and its notarize selector. The evaluator can
record a quorum finalization after an observer loses an admitted path. An independently supplied
nonempty output log at either observation must be an ordered prefix of that observer's lineage
through its first modeled finalization, with the sealing receipt already received. Skipped views
contribute no entry. The proof compares each supplied view, parent, and payload at common log
positions. The same fold can observe
the paired payloads supplied at one delivery row before that row advances the history.

For stable-term exclusion, quorum receipts determine the maximal earlier healing frontier.
The candidate timeout is reserved or restored in the production signing state; the voter's
same-term lookup range excludes covered local votes. The model projects the timeout index
onto the candidate vote. Ignoring other timeouts and granting all signers the latest
admitted frontier can only make finalization easier. Term bounds and the current-view
timeout before any later-view attempt are supplied.

For handoff the parent receipt binds the captured payload and precedes the local action.
A peer checks that binding on explicit ancestry. An early local leader can issue its
notarize without that ancestry. Its live vote or matching journal replay sets the local
notarize reservation, and the same required-parent selection and view-keyed ancestry
lookup used by `State::construct_finalize` govern its finalize attempt. That gate checks
ancestry at the required view. The authenticated receipt in the model binds that view to
the captured payload.

The collector claim starts at a scheduled, uncancelled attempt in an incomplete phase with one
retained delivery slot per committee member. The evidence gives disjoint counts for verified
and pending votes, and a count of valid votes within the pending set. The signature scheme returns
the valid pending
votes on fallback and assembles a quorum of verified votes. Without a known subject, the claim
requires a preverified quorum. The model supplies the scheme callbacks to the same construction
worker that processes live notarizes, nullifies, and finalizes. The claim checks for a certificate
in the worker's result.

## What is not proved

| Gap | Why |
| --- | --- |
| End-to-end voter and batcher actors, including scheduling, timeout delivery, and cancellation. | Claims drive the actors' shared synchronous decisions with finite evidence. |
| Full actor recovery and the journal implementation. | Replay and crash inputs supply authentic journal entries, pruning and sync evidence, and the authenticated startup floor. The signed artifact dispatch, replay ordering, and persistence depend on the actor and journal. |
| Full `State` eligibility and voting histories. | The round-local proofs run the selectors called by `Round::construct_notarize`, `Round::construct_finalize`, and local notarize replay. The history claims run shared parent binding and finality decisions over modeled reads. Certification, application verdicts, the per-view map and timeout index contents, view eligibility, replay correspondence, and actor scheduling remain inputs or correspondence obligations. |
| Cryptographic authentication, codecs, networking, and application callbacks. | The claims consume their indicated verdicts, share attribution, proposal IDs, and delivery history. |
| Stable-term or handoff composition with the causal rotating-history theorem. | The causal model covers ordinary issuance within a single rotating epoch. |
| Batcher admission, deduplication, and real signature scheme verification and assembly. | Retained votes and scheme outcomes are inputs to the collector model. |

## Running it

Run `verification/simplex/check.sh` from the repository root. It enables `arbitrary` for the
native claim checks, then compares a fresh extraction with `Gen/` and builds Lean, which runs
`#check_claims` and `#check_lawful`. The check uses
the [Lean toolchain](lean/lean-toolchain) and the Charon and Aeneas versions pinned in
[extract.sh](../extract.sh).
