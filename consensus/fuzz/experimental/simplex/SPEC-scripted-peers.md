# Specification: one real Simplex engine against scripted peers

Target `exp_simplex_cert_mock_scripted_peers`. Input: `INTENTS-scripted-peers.md` in this folder
(29 decisions, 2026-11-29 and 2026-11-30). "Intent N" below is point N of that file. Section 13 maps every intent
to the ids of this specification.

This specification says what must hold. It does not say how the code achieves it. The words MUST,
MUST NOT and MAY are normative.

## Definitions

| Term | Meaning |
|---|---|
| `n0` | The one real Simplex engine of a run, on the deterministic runtime. |
| Scripted signer | A participant that runs no engine. The driver signs and sends its messages. |
| `H1`, `H2` | The two scripted signers that follow the honest rules of section 7.3. |
| `Z` | The scripted signer that follows the adversary model of section 6. |
| Driver | The fuzz-side code that plays `H1`, `H2` and `Z`, feeds proposal contents, and observes `n0`. |
| Baseline | The run with no action of the alphabet: three views in which every signer behaves honestly. |
| Action | One element of the alphabet of section 6.2, with a view and a phase. |
| Script | The ordered list of actions that an input decodes to. |
| Schedule | The ordered list of messages of `Z` to `n0` that a script expands to (section 6.4). |
| Place | A point of a view's timeline at which a message of the schedule is sent (section 6.4). |
| Phase | A position in one view's timeline. Phase 0: before the leader's proposal. Phase 1: after it. Phase 2: after the honest notarize votes. Phase 3: after the view's certificate, or after the honest nullify votes. |
| Known proposal | A proposal is known to `n0` once its leader's notarize vote, or a certificate that names it, was delivered to `n0`, and its contents were published to `n0` through the relay. A leader's notarize vote makes its own proposal known. |
| Admission stage | One of S0 to S9 of section 6.1. |
| Recorded | Stage S6: the vote passed `n0`'s admission checks S1 to S5, entered `n0`'s per-view vote record, and was reported to `n0`'s reporter with its signer, view, kind and proposal. This is what the share of I5 counts (intent 29). |
| Verified | Stage S8 for the certificate mock: the vote was taken by a certificate construction of `n0`. `n0` keeps no record of this for one vote, so the gate does not measure it (intent 29). |
| Blocked | `n0`'s blocker lists `Z`. |
| Accepted block | The block of `Z` that follows a split proposal (A7). |
| Terminal message | A message of `Z` that `n0` answers with a block at stage S5. |
| Capped run | A run that the driver ends early under the exclusion rule (R12). A capped run is not a failure. |
| Direct layout | One input byte per action (R6). |
| Stream layout | Actions drawn from `FuzzRng` (R7). |
| Edit distance | The Levenshtein distance between two scripts, an action being the triple (kind, view, phase), entries with no action removed. |
| Put-back bug | A fixed defect restored in a throwaway copy of the production code, for the gate only. |
| Honest finalization | The finalization that an honest signer assembles under R16 for the proposal that `H1` and `H2` notarized (H6r). |
| Order bug | The vote-and-certificate race fixed in #4447, as a put-back bug, reached through the order of section 10, step 6: `n0`'s own notarize vote is the stale vote. |
| Failure | A panic or abort of the process, or a violation of I1 or I2. |

## 1. Purpose

Order-sensitive bookkeeping of votes and certificates at one engine can go wrong for a sequence of
individually valid messages that randomized multi-engine targets rarely produce (intent 1). This
target lets the fuzzer choose, message by message, what a Byzantine signer sends to one real
engine. A Byzantine message that the engine drops at an admission check exercises only that check
(intent 2), so the target constrains `Z`'s messages to pass admission, and it measures the share
that does.

## 2. Goals

- **G1.** The fuzzer controls the kind, proposal, timing and repetition of every message of `Z`
  that reaches `n0`. It also controls one reorder of honest messages (K12).
- **G2.** `Z`'s messages pass `n0`'s admission checks while they stay adversarial, and the share
  that `n0` records after admission is measured, with the stage at which every other message
  stops.
- **G3.** Every input, the empty one included, runs a complete scenario. The baseline is a full
  honest run.
- **G4.** A failure is a defect of `n0` for any behaviour of the three scripted signers. No check
  depends on a bound on the number of faulty signers.
- **G5.** The input layout is chosen by a rule fixed before the measurement.
- **G6.** Acceptance is decided by a local gate with controls against a result that comes from the
  encoding and not from the search.

## 3. Technical requirements

**Place and shape**

- **R1.** The target MUST be named `exp_simplex_cert_mock_scripted_peers` and MUST live in
  `consensus/fuzz/experimental/simplex/`, with its code in one new module. It MUST NOT change
  `exp_simplex_secp256r1_proposal_switch`, the shared fuzz core
  (`consensus/fuzz/experimental/core/`) or any production file.
- **R2.** The entry MUST be the typed form `fuzz_target!(|input: FuzzInput| { fuzz(input); })`.
- **R3.** `n0` MUST run the certificate mock scheme as the fuzz core binds it
  (`SimplexCertificateMock` in `consensus/fuzz/experimental/core/src/simplex.rs`). No other scheme
  MAY be selected, by the input or otherwise.
- **R4.** A run MUST have four participants, three views (1, 2, 3) and term length one. The number
  of views and the term length MUST NOT be read from the input.
- **R5.** `n0` is the only engine. `Z`, `H1` and `H2` MUST be scripted signers. No scripted signer
  MAY run an engine. The run MUST NOT restart `n0` and MUST NOT include a marshal layer.

**Input**

- **R6.** Direct layout. Each input byte `b` MUST decode to exactly one action: kind index
  `b mod 13` into the list of section 6.2 (index 0 is "no action"), view `1 + (b / 13) mod 3`,
  phase `(b / 39) mod 4`. The layout MUST NOT have a count field. At most `MAX_ACTIONS` bytes MUST
  be read; later bytes MUST be ignored.
- **R7.** Stream layout. The first input byte MUST be the action-count field: the count MUST be
  `b0 mod (MAX_ACTIONS + 1)`. Each action MUST then draw its kind index, view and phase, in this
  order, from one `FuzzRng` built from the remaining input bytes, with the same ranges as R6. An
  empty input MUST have count zero.
- **R8.** In both layouts the empty input and every input of only zero bytes MUST decode to the
  baseline: three views, term length one, no action. Every deviation from the baseline MUST come
  from a non-zero input byte.
- **R9.** The layout of the shipped target MUST be the direct layout, unless the stream layout
  qualifies under section 7.5. Exactly one layout is shipped.
- **R10.** The input MUST drive only the script. The runtime's seed MUST be the constant
  `RUNTIME_SEED` of section 7.6, so that one script always gives one run: the same input MUST give
  the same delivered message order, the same cap, the same outbound counts of `n0`, the same
  reporter result and the same failure result. This is a deliberate exception to the fuzzing
  guide's rule that runtime entropy comes from the input (decision, 2026-11-29). In the stream
  layout the script randomness and the runtime seed MUST be separate streams. The fixed seed
  stands after the measurement of section 14 (decision, 2026-11-29, intent 28); R22 covers the
  orders that would otherwise depend on it.

**Behaviour of the driver**

- **R11.** For every scripted proposal that a leader shows to `n0`, the driver MUST publish
  contents through the relay that the mock application's `verify` accepts, before or with the
  leader's notarize vote. The only exception is action K8.
- **R12.** Exclusion rule. The driver MUST end the run, sending nothing more, before any step in
  which `H1` or `H2` would have to act outside the honest rules of section 7.3. Section 7.4 lists
  these steps. A capped run MUST still be checked by I1 and I2 up to the cap.
- **R13.** One explicit function (the acceptance function) MUST be applied to the decoded script
  before the run starts. After it, every message that the driver will send as `Z` MUST satisfy A1
  to A6. The function MUST be the only place where these rules are decided, and it MUST live in
  the new module.
- **R20.** The acceptance function MUST repair a script that breaks A1 to A6: it drops or moves
  each offending message. It MUST NOT reject an input: every input runs. It MUST drop or move only
  a message that breaks a rule where it stands, and it MUST leave unchanged a script that already
  satisfies A1 to A6 (decision, 2026-11-29). Section 6.4 gives the rules of the repair; it MUST apply no other rule.
- **R14.** Once `n0` has blocked `Z`, the driver MUST send no further message of `Z`. Each message
  of the script that is not sent for this reason MUST be counted as lost at stage S0. This
  behaviour MUST live in the new module.
- **R15.** Every message of a scripted signer MUST be signed through that signer's own scheme
  instance. The driver MUST NOT sign as `n0`, and MUST NOT sign one signer's message through
  another signer's instance.
- **R16.** A certificate that the driver sends MUST be assembled only from votes that exist: votes
  that scripted signers signed under R15, and votes that `n0` itself sent during the run.
- **R17.** Every count, list length and time span of a run MUST have a named bound. Section 7.6
  names and sets each one, with the event that ends each wait and the result when it expires. A
  run MUST end within `MAX_RUN_TIME` of simulated time.
- **R18.** In the baseline, every message of `Z` MUST reach `n0` before the quorum of its kind is
  complete at `n0`, and before a certificate of its kind for the view reaches `n0`, so that it
  can pass stage S7.
- **R19.** Every scripted signer MUST have sent a message to `n0` before `n0` can enter a view that
  this signer leads. Otherwise `n0` skips that leader as inactive and the baseline loses the view.
- **R22.** Every message from a scripted signer to `n0` MUST have the same constant delay,
  `LINK_DELAY`, with no jitter, so that messages sent at one simulated instant reach `n0` at one
  simulated instant. Where an order of the script needs several messages to reach `n0` at the same
  instant, the driver MUST send them at one instant, in the stated order, and they MUST reach `n0`
  at one simulated instant on every runtime seed (decision, 2026-11-29, intent 28). This applies
  to the group of K12 (section 7.2). The order in which `n0` takes the messages of one group is
  not fixed by this requirement: two of them come over different links, and `n0` MAY take them in
  an order that depends on the runtime seed. For one script these MUST be equal on every runtime
  seed: the messages delivered to `n0`, each as (sender, kind, view), in their order, with the
  members of one group compared as a set; the instant of each group; the outbound counts of `n0`;
  the views for which the reporter holds a finalization; whether `n0` blocked `Z`; and the cap.
  "The instant of each group" covers only the instant at which the driver sends each message and
  the instant at which the members of one group reach `n0` together; the instant at which `n0`
  takes one message inside its own intake MAY move by up to 1 ms with the runtime seed (the poll
  order of the executor, outside the fuzz side) and is not compared.
  Not required to be equal across seeds: the order inside a group, and the payload that `n0`
  proposes in view 3, which comes from the runtime's random source, with every value that names
  it. R10 is not weakened: with `RUNTIME_SEED` one script gives one run. The links that
  `setup_network` makes have a jitter of 1 ms; the new module MAY replace the links from the
  scripted signers to `n0` through the oracle that `setup_network` returns, which changes no
  shared file.

## 4. Properties

- **P1.** Every certificate that `n0` sends is valid for the subject it names (I1).
- **P2.** `n0` reports no invalid certificate to its reporter (I2).
- **P3.** From the empty input and from every all-zero input, `n0` notarizes and finalizes every
  view (I3).
- **P4.** No message of `Z` that breaks A1 to A6 reaches `n0` (I4).
- **P5.** At least 70% of `Z`'s messages are recorded by `n0` after its admission checks (I5).

P1 and P2 are the checks of the target. P3 to P5 are properties of the harness, proven by
acceptance tests and by the gate. They are not checked inside the fuzz loop.

## 5. Files and interfaces

**Created by the build**

| Path | Holds |
|---|---|
| `consensus/fuzz/experimental/simplex/src/scripted_peers.rs` | The new module: input type, layouts, expansion and acceptance function, driver, checks, the plants for the negative controls and the two encoding controls of step 7 (selected at build time, never by the input) |
| `consensus/fuzz/experimental/simplex/fuzz_targets/exp_simplex_cert_mock_scripted_peers.rs` | The thin target file |
| `consensus/fuzz/experimental/simplex/tests/scripted_peers_acceptance.rs` | The acceptance tests. They are written from this specification alone, apart from the build of the module |

**Changed by the build:** `consensus/fuzz/experimental/simplex/Cargo.toml` (one `[[bin]]`),
`consensus/fuzz/experimental/simplex/src/lib.rs` (one module line),
`consensus/fuzz/experimental/COMPONENTS.md` (one row and one section).

**Used, unchanged**

| Item | Path |
|---|---|
| Vote admission: decode, epoch, window | `consensus/src/simplex/actors/batcher/actor.rs`, the vote and certificate branches of the receive loop |
| One vote per kind and signer; conflict blocks | `consensus/src/simplex/actors/batcher/round.rs`, `Round::add_network`, `Round::accept_vote` |
| Proposal selection, buffering, construction | `consensus/src/simplex/actors/batcher/verifier.rs`, `Verifier::add`, `Verifier::set_proposal`, `Certification::try_construct` |
| The admission window | `consensus/src/simplex/mod.rs`, `Viewport::admits_vote`, `Viewport::admits_certificate`, `Lookahead::admits` |
| Proposal intake and ancestry rule | `consensus/src/simplex/actors/voter/state.rs`, `State::set_proposal`, `State::try_verify`, `validate_parent_span` |
| Block of an equivocating leader | `consensus/src/simplex/actors/voter/actor.rs`, `block_equivocator`; `consensus/src/simplex/actors/voter/round.rs`, `add_notarization` |
| The certificate mock | `cryptography/src/certificate/mocks.rs`, `Generic` |
| Mock application, relay, reporter | `consensus/src/simplex/mocks/application.rs`, `relay.rs`, `reporter.rs` |
| Network and engine setup | `consensus/fuzz/experimental/core/src/lib.rs`, `setup_network`, `build_validator_with_reporter` |
| The two checks and their plants, as a model | `consensus/fuzz/experimental/simplex/src/proposal_switch.rs`, `OUTBOUND_LABEL`, `REPORTED_LABEL`, `Plant` |
| `FuzzRng` | `utils/src/rng.rs` |
| The timeouts of `n0` | `consensus/fuzz/experimental/simplex/src/blackout.rs`, `LEADER_TIMEOUT`, `CERTIFICATION_TIMEOUT` |

## 6. Adversary model (normative)

### 6.1 Admission stages of `n0` for the certificate mock

The certificate mock, as bound by R3, verifies in batches and does not expose the signers of a
certificate. The stages below are read from the items of section 5. For a vote:

| Stage | What `n0` does | Outcome when it fails |
|---|---|---|
| S0 | Nothing: the driver did not send the message, because `n0` had blocked `Z` (R14) or because the run was capped before the message's place (R12) | lost |
| S1 | Decodes the vote | blocks the sender |
| S2 | Compares the epoch | blocks the sender |
| S3 | Checks the view against the admission window (`Viewport::admits_vote`) | silent drop |
| S4 | Checks that the sender is a participant and is the vote's signer | blocks the sender |
| S5 | Allows one vote of each kind per signer and view: the same vote again is a duplicate; a notarize or finalize for another proposal, a nullify after a finalize, and a finalize after a nullify are conflicts | duplicate: silent drop; conflict: blocks the sender |
| S6 | Records the vote and reports it as activity | - |
| S7 | Buffers the vote for certificate construction. A notarize or finalize is buffered only for the view's selected proposal; buffered votes for another proposal are dropped when the selection changes; a vote that arrives after a certificate of its kind exists for the view is not buffered | silent drop |
| S8 | Takes all buffered votes of one kind once they can reach a quorum, and authenticates them together or, if that fails, one by one | an invalid signer is blocked |
| S9 | Sends the certificate built from that attempt | - |

A certificate that a scripted signer sends is decoded, checked for the epoch, checked against
`Viewport::admits_certificate`, skipped if `n0` already holds a certificate of that kind for the
view, and verified; an invalid one blocks the sender. A verified notarization or finalization for a
proposal other than the one the view's leader showed `n0` makes `n0` block that leader.

A proposal reaches `n0`'s voter once per view, from the leader's first notarize vote or from a
certificate. The voter checks the parent rule (`validate_parent_span`) and then asks the
application to verify the contents.

### 6.2 The Byzantine alphabet (frozen)

Each of the kinds K1 to K11 is one way in which one signed message of `Z` differs from the
baseline: which vote, which proposal, when, or how often. K12 is not a message of `Z`: it changes
the order in which honest messages reach `n0` (decision, 2026-11-29, intent 27). No message is
forged by any kind. The list is frozen: a change to it is a change to this specification and
reruns the gate.

K1 to K11 were derived from the admission rules, and the order bug was not used to choose them
(intent 8). K12 was added after the measurement of section 14 showed that the order bug needs it
on the certificate mock. For K12 the order bug is therefore not an independent control; the
encoding controls of step 7 and the second put-back bug of step 8 are the guard.

| Index | Kind | Differs in | What `Z` does in the action's view | Allowed in | Stage it meets |
|---|---|---|---|---|---|
| 0 | none | - | Nothing | - | - |
| 1 | K1 Withhold | which vote | Sends none of its baseline votes | every view | S8 without `Z` |
| 2 | K2 Nullify | which vote | Sends a nullify at the action's phase, and no finalize | every view | S6, S7 (nullify beside notarize is no conflict) |
| 3 | K3 EarlyFinalize | when | Sends its finalize at the action's phase, not after the certificate | every view | S7 before the notarization |
| 4 | K4 Reorder | when | Sends its finalize where its notarize goes, and the reverse | every view | S7 |
| 5 | K5 Delay | when | Sends its baseline votes at the start of the next view, or after the last view | every view | S7: a delayed vote that arrives after a certificate of its kind for its view is not buffered; otherwise it is buffered and is taken only if a quorum can still form. It cannot meet S3: views 1 to 3 stay inside the window for the whole run (A3) |
| 6 | K6 Duplicate | how often | Sends its previous message once more | every view | S5 duplicate |
| 7 | K7 Split | which proposal | As leader: shows proposal A to `n0` and proposal B to `H1` and `H2`, and signs B for their certificate | the view `Z` leads | selection change at S7; the accepted block |
| 8 | K8 BadContents | which proposal | As leader: publishes contents that `verify` rejects | the view `Z` leads | the voter's verify path |
| 9 | K9 ConflictingNotarize | which proposal | As leader: sends a second notarize, for the other of its two proposals | the view `Z` leads | S5 conflict (terminal) |
| 10 | K10 ConflictingFinalize | which proposal | As leader: sends a second finalize, for the other of its two proposals | the view `Z` leads | S5 conflict (terminal) |
| 11 | K11 NullifyFinalize | which vote | Sends a nullify and then a finalize, both at the action's phase | every view | S5 conflict (terminal) |
| 12 | K12 HonestFinalizationFirst | order of honest messages | Nothing as `Z`. The honest finalization reaches `n0` before the notarize votes of `H1` and `H2` (section 7.2, H6r, R22) | every view; no effect where no finalization can be built under R16 | a certificate changes the selection at S7 while `n0`'s own vote is verified |

Not in the alphabet, with the rule that excludes each: a malformed vote (S1, A1); a wrong epoch
(S2, A2); a wrong signer (S4, A1); a vote for a view outside the window (S3, A3); a vote for a
proposal that `n0` does not know, a vote for a later view included (A4); a proposal with a parent
other than the latest certified view, which cannot be formed in the one view `Z` leads; a
certificate sent by `Z`, which is not one signed message of `Z`.

### 6.3 Rules for `Z`

- **A1.** Every message of `Z` MUST decode, MUST be signed by `Z` under R15, and MUST name `Z` as
  its signer.
- **A2.** Every message of `Z` MUST carry the epoch of the run.
- **A3.** Every vote of `Z` MUST be for view 1, 2 or 3, and MUST be sent while
  `Viewport::admits_vote` admits that view at `n0`. Read from `Lookahead::admits`: at term length
  one, views up to three above `n0`'s current view are admitted, and a view at or below the
  current view is admitted while it is retained. The fuzz core sets `view_retention` to 10
  (`consensus/fuzz/experimental/core/src/lib.rs`), so every view of a run is inside the window at
  every point of the run, and no message of a schedule can meet S3.
- **A4.** A notarize or finalize of `Z` MUST name a known proposal. As leader, `Z` MAY make at
  most two proposals known in its view (K7, K9, K10).
- **A5.** A terminal message MUST NOT be sent before any other message of `Z` that the script
  holds, in any view. At most one terminal message is sent in a run.
- **A6.** `Z` MAY send any message that the alphabet produces and A1 to A5 allow, in any view and
  phase, any number of times within the bounds of R17.
- **A7.** After K7, `n0` blocks `Z` when the honest certificate for the other proposal arrives.
  This is accepted (decision, 2026-11-29): `Z` is silent for the rest of the run (R14), and the
  lost messages count against P5.

`Z` MUST NOT do anything else. In particular `Z` MUST NOT send a certificate, MUST NOT answer a
resolver request, and MUST NOT change what `H1` and `H2` send, except through K7. K12 is not an
act of `Z`: it changes only the order in which messages of `H1` and `H2` reach `n0`.

### 6.4 From a script to a schedule (normative)

The driver MUST expand a script to one message schedule of `Z` by the rules of this section and
by no other rule. The same script MUST always give the same schedule.

**Places.** A place is a point of one view's timeline (section 7.2). In time order inside a view:
`p0`, `prop`, `p1`, `vote`, `p2`, `p3`, `final`. `p0` to `p3` are the phases 0 to 3. `prop` is
where the leader's notarize vote goes. `vote` is where the notarize votes of the scripted signers
that do not lead go. `final` is where the finalize votes go. The places of view 1 come before
those of view 2, and those of view 2 before those of view 3. The place `after` follows every
place of view 3.

**Plan.** `Z` has one plan per view: three slots and one list. A slot is present, with a place,
or absent.

| Part | Holds | In the baseline |
|---|---|---|
| `N` | `Z`'s notarize vote for the view's proposal. In the view that `Z` leads this is its first proposal, A | present, at `prop` in the view `Z` leads and at `vote` in the other views |
| `F` | `Z`'s finalize vote for the same proposal | present, at `final` |
| `U` | `Z`'s nullify vote | absent |
| `X` | extra messages of `Z`, each with a place | empty |

**Actions.** The actions MUST be applied one by one, in script order, each to the plan of its own
view `v`. `q` is the action's phase, and `(v, q)` is the place of phase `q` in view `v`. An action
whose kind is not allowed in its view (section 6.2) has no effect. A slot that an action made
absent stays absent for every later action; K11 is the one exception. The order of application
is the only precedence between two actions.

| Kind | Effect on the plan of view `v` |
|---|---|
| none | No effect |
| K1 | `N` and `F` become absent |
| K2 | `U` is placed at `(v, q)`. `F` becomes absent |
| K3 | If `F` is present, it is placed at `(v, q)`. Otherwise no effect |
| K4 | If `N` and `F` are both present, they exchange their places. Otherwise no effect |
| K5 | Each of `N` and `F` that is present is placed at `p0` of view `v + 1`, or at `after` when `v` is 3 |
| K6 | One copy of the previous message is appended to `X` at `(v, q)`. The previous message is the last message of `Z`, in schedule order, that the plans of all views hold at or before `(v, q)` at the moment this action is applied. If there is none, no effect |
| K7 | `Z` has a second proposal, B, in this view. `N` and `F` are not changed and name A. `H1` and `H2` are shown B. `Z`'s notarize and finalize votes for B go to `H1` and `H2` only; they are not messages to `n0` and are not in the schedule. A second K7 in the view has no effect |
| K8 | The contents published for A are contents that `verify` rejects. No slot changes |
| K9 | A notarize vote of `Z` for B is appended to `X` at `(v, q)`, with contents published under R11. Without K7, B is a second proposal of `Z` that this vote alone shows |
| K10 | A finalize vote of `Z` for B is appended to `X` at `(v, q)` |
| K11 | `U` is placed at `(v, q)`. `F` is placed at `(v, q)`, and is present again if it was absent |
| K12 | The view is marked "finalization first" (section 7.2). A second K12 for the view has no effect. No slot changes |

**Schedule.** The schedule holds every present slot and every entry of `X` of all three plans,
ordered by place. Messages at one place are ordered by the view they vote in, lower first; then
`N`, `U`, `F`; then the entries of `X` in the order in which they were appended. A vote placed in
a later view keeps its own view in its contents. Whatever its place towards `n0`, every vote of a
plan is given to `H1` and `H2` at the end of the proposal step of its view (R16); under K7 these
are `Z`'s notarize and finalize votes for B, which always exist for `H1` and `H2`. The votes
that `Z` gives to `H1` and `H2` exist whether or not `n0` has blocked `Z`: R14 stops only the
messages to `n0`.

**Repair (R20).** The acceptance function walks the schedule in order. For each message it
applies the first of these rules that the message breaks where it stands, and it repeats the walk
until no message breaks a rule.

1. A4. A notarize or finalize that names a proposal which is not yet known at its place is moved
   to directly after the first later message, of any signer in the planned timeline of section
   7.2, that makes the proposal known. If there is no such message, it is dropped. In views 2 and
   3 that message is the leader's notarize vote, so the moved message stands directly after the
   proposal step. In view 1 it is the earlier of: a later leader's notarize vote of `Z` for that
   proposal; and the honest certificate that names it. A message that waits for the honest
   certificate stands directly after the group of K12 and the notarization that follows it, when
   the view is marked by K12 and its finalization can be built from the votes of the scripted
   signers; otherwise it stands directly after the honest notarization of step 4. If K12 then has
   no effect at run time, it is sent directly after the notarization of step 4. Messages moved to
   one point keep their schedule order.
2. A5. A terminal message is the second of two messages of `Z` for one view that conflict at S5:
   a notarize after a notarize for another proposal, a finalize after a finalize for another
   proposal, a nullify after a finalize, or a finalize after a nullify. The first terminal
   message that the walk finds is the kept one, and it stays the kept one for the rest of the
   repair, whatever later moves do to the order. If it stands before another message of `Z`, it
   is moved to `after`, behind every other message of `Z`. Every other terminal message is
   dropped.
3. A terminal message makes no proposal known: `n0` refuses it at S5. A leader's notarize vote
   that is the kept terminal message is therefore never "the message that makes the proposal
   known" of rule 1.
4. A1, A2 and A3 cannot be broken by a schedule built under this section: the driver signs every
   message as `Z`, with the epoch of the run, for view 1, 2 or 3.

The repair MUST end for every script, and the schedule after it MUST satisfy A4 to A6. Rules 2
and 3 fix the kept terminal message and take it out of rule 1, so every other message moves
later at most to a point where its proposal is known, or is dropped. Example: K8 with K9 at phase
0 in view 1. The notarize for B stands at `p0`, so `N` is the second notarize and the terminal
message; it moves to `after`. `F` names A, which no other message makes known (under K8 the honest signers do not notarize A), so `F` is dropped.
Without rule 3, `F` would follow `N`, and `N` would then have to move behind `F`, without end.

**What I5 counts.** I5 counts the messages in the schedule after the repair. Counted, each once:
every present slot, at its baseline place or at a moved place; every entry of `X`, a K6 copy
included; every such message that the driver does not send, because `n0` blocked `Z` (R14) or because the
run was capped before its place (R12); both stand at stage S0. Not counted: a slot that an action made absent; a message that the repair dropped (their
number MUST be reported beside the share); `Z`'s votes for B to `H1` and `H2` under K7; any
message of `H1` or `H2`. Section 8 gives each counted message one outcome: recorded, or not
recorded at a named stage.

**Cases for the acceptance tests.** Each script below is for view 2, which `Z` does not lead. It
is written in script order, `Kn@q` being kind `Kn` at phase `q`.

| Script | Messages of `Z` for view 2 after the repair |
|---|---|
| K2@1, K3@2 | `U` at `p1`; `N` at `vote` |
| K3@2, K2@1 | The same as the row above |
| K1, K3@1 | None |
| K4, K5 | `N`, then `F`, at `p0` of view 3 |
| K5, K4 | The same as the row above |
| K2@1, K6@1 | `U`, then a copy of `U`, at `p1`; `N` at `vote` |
| K3@0 | `F` directly after the leader's notarize vote; `N` at `vote` |
| K1, K11@2 | `U` at `p2`; `F` at `after`, behind every other message of `Z` |

## 7. Run structure

### 7.1 Roles

Leaders follow the engine's own round-robin elector for term length one.

- **R21.** `Z` MUST lead view 1, an honest signer MUST lead view 2, and `n0` MUST lead view 3
  (decision, 2026-11-29). `H2` names the honest signer that leads view 2; `H1` leads no view.

### 7.2 One view

Between two sends the driver waits `STEP_GAP`. Every wait below is named in section 7.6.

1. `p0`: the schedule's messages at `p0`.
2. `prop`: the proposal. A scripted leader publishes the contents (R11) and sends its notarize
   vote; for `Z` this is `N`, if the schedule holds it there. In the view that `n0` leads, the
   driver waits for `n0`'s own notarize vote (`PROPOSAL_WAIT`).
3. `p1`: the schedule's messages at `p1`. Then `vote`: `Z`'s `N`, if the schedule holds it there,
   and after it the notarize votes of the honest signers that do not lead. In view 1 the vote
   of `H2` MUST be sent before the vote of `H1`: `n0` must have heard `H2` before view 2 (R19).
4. `p2`: the schedule's messages at `p2`. Then, if a notarization can be built under R16, one
   honest signer sends it (H3r). Otherwise the honest signers send nullify votes (H4r).
5. `p3`: the schedule's messages at `p3`. Then `final`. After a notarization: `Z`'s `F`, if the
   schedule holds it there, then the honest finalize votes, then the honest finalization from one
   honest signer if one can be built under R16 (H6r). After nullify votes: the schedule's
   messages at `final` are sent in this case too, then the driver waits `TIMEOUT_WAIT`, and one honest signer sends a nullification if one can be built under R16.

R18 and R19 constrain the order of these steps in the baseline.

**A view marked by K12** (intent 27). K12 changes the order in which honest messages are
delivered to `n0`. It does not change what an honest signer signs or sends, and no message is
forged. P is the proposal that `H1` and `H2` notarize in the view: B under K7, the view's proposal
otherwise.

1. Step 3 runs up to `Z`'s `N`. The notarize votes of `H1` and `H2` are signed but are not yet
   delivered to `n0`.
2. The driver waits for `n0`'s own notarize vote for this view (`NOTARIZE_WAIT`).
3. The scripted signers hold each other's votes (section 6.4), so `H1` and `H2` hold a
   notarization of P as soon as three notarize votes for P exist under R16. Each then signs its
   finalize vote for P (H3r). `n0` is not needed for this, and nothing is delivered to `n0`.
4. If the finalize votes of `H1`, `H2` and `Z` for P exist, the driver delivers one group to `n0`
   under R22, in this order: the honest finalization of P, the notarize vote of `H1`, the notarize
   vote of `H2`. `Z`'s finalize vote for P exists when `F` is present in the plan of the view, or
   under K7.
5. After the group, the notarization of P is delivered to `n0`. The view then continues at step 4
   of the list above with `p2`, without a second notarization, and step 5 sends no second
   finalization.
6. If `NOTARIZE_WAIT` expires, or the finalization of point 4 cannot be built, K12 has no effect
   in this view: the held notarize votes are delivered at once, and the view continues at step 4.

The phase of a K12 action is not used.

### 7.3 Honest rules for `H1` and `H2`

- **H1r.** An honest signer notarizes in a view at most once, and only the proposal that the
  view's leader showed it, and only if the mock application would accept that proposal's contents.
- **H2r.** An honest signer that leads proposes one proposal, on the latest view for which the
  driver holds a notarization (or on genesis), and shows it to every participant.
- **H3r.** An honest signer sends a notarization as soon as one exists under R16 for the proposal
  it notarized, and then sends its finalize vote for that proposal. The driver delivers honest
  messages to `n0` in the order in which they were sent, with one exception: in a view marked by
  K12 the notarization and the notarize votes of `H1` and `H2` reach `n0` after the honest
  finalization, in the order of section 7.2. The honest signers learn the notarization from each
  other's votes, not from `n0`.
- **H6r.** An honest signer sends a finalization as soon as one exists under R16 for the proposal
  it voted to finalize (decision, 2026-11-29, intent 27). It assembles it only from finalize
  votes that exist; it forges none. In the baseline this is after the finalize votes of the view
  (R18); with K12 it is before its own notarize vote reaches `n0`.
- **H4r.** Without a notarization for the view, an honest signer sends a nullify vote, and nothing
  more in that view.
- **H5r.** In the view that `n0` leads, an honest signer votes for the proposal that `n0` sent.

`H1` and `H2` are not claimed to behave as honest engines (decision, 2026-11-29). No check MAY
depend on it (G4).

### 7.4 Known gaps of the honest rules, and where the run is capped

| Gap | A real engine | The honest rules | Cap (R12) |
|---|---|---|---|
| E1 | Leaves a view only on a certificate | Have no step when a view ends with neither a notarization nor a nullification under R16 | The run ends after that view |
| E2 | Moves on any certificate, one from `n0` included | Follow their own timeline | The run ends when `n0` sends a certificate for a view that contradicts the driver's outcome for it (a nullification where the driver holds a notarization, or the reverse) |
| E3 | Checks the ancestry of a proposal | Accept `n0`'s proposal as shown | The run ends when `n0`'s proposal names a parent other than the driver's latest notarized view |
| E4 | Times out and nullifies when a leader is silent | Wait `PROPOSAL_WAIT` for `n0`'s proposal | The run ends when `PROPOSAL_WAIT` expires in the view that `n0` leads |
| E5 | Answers resolver requests | Never answer | None: an unanswered request can end in E1 |
| E6 | Withholds a finalize after its own nullify | H4r sends nothing after a nullify | None needed: the rule already withholds |

The acceptance tests MUST show cap E1 with one script that reaches it: K8 with K9 at phase 0, both
in view 1, ends view 1 with neither a notarization nor a nullification. The gate MUST report the
share of capped runs and the number of runs per cap.

E2, E3 and E4 are not reached in this target, as far as a search shows (measured, 2026-11-30):
every script of one and two actions (24,492), 2,000 random scripts and 10,856 gate inputs reach
no cap other than E1 in view 1. This is a search result and not a proof. The caps E2 to E4 MUST
stay in the driver as guards. No acceptance test with a script is required for them. A run that
reaches E2, E3 or E4 MUST be reported by the gate with its input, because it shows a state that
this section did not expect.

### 7.5 Layout comparison and selection rule

Both layouts are measured on the same scheme and alphabet before acceptance. The stream layout
qualifies only if it is no worse than the direct layout on every one of these points:

1. the number of seeds that catch the order bug (step 6 of section 10);
2. the number of seeds that catch it under each encoding control (step 7);
3. the recorded share on the clean corpora and on the random sample (step 9);
4. the median of the edit distance after one one-byte mutation;
5. the 95th percentile of that edit distance.

For points 4 and 5 the statistic is fixed here, before the comparison: 5,000 base inputs per
layout from one recorded seed, each with a length drawn uniformly from 1 to 8 bytes and uniform
bytes; one mutation per base input, which replaces one uniformly chosen byte by a different
uniformly chosen value; the edit distance between the scripts that the two inputs decode to,
before the acceptance function.

A layout whose recorded share fails step 9 on either set is rejected, whatever the other points
say. If the stream layout does not qualify, the direct layout is shipped.

### 7.6 Named bounds (frozen)

These values are fixed here, before the build and before any gate run. A change to one of them is
a change to this specification and reruns the gate.

| Name | Value | A wait ends when | When it expires |
|---|---|---|---|
| `RUNTIME_SEED` | 1 | - | - |
| `MAX_ACTIONS` | 12 actions | - | Later input bytes are ignored (R6) |
| `MAX_Z_MESSAGES` | 30 messages in one schedule | - | Cannot be passed: 6 baseline votes, and at most 2 messages for each of 12 actions |
| `LINK_DELAY` | 10 ms, no jitter, from every scripted signer to `n0` (R22) | - | - |
| `STEP_GAP` | 40 ms between two sends of the driver | The time has passed | The next send |
| `PROPOSAL_WAIT` | 400 ms | A scripted signer receives `n0`'s notarize vote for the view that `n0` leads | The run is capped (E4) |
| `NOTARIZE_WAIT` | 400 ms | A scripted signer receives `n0`'s notarize vote for the view | K12 has no effect in this view (section 7.2) |
| `TIMEOUT_WAIT` | `n0`'s leader timeout plus 300 ms | The time has passed | The nullification step of the view |
| `SETTLE_WAIT` | 2,000 ms, at the end of a run and at a cap | The time has passed | I2 is read |
| `MAX_RUN_TIME` | 30 s of simulated time | - | A defect of the harness: the driver panics (C4) |

`PROPOSAL_WAIT` and `NOTARIZE_WAIT` end at a look of the driver: the driver looks for `n0`'s vote
once per `STEP_GAP`, counted from the start of the wait, and the wait ends at the first look that
finds the vote, at most one `STEP_GAP` after the later of the vote's arrival and the start of the
wait; the values of both bounds are unchanged.

`n0` runs with a leader timeout of 1 s and a certification timeout of 2 s, the values of the
sibling targets (`LEADER_TIMEOUT` and `CERTIFICATION_TIMEOUT` in
`consensus/fuzz/experimental/simplex/src/blackout.rs`). The bounds on participants, views and term
length are in R4.

## 8. Invariants

| Id | Must hold | Measurement point | From |
|---|---|---|---|
| I1 | Every certificate that a scripted signer receives from `n0` decodes and verifies for the subject it names | At each receipt, on the certificate channel of each scripted signer | P1; intent 17 |
| I2 | `n0`'s reporter has counted zero invalid certificates | At the end of the run, after `SETTLE_WAIT`; also at a cap, after `SETTLE_WAIT` | P2; intent 17 |
| I3 | For the empty input and for all-zero inputs of every length up to `MAX_ACTIONS`: `n0`'s own outbound counters show three notarize votes and three finalize votes, and its reporter holds a finalization for views 1, 2 and 3 | Acceptance test, at the end of the run | P3; intent 12 |
| I4 | For every decodable script, the message list after the acceptance function satisfies A1 to A6, and a script that already satisfies them is unchanged (R20) | Acceptance test over the acceptance function alone, on at least 100,000 random scripts and on every script of one and two actions | P4; intent 10 |
| I5 | Recorded messages of `Z` divided by all counted messages of `Z` (section 6.4, "What I5 counts"), S0 included, is at least 0.70 | The gate (step 9), separately on each of the two input sets, by the rules below | P5; intents 19 and 29 |

I1 and I2 run in every fuzz execution. Neither needs a bound on faulty signers: `n0` builds a
certificate only from votes it authenticated itself. I3, I4 and I5 are not fuzz-loop checks.

For I5, every counted message of `Z` (section 6.4) gets exactly one outcome: recorded, or not
recorded at a named stage. Decision, 2026-11-30 (intent 29): the share of intent 19 counts the
messages of `Z` that `n0` recorded after its admission checks.

**The observation.** `n0`'s reporter holds one record per vote, with the signer, the view, the
kind and the proposal. Read from the items of section 5:

- `Round::accept_vote` in `consensus/src/simplex/actors/batcher/round.rs` reports a vote directly
  after the vote record accepts it: "self.reporter.report(activity);". A duplicate and a
  conflicting vote return before this line and are not reported as a vote.
- It reports before it hands the vote to `Verifier::add`. For a vote from the network the record
  is therefore written after admission (S1 to S5) and before batch verification (S8). After a
  batch is verified `n0` writes nothing for one vote (`Actor::process_view` in
  `consensus/src/simplex/actors/batcher/actor.rs`).
- A vote for a view outside the window is dropped before `Round::add_network` is called, with no
  block: "if !self.viewport(finalized, current.view).admits_vote(view) { continue; }" in the vote
  branch of the receive loop of the same `actor.rs`.
- The mock reporter (`consensus/src/simplex/mocks/reporter.rs`, `report`) checks the signature of
  the vote and stores the signer's key under the view and the proposal's payload, in `notarizes`,
  `nullifies` or `finalizes`.

The record proves that `n0` admitted and recorded this one vote. It does not prove that `n0`
buffered it (S7) or verified it (S8). Every message of `Z` is validly signed by construction (A1,
R15).

**Outcome of a counted message of `Z`.** A step is one send of the driver followed by `STEP_GAP`
(section 7.2). The driver reads the reporter's records of `Z` and the blocker's list before and
after the step of each message of `Z`. The record of a vote is the entry for (`Z`, the vote's
view, its kind, its proposal). The first rule that applies gives the outcome.

1. The driver did not send the message: not recorded, S0. The reason is one of two, and each has
   its own row: `n0` had blocked `Z` (R14), "S0 blocked"; or the run was capped before the
   message's place (R12), "S0 capped" (decision, 2026-11-30).
2. The record was present before the step: not recorded, S5 (duplicate). The message is a second
   copy of a recorded vote (K6).
3. The record is absent before the step and present after it: recorded, S6.
4. The record is absent after the step, and the blocker lists `Z` after the step and not before:
   not recorded, at S1, S2, S4 or S5 (conflict), as section 6.1 gives for the message.
5. Otherwise the message was dropped in silence: not recorded, S3.

Every counted message has exactly one of these outcomes; there is no unmeasured case. By A1 to A3
the rows S1, S2, S3 and S4 are expected to be zero on an unplanted build, and the gate reports
them.

**The stage table.** For each input set the gate MUST report the number of counted messages of
`Z` per row: S0 blocked, S0 capped, S1, S2, S3, S4, S5 conflict, S5 duplicate, S6 recorded. S7 to S9 have no row:
`n0` keeps no record for one vote after S6.

**The share.** The recorded share is the number of recorded messages (rule 3) divided by the
number of counted messages, over all runs of one input set.

**The negative control of I5.** A plant in the driver, selected at build time, changes only the
view that a vote of `Z` is sent for. It changes no schedule, no honest message, no check and no
rule of the repair, so the counted messages are the same. The votes that `Z` gives to `H1` and
`H2` (section 6.4) are not changed.

1. `N` at `prop` in the view that `Z` leads is sent unchanged. It carries the proposal, and
   without it `n0` cannot vote in that view.
2. Every other vote of `Z` in the schedule is signed by `Z` and sent for view `PLANT_VIEW`
   (1,000) in place of its own view, at its own place, with nothing else changed. `n0` is never
   above view 4 in a run, and the window ends three views above `n0`'s current view (A3), so
   `Viewport::admits_vote` rejects the vote and `n0` drops it in silence: no record, no block.
   Rule 5 gives "not recorded, S3".
3. The plant does not look at certificates. A vote whose kind has no honest certificate in its
   view (for example a nullify of `Z` in a view that ends with a notarization, or a notarize of
   `Z` in a view that ends with a nullification) is treated as every other vote: it is sent for
   `PLANT_VIEW`, it is not dropped by the driver, it is not delayed, and no certificate is added.

Expected with the plant: at most one message of `Z` per run is recorded, the one of point 1, so
the recorded share is below 70% on each input set (1 of 6 in the baseline), and the planted
votes stand in the S3 row. I1 and I2 still hold, because `n0` builds every certificate from its
own vote and the votes of `H1` and `H2`. I3 still holds for the same reason. I4 is a test of the
acceptance function alone, and the plant acts after it. Only I5 fails. The plant breaks A3 and
R18 on purpose, so their tests are not part of this control.

## 9. Out of scope

| Not covered | Excluded by |
|---|---|
| Restarts of `n0`; marshal; a fourth view; stable terms | R4, R5; intent 7 |
| Other signing schemes | R3; intent 4 |
| Real engines as the honest peers; agreement between engines | R5; intent 7 |
| Audit checks on `n0`'s own votes; a check that skipped views are nullified; a progress check | intent 17 |
| Messages that `n0` rejects at S1 to S4 | A1 to A3; intent 2 |
| Certificates sent by `Z`; resolver answers | section 6.2, section 6.3 |
| Any other reorder of honest messages; any forged message | K12, R16; intent 27 |
| Runtime entropy from the input | R10; intent 15 |

## 10. End-to-end verification

Steps 1 to 10 make acceptance. Step 11 is information. "Pinned nightly" is the `nightly` entry of
`.github/toolchains.toml`. Steps 5 to 9 start from an empty corpus and use libFuzzer's default
flags with only `-max_total_time=300` and `-seed=<1..5>` added, five seeds per row. Every row
reports the set of input-length limits that each run reached.

| Step | Command or action | Result to see | Proves |
|---|---|---|---|
| 1 | `git status --porcelain` limited to production paths and to `consensus/fuzz/experimental/core/` | No change | R1 |
| 2 | Read the target file | Only the typed entry | R2 |
| 3 | `just clippy -p commonware-consensus-fuzz-simplex` and `just check-fmt` | Clean | - |
| 4 | `just test -p commonware-consensus-fuzz-simplex scripted_peers` | All pass: I3; I4; the eight cases of section 6.4, and for every pair of kinds K1 to K12 in one view that two runs of the expansion give the same schedule; cap E1 with the script of section 7.4; R8 for both layouts; R10 (the baseline, the script K7 and K12 in view 1, and the script K2@1, K6@1 in view 2 with K11@2 in view 3 are each run twice with `RUNTIME_SEED`: the delivered message order, the cap, the outbound counts of `n0`, the reporter result and the failure result are equal); R14; R15; R17 (each wait of section 7.6 ends on its event and gives its stated result on expiry); R18; R19; R20 (a failing script is repaired and runs, a passing script is unchanged); R21; K12 and H6r (with K12 the honest finalization reaches `n0` before the notarize votes of `H1` and `H2`, and the notarization after them; where no finalization can be built the run equals the run without K12); R22 (the links from the scripted signers to `n0` have no jitter; with K7 and K12 in view 1, on 40 runtime seeds set by the test, the three messages of the group reach `n0` at one instant and every item that R22 lists as equal is equal; the order inside the group and `n0`'s payload of view 3 are not compared). One negative control per invariant: a plant at the observation boundary that makes exactly I1 fail, and one for I2; a baseline with one honest signer silent that makes the I3 test fail; a raw script with a terminal message first that makes the I4 test fail | I1 to I4, R8, R10, R12 to R22, H6r, section 6.4 |
| 5 | Unchanged code, 5 seeds | 5 of 5 with no failure | P1, P2 |
| 6 | Order bug put back. Its order: `Z` shows proposal A to `n0` (K7), the honest finalization of proposal B arrives, then the honest notarize votes for B (K12). First, once: the script of these two actions in view 1 is replayed on the put-back build and on unchanged code, with `RUNTIME_SEED`. This replay is the control of the row in both directions. Then 5 seeds with no fixed opening steps | The replay fails on the put-back build and passes on unchanged code (R22); if either does not hold, the row fails and no fuzz run counts. At least 3 of 5 seeds end in a failure. A panic of `n0` counts as a catch, as do I1 and I2 (decision, 2026-11-29, intent 26): on the certificate mock the order bug ends in a panic of `n0` and in no invalid certificate | G1, G6, R22 |
| 7 | Step 6 again under two encoding controls, both frozen here before any gate run. (a) Shuffled bytes: every input byte `b` is replaced by `(73 * b + 41) mod 256` before decoding; this is a permutation of the byte values, and in the stream layout it is applied to every byte, the count byte included. (b) Neutral default: the kind index is `(b + 6) mod 13` in place of `b mod 13` (stream layout: `(d + 6) mod 13` for the drawn index `d`); view and phase are as in R6. Under (b) a zero byte decodes to K6 at phase 0 of view 1, which has no effect because `Z` has no earlier message, so an all-zero input still runs the baseline; "no action" moves to the byte values with `b mod 13 = 7`. Under (a) a zero byte decodes to K2 at phase 1 of view 1, and only the empty input is the baseline. R8 is a requirement of the shipped mapping, not of the control builds. Plus the blind rate: 3,000 random inputs on the put-back build | At least 3 of 5 for each control; every crash input reported with its decoded script; the blind rate reported | G6 |
| 8 | A second put-back bug that violates I1 or I2, chosen independently of the target design, with its plant and trigger frozen before the build is checked. A panic of `n0` does not count in this row (intents 18 and 26; section 14). The bug MUST be reachable on the certificate mock through `n0`'s own verified votes: on the batch path a vote of a peer is not verified before a quorum of its kind is buffered (S7, S8), so a bug that needs an early verified vote of a peer cannot fire there; 5 seeds | At least 3 of 5. If fewer: the general target stops, and a separately named regression target for the order bug is decided on its own | G1 |
| 9 | The stage table of I5 (section 8) on the corpora of step 5 and on 2,000 random inputs (lengths uniform from 1 to 8 bytes, one recorded seed). Then the negative control of I5 (section 8) on the same two sets, on a build with the plant | Recorded share at least 70% on each set. Reported: the stage table (S0 blocked, S0 capped, S1, S2, S3, S4, S5 conflict, S5 duplicate, S6 recorded), the number of messages the repair dropped, and the share of capped runs. With the plant: the recorded share is below 70% on each set, the planted votes stand in the S3 row, and the tests of I1 to I4 and step 5 pass on the planted build; if the planted share reaches 70%, or one of those tests fails, step 9 fails. For information: the share without K6, and the share on the random sample with the acceptance function switched off | I5, P5 |
| 10 | Steps 5 to 7 and 9 for the other layout, and the edit-distance statistic of section 7.5 for both | The layout of R9 is the one that the selection rule gives | R9, G5 |
| 11 | Information only: steps 5 and 6 with the runtime seed derived from a tagged hash of the input, and nothing else changed | Reported apart. It cannot turn a failed step 5 or 6 into a pass | intent 16 |

A short smoke run (`just fuzz consensus/fuzz/experimental/simplex 60`, or the target alone for 60
seconds) MUST show no crash, hang or out-of-memory, and MUST report executions per second.

After the target has run for one week on the continuous fuzzing service, the input lengths, the
corpus lengths and the recorded share on the merged corpus are read once. This reading is
information: the local gate alone decides acceptance and completion (decision, 2026-11-29).

**What a green gate does not show** (intent 21): that the fuzzer finds an order bug nobody wrote
down; that the order bug is caught through its first known trigger, an early verified vote of a
peer, which the certificate mock cannot reach (section 14); reach beyond the input-length limit; anything about other signing schemes, restarts or
marshal; agreement between several real engines; that coverage guides the search better than
random choice.

## 11. Construction rules (normative)

A failure counts as a defect of `n0`, and not of the harness, only when all of these hold:

- **C1.** Every message that reached `n0` was signed under R15, and every certificate was
  assembled under R16.
- **C2.** No production file differs from the tested revision, except the put-back bug of a gate
  row.
- **C3.** The failing input replays to the same failure on the same build.
- **C4.** The failure is I1, I2, or a panic inside `n0`'s tasks. A panic in the driver is a defect
  of the harness.

The behaviour of `H1` and `H2` is not a condition: a failure stands even if they broke the honest
rules, because I1 and I2 hold for any behaviour of the scripted signers (G4).

## 12. Choices made

These were not decided in the intents file. Each is stated as it is.

| Choice | Value | Reason |
|---|---|---|
| `PLANT_VIEW` = 1,000 | section 8 | Far above the highest view that the window admits in a run of three views; the drop is silent, so the control tests the reading of the record and not a block |
| The byte mapping of the direct layout | R6 | One byte, one action; zero is "no action", which gives R8 by construction |
| The count field of the stream layout | R7 | Intent 14 asks that it be stated; zero bytes give count zero |
| `MAX_ACTIONS` | 12 | A bound is required (R17); the measured input-length limit of 300-second runs was far below it |
| The locality sample | section 7.5 | Intent 14 asks that sample size and mutation method be fixed before the comparison |
| The random sample of step 9 | lengths 1 to 8 bytes | Covers the lengths the fuzzer reached in 300-second runs |
| Certificates of `Z` are not in the alphabet | section 6.2 | Intent 8 names "one signed message of `Z`" |
| A panic inside `n0` is a failure | Definitions, C4 | The base oracle of any fuzz target; it is not a third check |
| K12 takes index 12; the byte mapping uses 13, not 12 | R6, section 6.2 | The indexes of K1 to K11 do not move; 13 kinds, 3 views and 4 phases still fit one byte |
| Where K12 acts in a view, and that its phase is not used | section 7.2 | The order of intent 26 needs `n0`'s own notarize vote first, so K12 acts after the proposal and `NOTARIZE_WAIT` |
| K12 has no effect where no finalization can be built | section 7.2, R16 | Intent 27 forbids a forged message; a certificate needs three finalize votes that exist |
| In the baseline the honest finalization follows the finalize votes | R18, H6r | Otherwise `Z`'s baseline finalize vote is not buffered (S7) and can never be verified |
| The two rules added to the repair (the kept terminal message is fixed; it makes no proposal known) | section 6.4 | Without them the repair of some scripts does not end. Both follow from what `n0` does: it refuses a conflicting vote at S5 |
| No script is required for the caps E2 to E4 | section 7.4 | A search over 37,348 scripts and inputs reached none of them |
| The single replay before the runs of step 6 | section 10 | It shows R22 on the fixed seed before any fuzz time is spent |
| How actions compose | section 6.4 | One rule for every pair: script order, and a removed vote stays removed. K11 restores `F` because its purpose is the nullify-and-finalize conflict |
| How the repair moves and drops | section 6.4 | R20 asks for a repair; the rules are the smallest that satisfy A4 and A5 and leave a passing schedule unchanged |
| What I5 counts | section 6.4 | A message dropped by the repair is not sent, so it is reported apart. How the share is measured is a decision (intent 29), not a choice |
| The negative control of I5 | section 8, step 9 | A late vote is still recorded, so lateness cannot be the plant. A vote for a view outside the window is the one way to make `n0` refuse a validly signed vote of `Z` without a block. It needs no certificate, so it is the same for every vote kind. `Z`'s proposal vote stays, so the baseline and the two checks still hold |
| `RUNTIME_SEED` = 1 | section 7.6 | Fixed in the first prototype, before the order of step 6 was known. With link jitter that order did not fire on this seed, so the value is not fitted to the gate |
| The time bounds | section 7.6 | The values of the measured prototype, in which the baseline finalized all three views |
| Constant delay on every link from a scripted signer to `n0`, not only for K12 | R22 | One rule; two messages sent at one instant then never arrive in a seed-dependent order |
| Encoding control (a): `(73 * b + 41) mod 256` | step 7 | An odd multiplier gives a permutation; zero does not map to "no action" |
| Encoding control (b): `(b + 6) mod 13`, default kind K6 | step 7 | K6 at the first place of a run has no effect, so the default stays neutral while every kind moves to other byte values |

## 13. Traceability to the intents file

| Intent | Ids | Intent | Ids | Intent | Ids |
|---|---|---|---|---|---|
| 1 | section 1, G1 | 8 | section 6.1, 6.2, 6.4 | 15 | R10, step 4 |
| 2 | G2, A1 to A4, P5 | 9 | section 7.3, 7.4, R12 | 16 | R10, step 11 |
| 3 | R1 | 10 | R13, R20, A1 to A5, section 6.4, I4 | 17 | P1, P2, I1, I2, section 9 |
| 4 | R3, section 14 | 11 | A7, R14 | 18 | steps 4 to 8, section 14 |
| 5 | R4 | 12 | R8, I3 | 19 | I5, P5, G2, section 6.4, section 8, step 9, section 7.5 |
| 6 | R5, section 7.1 | 13 | R2 | 20 | step 9, section 10 |
| 7 | section 9 | 14 | R6, R7, R9, section 7.5, step 10 | 21 | section 10 |
| 22 | section 14 | 23 | R20, I4 | 24 | R21 |
| 25 | R3, section 14 | 26 | Definitions (order bug), step 6, C4 | 27 | K12, H3r, H6r, R16, section 7.2 |
| 28 | R10, R22, section 7.6 | 29 | I5, P5, section 8, step 9, Definitions (recorded) | | |

## 14. Open questions

No question is open. Questions 1 and 2 are closed and kept here as history.

**Question 1 (closed). Can the order bug be reached on the certificate mock?** Intent 4 fixes a
scheme that verifies in batches. Intent 10 allows only validly signed messages of `Z`. Intent 18
requires the order bug on 3 of 5 seeds. In `Certification::try_construct` a network vote stays
unverified until the buffered votes of its kind can reach a quorum, and `Verifier::set_proposal`
drops unverified votes for another proposal when the selection changes. The first known trigger of
the order bug needs a vote of a peer that was verified before the selection changed.

1. Decision, 2026-11-29 (intent 22): this is measured before the build.
2. Measured: with the order bug put back, its first known trigger (K7, then an early finalize vote
   of `Z`) does not fire on the certificate mock. The stale vote waits unverified and is dropped.
3. Decision, 2026-11-29 (intent 25): the certificate mock stays the scheme (R3). The order-bug row
   uses a put-back order bug that the certificate mock can reach.
4. Measured: the same put-back fires through another order, in which `n0`'s own notarize vote is
   the stale vote. A vote that `n0` built itself is verified at once. On the certificate mock the
   result is a panic of `n0` where a verified quorum is assembled; no invalid certificate is sent.
   The order fired on 22 of 40 runtime seeds, and on none of 40 with unchanged code.
5. Decisions, 2026-11-29 (intents 26 to 28): step 6 uses this order, and a panic of `n0` counts;
   the script may reorder honest messages (K12) and the honest signers send the finalization they
   can build (H6r); the fixed runtime seed stands, and the driver delivers together the messages
   that must arrive at the same instant (R22).

Replaced by these decisions: the first trigger as the order of step 6, and "fail on I1 or I2" as
the only result that step 6 counted. No longer detected by the gate: the order bug through an
early verified vote of a peer, and the invalid certificate that it yields on a scheme that
verifies each vote on arrival (section 15).

**Measured for R22, 2026-11-30.** In a throwaway build with the order bug put back, a fixed
driver played the order of step 6 on the certificate mock over 40 runtime seeds.

| Delivery of the honest finalization and the two honest notarize votes | Seeds on which `n0` failed |
|---|---|
| Sent at one instant, links with the 1 ms jitter of `setup_network` | 22 of 40; not on seed 1 |
| Sent at one instant, constant link delay (R22) | 40 of 40 |
| The same, with the two votes sent before the finalization | 40 of 40 |
| Constant delay, votes 1 ms after the finalization | 39 of 40 |
| Constant delay, votes 1 ms before the finalization | 35 of 40 |
| Constant delay, votes 2 ms or 3 ms after the finalization | 0 of 40 |

The order needs the three messages inside about one millisecond of simulated time. With the
constant delay of R22 it fires on every seed, `RUNTIME_SEED` included. The driver of this
measurement was a prototype with another alphabet, so step 6 still has to show it on the target.

**Question 2 (closed). Does a panic of `n0` count for the second put-back bug of step 8?** No.
Intent 18 requires that the second put-back bug violates one of the two checks. Intent 26 lets a
panic count only for the order-bug row. Step 8 therefore counts I1 and I2 only. Its plant and
trigger are chosen independently of the target design and frozen before the build is checked.

**Revision, 2026-11-30.** After a check of this specification against the intents file, these
parts were replaced. The encoding controls of step 7 were "a fixed non-zero constant" and "the
kinds in a rotated order", with no values; they are now the two frozen mappings of step 7. The
measurement of I5 inferred a verified vote from the processed counter and the driver's ledger
alone; it now needs a certificate of `n0` that names the subject, and it has a required failing
control. K5 was said to meet S3; it cannot (A3). Added: the expansion and repair rules of section
6.4, the delivery order of a view marked by K12, the named bounds of section 7.6, and the repeat
test of R10. Nothing that the earlier text detected is lost by these changes.

**Second revision, 2026-11-30.** The measurement of I5 was replaced once more. The first revision
attributed a rise of the batcher's processed counter to the subjects of the certificates that
`n0` sent in the same step. That can be wrong: `n0` also sends again a certificate that it
received, and receiving one processes no vote, so the rise can belong to another subject. The
reporter's vote record was examined as the replacement and is not used for "verified": it is
written before the batch is verified (section 8). I5 now uses no counter; a vote is verified only
when a certificate that `n0` built cannot exist without it. The share is now taken over measured
messages only, with the unmeasured number reported. The negative control now says what the plant
does with a vote whose kind has no honest certificate in its view. No longer measured: a vote of
`Z` that `n0` verified in a batch which three scripted votes had reached; it is unmeasured.

**Third revision, 2026-11-30.** Decision (intent 29): the share of I5 counts the messages of `Z`
that `n0` recorded after its admission checks, read from the reporter's record of each vote. It
replaces the measure of the second revision, "verified by necessity", which left a vote
unmeasured when all three scripted votes had reached `n0`. The words "verified share" became
"recorded share" in P5, G2, I5, section 7.5 and step 9. The negative control was replaced: a late
vote is still recorded, so the plant now sends the votes of `Z` for a view outside the window.
No longer measured by the gate: whether `n0` buffered or verified a recorded vote of `Z` (S7,
S8). A vote that `n0` records and then drops unbuffered now counts in the share. R18 still keeps
`Z`'s baseline votes ahead of the quorum.

**Fourth revision, 2026-11-30.** The first build of the target showed four points that could not
be met as written. (1) Section 8 gave no outcome to a message that is not sent because of a cap;
it now stands at S0 in its own row (decision, 2026-11-30). (2) R22 said that the result must not
depend on the runtime seed, and step 4 compared the delivered order and the reporter result
across seeds. That cannot hold: `n0` takes the two notarize votes of the K12 group over two
links in a seed-dependent order, and `n0`'s payload in view 3 comes from the runtime's random
source. R22 now lists what is equal across seeds. The instant of the group is equal, and the
measurement of this section showed that the order inside one instant does not change whether the
order bug fires. (3) Section 7.4 asked for one script per cap E1 to E4; only E1 was reached by
any script, so only E1 needs one. (4) The repair of section 6.4 did not end for some scripts;
rules 2 and 3 were extended. Also added from the build: the order of the honest notarize votes in
view 1, the messages at `final` in a nullified view, where a message stands that waits for the
honest certificate of view 1, and that `Z`'s votes for `H1` and `H2` exist after a block. No
longer required: equal delivery order inside a same-instant group across seeds, and a test
script for E2 to E4.

Settled on 2026-11-29 and no longer open: what the acceptance function does with a failing script
(R20, intent 23), and which signer leads which view (R21, intent 24).

## 15. Future work

| Choice that narrows coverage | What it costs | How to lift it |
|---|---|---|
| One scheme, the certificate mock (R3) | Nothing is known for schemes that verify on arrival or for threshold schemes; the order bug through an early verified vote of a peer is not detected (section 14) | A sibling target per scheme, each with its own stage table and gate |
| Three views, term length one (R4) | No handoff from `n0`'s view to a scripted leader; no same-term rules | A fourth view; then stable terms, with honest rules for them |
| `Z` leads one view, view 1 (R21) | After K7 `Z` is silent for the rest of the run (A7) | A later leading view for `Z`, or a second Byzantine signer after the block |
| One reorder of honest messages (K12) | Other orders of honest votes and certificates are not scripted | Add reorder kinds, each with the rule that no message is forged |
| No certificate from `Z` (section 6.2) | The race between a Byzantine certificate and honest votes is not scripted | Add certificate kinds, with the rule that they are assembled under R16 |
| Two checks (intent 17) | A wrong vote of `n0` that yields no invalid certificate is not seen | Audit checks on `n0`'s own votes, after each is shown to hold with three scripted signers |
| Fixed runtime seed (R10) | One task order per script | Step 11 gives the first numbers; a decision follows from them |
| Capped runs (R12) | States behind a cap are not explored | Extend the honest rules gap by gap, each with a test |
| The share stops at S6 (intent 29) | A vote of `Z` that `n0` records and then drops unbuffered, or never verifies, counts as good | A record of `n0` for one verified vote, which needs a change in production code; or the necessity rule of the second revision (section 14) as a second, reported number |
| Reach bounded by the input-length limit | Scripts longer than the limit wait for it to grow | The week-one reading of section 10 |

Next planned steps: the check of this specification against the intents file; then the acceptance
tests, written from this specification alone; then the build.
