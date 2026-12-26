# Design: Clean-Profile Tracing Oracle for Simplex

Status: implemented design specification.
Scope: fuzz harness only (`consensus/fuzz/experimental/simplex/` and this folder). No production
crate edits.
Companion: `consensus/fuzz/experimental/COMPONENTS.md` (C18, A12, C3, C4).

---

## 1. Goal and Motivation

The Simplex voter logs a few `WARN` events that only a misbehaving proposer or application can
cause. In a run where every participant is honest, the fuzz block relay is the application and
no node is restarted, those events are defects: a proposal an honest node rejects, a
certification the always-certifying application refuses, two verified proposals for one view, or
a proposal whose ancestry no honest leader builds.
The end-of-run safety invariants (C2) catch the consequences of such a defect only when it also
breaks agreement or a vote rule; a lone rejection that costs one view, or a slot conflict the
voter ignores, passes them.

The oracle turns those sites into a check: a clean all-honest run collects its `WARN` and `ERROR`
events and fails if one of them is a forbidden site.

## 2. Scope and Non-Goals

### In scope

- Standard-mode runs through `fuzz::<P, Standard, C>` for every coverage signal `C`, and audit
  runs through `fuzz_audit`, whenever the run is clean and all honest (Section 4.2).
- Five forbidden voter sites (Section 4.3), matched exactly.

### Non-goals

- Message-only, prefix, substring or field matching.
- Faulty-Net, Twins, ByzzFuzz, Mallory, Chaos, gray-failure, rollback, ghost, flood, blackout
  and prefix (trusted continuation) runs. Their adversaries or dedicated runners may
  legitimately reach the sites, or they run outside `run` and `run_audited_standard_once`.
- Sites outside the voter on day one (resolver, relay mocks), and voter sites that honest runs
  reach (Section 4.4).
- Any change to production logging.

## 3. Exact Files and Functions

| File | Item | Change |
|---|---|---|
| `simplex/src/trace_oracle.rs` | `ForbiddenSite`, `FORBIDDEN_SITES`, `is_clean_all_honest`, `oracle_dispatch`, `check_events`, `run_checked`; test-only `plant` | New module |
| `simplex/src/lib.rs` | `warn_trace_dispatch` | Event filter keeps `WARN` and `ERROR` (was `WARN` only) |
| `simplex/src/lib.rs` | `run_with_trace_collection` | New: the state-coverage collection that also runs the oracle check when asked; `run_with_warn_trace_collection` delegates to it with the check off |
| `simplex/src/lib.rs` | `run` | New `oracle` parameter; arms the oracle for clean all-honest runs |
| `simplex/src/lib.rs` | `fuzz` | Standard passes `oracle = true`, Faulty-Net `false` |
| `simplex/src/trusted.rs` | the Standard prefix entry | Passes `oracle = false` |
| `simplex/src/lib.rs` | `run_audited_standard_once` | Wraps the audited run in `run_checked` |
| `simplex/src/lib.rs` | `run_standard_once_with` | Test-only plants at the honest engine spawn |

Paths are relative to `consensus/fuzz/experimental/`.

## 4. Detailed Design

### 4.1 Matching Rule

An event matches a site only when its level, its target (the module path of the code that
logged it) and its message all equal the site's. The message is the event's `message` field as
the A12 collector records it. Fields never take part in matching; they are printed in the
failure. A match panics with:

```text
TRACING-ORACLE violated: forbidden tracing event [<level>] <target>: <message> (fields=<fields>)
```

Message-only matching is unsound: the voter actor and the voter state both log `proposal failed
verification`, for an application's answer and for a proposal's ancestry, so only the target names
the site and its argument.

### 4.2 Activation Contract

`is_clean_all_honest(configuration, certify, notarize_omission, hooked)` holds when:

```rust
configuration.is_valid()
    && configuration.faults == 0
    && matches!(certify, CertifyChoice::Always)
    && !notarize_omission
    && !hooked
```

- `faults == 0`: no Disrupter, so every proposal, vote and certificate comes from an honest
  engine.
- `CertifyChoice::Always`: every honest engine's certifier is `Certifier::Always`. The other
  choices cancel, hold, or reject a view by design.
- No notarize omission: the omission runner withholds votes and certificates from one node.
- Not hooked: a trusted continuation crashes and restarts engines and replays their journals.

Network faults do not exclude a run. Partitions, degraded links, clogs, slow links and the
relay's withheld blocks delay or drop messages and block contents; none changes one, and a
missing block makes verification wait, never fail. `fuzz_audit` may replace `Always` with
`RejectView` before the run, which excludes that run.

`run` arms the oracle only when its caller passes `oracle = true` and the input is clean and all
honest. `fuzz` passes `true` for Standard and `false` for Faulty-Net, which shares `run`; the
trusted prefix entry passes `false`.

### 4.3 Forbidden Sites and Impossibility Arguments

| Level | Target | Message |
|---|---|---|
| `WARN` | `commonware_consensus::simplex::actors::voter::actor` | `proposal failed verification` |
| `WARN` | `commonware_consensus::simplex::actors::voter::actor` | `proposal failed certification` |
| `WARN` | `commonware_consensus::simplex::actors::voter::slot` | `ignoring verified proposal because slot already populated` |
| `WARN` | `commonware_consensus::simplex::actors::voter::state` | `proposal failed verification` |
| `WARN` | `commonware_consensus::simplex::actors::voter::state` | `proposal failed certification precheck` |

1. **`proposal failed verification`** (`consensus/src/simplex/actors/voter/actor.rs`,
   `process_verified`). Logged only when the automaton answers a verification with `false`; a
   dropped answer is logged at `DEBUG`. The automaton of an honest engine is the fuzz block relay
   application (`core/src/block_relay.rs`), passed through unchanged by the recording reporter's
   automaton. Its `verify` answers `false` only when the block contents do not decode as
   `(Round, Sha256Digest, u64)` or name another round or parent than the verification context.
   Contents are created only by honest `propose` and `prepare` calls as
   `(context.round, context.parent.1, nonce)`, travel unchanged through the relay keyed by their
   SHA-256 payload, and an honest leader proposes one payload per view, so the verifier's context
   names the same round and parent.
2. **`proposal failed certification`** (same file, `process_certified`). Logged only when the
   automaton answers a certification with `false`; a dropped answer is logged at `DEBUG`. Under
   `CertifyChoice::Always` every honest certifier answers `true` (when it answers at all, as
   with `certify_requires_block`, which waits for the block).
3. **`ignoring verified proposal because slot already populated`**
   (`consensus/src/simplex/actors/voter/slot.rs`, `Slot::record_verified`). Logged only when a
   view's slot already holds a different proposal. Its callers are `Round::proposed` (the
   leader's own proposal) and `Round::replay` (a journaled notarize after a restart). Without a
   restart there is no replay, and the leader's build latch requests at most one proposal per
   view, so a different proposal can reach the slot only through a certificate for a proposal
   its honest leader never made, which needs an equivocating leader.
4. **`proposal failed verification`** under the voter state's target
   (`consensus/src/simplex/actors/voter/state.rs`, `try_verify`). Logged only when the proposal's
   ancestry is permanently invalid (`ParentPayloadError::invalid_proposal`): its parent is not
   before it (`ParentNotBeforeProposal`), an intra-term proposal skips a view
   (`IntraTermProposalSkipsViews`), or its parent is below the node's last finalized view
   (`ParentBeforeFinalized`). A missing nullification or an uncertified parent waits or fetches
   and logs at `DEBUG`. An honest leader names an earlier parent: the previous view inside a term
   (`find_parent`) and, at a term start, a certified view after which a nullification covers every
   view, where a nullification covers the rest of its term (`first_unnullified_view`). A node that
   voted to nullify a view votes to finalize no view from there to the end of its term
   (`construct_finalize`, the same-term vote safety rule), so in an all-honest run, where a
   nullify quorum and a finalize quorum share a signer, no covered view is finalized and the
   parent is never below a finalized view.
5. **`proposal failed certification precheck`** (same file, `certify_candidates`). Logged only
   when `certification_parent_ready` finds the same permanently invalid ancestry before a
   notarized proposal certifies; a parent that is not certified yet fetches instead. The argument
   of site 4 applies to the notarized proposal of an honest leader.

### 4.4 Excluded Voter Sites

These are legal in clean all-honest runs and stay off the list:

- `commonware_consensus::simplex::actors::voter::state`: `entry certificate not found`; a
  candidate for later, once calibrated across view retention, replay and optimistic entry.
- `commonware_consensus::simplex::actors::voter::actor`: `dropped our proposal`, logged when the
  view advances or is nullified while an asynchronous `propose` or `prepare` is in flight.
- The resolver actor's warnings and the relay mock's errors.

### 4.5 Subscriber Wiring

The deterministic runtime polls every task on the thread that runs it, so a dispatcher installed
with `tracing::dispatcher::with_default` around the run sees every task's events, except where a
task installs its own. `run` has three cases:

1. **State coverage.** The run already collects through `warn_trace_dispatch` (A12). Its event
   filter keeps `WARN` and `ERROR` events (and the `DEBUG` events and spans it kept before); the
   state-coverage tokens still read `WARN` events only, so the coverage signal is unchanged.
   `run_with_trace_collection` feeds the collected events to the state-coverage tokens and, when
   the oracle is armed, to `check_events`.
2. **No state coverage, oracle armed.** `run_checked` installs `oracle_dispatch`, a registry with
   a `CollectingLayer` whose filter keeps `WARN` and `ERROR` events only, and checks after the
   run.
3. **Otherwise.** No collector is installed.

Happens-before runs (C3) give each honest engine a per-node `NodeSubscriber` that shadows the
ambient dispatcher for the engine's tasks. In cases 1 and 2 the collector's dispatch is passed to
`run_standard_once` as `warn_dispatch`, which the node subscribers tee events into. Audit runs
install no per-node subscriber, so `run_audited_standard_once` wraps the run in `run_checked`
alone.

### 4.6 Check Ordering

The check runs after `run_standard_once` (or the audited run) returns, that is after the run's
own invariants. A defect that also breaks a safety invariant fails with that invariant's message
first; the oracle adds failures, it never replaces one.

## 5. Invariants and Oracles

- **TRACING-ORACLE:** in a clean all-honest Standard or audit run, no engine emits an event at a
  forbidden site.
- Existing Standard and audit invariants are unchanged, and so are the state-coverage and
  happens-before signals.

## 6. False-Positive Avoidance and Edge Cases

- **Exact matching** keeps the excluded voter warnings (Section 4.4) and same-message events of
  other targets out.
- **Network faults** never alter a message, so they are inside the profile (Section 4.2).
- **Early handoff and lookahead** (`Handoff::Vote`, `Handoff::Stage`, optimistic views) keep one
  proposal per view at an honest leader: a superseded build request's result is dropped, not
  recorded.
- **Restarts** are excluded with trusted continuations, the only Standard path that crashes an
  engine.
- **Dropped automaton answers** log at `DEBUG` and are not collected.
- **Calibration** (Section 8) measures that no site fires on the Standard targets. A site that
  fires in a clean run leaves `FORBIDDEN_SITES`, and the counterexample is recorded; the
  matching is never loosened instead.

## 7. Controls and Allowed Tests

- **Pure harness tests** (`trace_oracle.rs`): every site fires on an exact match; a site's
  message under another target, an `ERROR` at a `WARN` site, an extended or shortened message,
  and the unlisted warnings of Section 4.4 do not; `INFO` and `DEBUG` events and spans
  are not collected; an empty list passes; `is_clean_all_honest` rejects each exclusion; an
  unarmed `run_checked` installs nothing.
- **Planted-fault controls** (`lib.rs` tests, assert only the oracle's message prefix). The
  plant wraps one honest engine's harness reporter (`plant::Faulty`), so that engine's
  automaton answers false at once while the input stays clean (`Always`, `faults == 0`):
  - every certification; the run panics at `proposal failed certification` with and without
    state coverage and happens-before, so every collection path, the per-node tee included,
    delivers validator-task events. The control does not depend on which view the engine
    certifies first or on certification racing the run's end;
  - every verification; the run panics at `proposal failed verification`.
- **No-panic smoke:** the planted certification fault with `oracle = false`, as Faulty-Net runs
  pass, completes.
- **Repeatability and equivalence:** `happens_before_tee_preserves_warn_trace_collection` and the
  existing repeatability tests pass unchanged.

## 8. Local Verification and Acceptance Criteria

- `just test -p commonware-consensus-fuzz-simplex`, also with `cargo test -- --test-threads=8`
  to rule out tracing's per-callsite interest cache hiding events from a scoped dispatcher on
  another thread.
- `just clippy -p commonware-consensus-fuzz-simplex` and `just check-docs`.
- At least 60 s of libFuzzer per target, with no oracle failure, on `exp_simplex_cert_mock_fast`,
  `exp_simplex_cert_mock`, `exp_simplex_cert_mock_clog`, `exp_simplex_cert_mock_slow` and
  `exp_simplex_cert_mock_hb`, with `exec/s` recorded before and after the change.
- Only `exp_simplex_cert_mock_fast` forces the clean profile. The other four draw it from the
  input: the configuration draw gives `N4F0C4` to one input in ten and that configuration's
  certify draw gives `Always` to six in ten, and an input whose bytes run out before the
  configuration draw decodes as `N4F1C3`. A short empty-corpus run with default flags keeps its
  inputs that short, so it may arm the oracle on no execution at all. Their calibration
  therefore also runs with `-len_control=0` and counts the clean executions in the
  `CONSENSUS_FUZZ_LOG` output (`faults: 0` with `certify: Always`); a calibration without clean
  executions does not count.

### Acceptance criteria

1. Every control fails with its site's prefix and the smoke passes.
2. Calibration shows no hit on any target, over clean executions on every target.
3. Throughput stays within run-to-run noise of the unchanged harness.

## 9. Risks and Mitigations

| Risk | Mitigation |
|---|---|
| A site turns out reachable in a clean run | Remove it from `FORBIDDEN_SITES` and record the counterexample (Section 6) |
| A production rename of a target or message silently disables a site | The planted controls reach two sites through production code and fail if their target or message moves |
| A future runner path installs its own subscriber | It must tee into `warn_dispatch` as the happens-before path does (Section 4.5) |
| A calibration arms the oracle on few or no executions | Count clean executions per target and calibrate the drawing targets with `-len_control=0` (Section 8) |
| Collection cost | The filter keeps only `WARN` and `ERROR` events and declares a `WARN` level hint, so lower-level callsites are disabled before any event is built |
