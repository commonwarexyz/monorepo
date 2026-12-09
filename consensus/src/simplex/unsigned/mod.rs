//! Signature-free Simplex consensus.
//!
//! This module implements a signature-free variant of [`crate::simplex`] for `n > 3f`
//! (`N3f1`), based on [IT-Kuplex](https://decentralizedthoughts.github.io/2026-06-05-IT-Kuplex/).
//! A statement is authentic because it arrived directly on the sender's authenticated p2p
//! connection. Two variants share the engine: in the pure variant ([`Unsigned`]) no vote carries
//! a signature and no certificate exists. In the signed-finalize variant ([`Signed`]) only
//! `Finalize` votes carry a signature, so a quorum of them is a finalization certificate that
//! convinces third parties and that peers hand over to each other.
//!
//! # Model
//!
//! - `n` participants with at most `f = floor((n - 1) / 3)` Byzantine (`Q = n - f`, `W = f + 1`).
//! - Every count is over distinct committee participants of the engine's epoch. Forwarded votes
//!   are never trusted. Under [`Signed`], a certificate that a peer hands over counts only after
//!   it verifies against the epoch committee.
//! - Partial synchrony over authenticated, lossy channels with no synchronized clocks.
//! - Fixed rotating leader schedule (`RoundRobin`, one view per leader term, no optimistic
//!   validation, no pipelined handoff).
//! - The application answers `verify` and `certify` from the payload and from blocks it fetches
//!   by commitment from any peer that holds them. It never waits for this engine to report an
//!   ancestor as notarized or finalized at this node, so a lagging node can leave its view by
//!   certifying a notarized candidate of a later view.
//!
//! # Candidate Values and Hash Chaining
//!
//! A view in signature-free Simplex can hold more than one notarized candidate. Each candidate
//! pins its parent by hash-chained identifier `id(c)` rather than by parent view alone:
//!
//! ```text
//! candidate c = (round = (epoch, view v), parent_view w, parent_id, payload)
//! id(c)       = SHA-256(DOMAIN || epoch_be || v_be || w_be || parent_id || payload)
//! genesis     = (round = (epoch, 0), parent_view = 0, parent_id = 0^32, payload = genesis)
//! ```
//!
//! The floor is the higher (by view) of the configured [Floor] and the highest `Finalized` or
//! `Floor` record in the node's own journal. It never moves down. Under [`Signed`], the floor is
//! genesis or a candidate whose certificate the node holds in its own journal.
//!
//! # Statements and Mapping to IT-Kuplex
//!
//! Statements travel on one wire channel in bounded batches (at most 64 items). Under [`Signed`],
//! the channel also carries `Have` rounds and handed-over finalization certificates. A
//! `NullifiedBitmap` item covers up to 4096 views on the wire, and a summary packs own `Nullified`
//! votes into items of at most 2048 views. Only `Finalize` under [`Signed`] carries a signature:
//!
//! ```text
//! IT-Kuplex            signature-free     Meaning
//! -------------------  -----------------  ------------------------------------------
//! Propose / Vote(v,1)  Notarize(c)        Grade 1 vote (leader's Notarize proposes)
//! Vote(v,2,x)          Echo(c)            Grade 2 amplification (current view only)
//! Vote(v,3,x)          Notarized(c)       Grade 3 vote (|N(c)| >= Q => notarized)
//! Bot(v,1)             (removed)          Replaced by direct Nullify on timeout
//! Bot(v,2)             Nullify(v)         Grade 2 bottom vote (own timeout only)
//! Bot(v,3)             Nullified(v)       Grade 3 bottom (|Nullified| >= Q => nullified)
//! Final(v,x)           Finalize(c)        Lock and finality vote (finality: see R8)
//! (none)               Finalized(c)       Statement "c is final" (in N; pure: in FV, W => final)
//! ```
//!
//! # Local Predicates and Bounds
//!
//! Tracked window: views `v >= highest_finalized.view()`. Peer votes count and R3 to R7 run only
//! strictly above `highest_finalized.view()`. At the floor, summaries can include the signer's
//! `Notarized`, `Finalize`, and bitmap `Nullified` votes. Above `cv`, a node admits each peer's
//! volatile votes (votes that no journal record restores) in its `K = 16` highest future views.
//! Eviction removes those votes. It preserves the first `Notarize` votes and leader proposals
//! restored from the node's own `Echo` and `Fast` records until compaction below `cv`. Below
//! `cv`, only `N(c)`, `Nullified`, `Finalize`, and `Finalized` are counted. `Notarize`,
//! `Echo`, and `Nullify` below `cv` are dropped. Each peer's 4 highest `Finalized` statements
//! (by view) are retained.
//!
//! Per-sender bounds count at most 3 distinct `Echo` and 8 distinct `Notarized` candidates
//! per view and silently drop the rest. Statements for another epoch are also dropped silently.
//! The only local faults are malformed wire bytes, a non-participant sender, conflicting
//! `Notarize` or `Finalize` votes in one view, `Nullify` with `Finalize` in one view, and under
//! [`Signed`] a `Finalize` signature that fails a quorum check or a malformed or invalid
//! finalization certificate.
//!
//! The node retains its own votes and journaled facts while it tracks a view. `Q1` and `Q2` use
//! the votes it currently holds. `private(c)` turns false once the floor `g` reaches `view(c)`,
//! and a view at or below the floor counts as left, so `exit(v)` stays true. `F(c)` is computed
//! over each peer's retained `Finalized` statements and held tuples (with supporters retained on
//! surviving held tuples):
//!
//! ```text
//! Q1(c)        := |Notarize(c)| >= Q
//! Q2(c)        := |Notarize(c) U Echo(c)| >= Q
//! fast(c)      := Q1(c) held while view(c) = cv (latched, journaled as Record::Fast)
//! F(c)         := senders stating Finalized(d) where d = c or c is reachable from d via
//!                 parent_id links across held candidate tuples above the floor
//! N(c)         := Notarized(c) U Finalize(c) U F(c)
//! FV(c)        := Finalize(c) U F(c)                                  (Unsigned)
//! notarized(c) := |N(c)| >= Q
//! nullified(v) := |Nullified(v)| >= Q
//! finalized(c) := |FV(c)| >= Q  OR  (|F(c)| >= W and c's tuple is held)  (Unsigned)
//! finalized(c) := the node holds a certificate for c                  (Signed)
//! certified(c) := application answered certify(round, payload) = true
//! on_floor(c)  := view(c) = view(g) + 1 AND parent(c) = g by view and id   (g = floor)
//! private(c)   := fast(c) AND certified(c) AND on_floor(c)
//! exit(v)      := nullified(v) OR exists c: (notarized(c) AND certified(c)) OR finalized(c)
//!                 OR private(c)
//! ```
//!
//! A public exit of `v` is `nullified(v)`, or a candidate of `v` that is finalized, or notarized
//! and certified. A candidate `c` is a public parent if it is finalized, or notarized and
//! certified, and a private parent if `private(c)` holds. A view is open while a private
//! candidate is its only exit.
//!
//! Voting and recovery flow:
//!
//! ```text
//!   Leader R1 -> Notarize(c) --[R2 verify]--> Q1(c) --[certify]--> R7 Finalize(c) -> R8 Decide
//!                     |                         |                                        ^
//!                     |                         +--[cv FAST, certified, on_floor]-> exit |
//!                     +--[cv, W Notarize: R3]--> Echo(c)                                 |
//!                     |                          |                                       |
//!                     +--[cv Q2 or any W N: R4]-> Notarized(c) -> exit(v)                |
//!   Own timeout -----[cv unlocked: R5]--> Nullify(v)                                     |
//!                     +--[cv Q Nullify or any W Nullified: R6]--> Nullified(v) -> exit   |
//!   Summary (t_s) ---> Finalized(c*) [R9] + NullifiedBitmap + >= w* + cv + rest ---------+
//! ```
//!
//! The sketch omits thresholds and certification. The predicates above are exact.
//!
//! # Rules and Durability
//!
//! - **R0 ENTER**: A node enters a view at boot (`cv = floor.view + 1`), at end-of-replay
//!   (`cv = 1 + highest restored exit`), or upon `exit(u)` for `u >= cv` (`cv = u + 1`, highest
//!   such `u`). Every entry starts `t_l` and `t_a` afresh, runs R1 if leader, evaluates all
//!   rules across jumped or restored views (including R7 and prior `certify = false` triggers),
//!   and evaluates R1 and R2 on state already held for `cv`. `t_a` is never cancelled by a
//!   proposal or `Finalize`. A node enters view `u64::MAX` like any other view but starts no
//!   proposal, verification, or timeout vote in it, so it journals and sends nothing for that
//!   view while it still decides lower views and sends summaries. Every floor move (a decision,
//!   a statement adoption under [`Unsigned`], an installed certificate under [`Signed`], or
//!   replay) runs the exit scan until no view advances and then R1 and R2 for `cv` in the same
//!   turn, even when `cv` does not change.
//! - **R1 PROPOSE**: Leader of `cv` with no own `Notarize` or `Nullify` in `cv` picks the
//!   highest `w < cv` with an eligible parent (public, or floor) where every `w < y < cv` is
//!   nullified, requiring the finalized candidate if `w` is the highest finalized view. A private
//!   parent is eligible only in `w = cv - 1` while `w` has no public exit. It asks the
//!   application for a payload and, when the payload returns, re-checks guards and the parent:
//!   the floor by view and id, a public parent above the floor, or still the private parent of
//!   `cv`. If the parent holds, the leader relays the payload and casts `Notarize(c)`. Otherwise
//!   the build is spent: the leader sends `Nullify(cv)` and asks for no second payload in `cv`.
//! - **R2 NOTARIZE**: Follower in `cv` takes the leader's first `Notarize(c)`, checks no own
//!   `Notarize` or `Nullify` in `cv`, `my_finalize(cv)` is unset or `c`, certification has not
//!   been requested or recorded for any payload of `cv`, `highest_finalized.view <= w < cv`,
//!   requires `highest_finalized` if `w` equals that view, checks eligible parent
//!   `(w, parent_id)` (public, or private with `w = cv - 1` whether or not `w` has a public
//!   exit), intermediate nullifications, and application `verify = true`, then casts
//!   `Notarize(c)`. A `verify` request made before certification may still complete. Missing
//!   ancestry waits for summaries.
//! - **R3 ECHO [current view only]**: Upon `|Notarize(c)| >= W`, send `Echo(c)` if not already
//!   echoed, not own `Notarize(c)`, and lock is unset or `c`. The journal record stores the
//!   triggering `Notarize(c)` senders so replay pins them and preserves the 3-Echo bound across
//!   restarts.
//! - **R4 NOTARIZED**: Upon `Q2(c)` in `cv`, or `|N(c)| >= W` in any tracked view, send
//!   `Notarized(c)` (no lock check).
//! - **R5 NULLIFY [current view only]**: Upon a local timeout trigger in `cv` (`t_l` with no
//!   leader proposal, `t_a`, dropped or failed `propose`, a spent build (R1), leader proposal
//!   failing R2 static checks or `verify`, or `certify` returning `false` in `cv`), send
//!   `Nullify(v)` if unlocked and not already sent. Peer votes never trigger `Nullify`.
//! - **R6 NULLIFIED**: Upon `|Nullify(v)| >= Q` in `cv`, or `|Nullified(v)| >= W` in any
//!   tracked view, send `Nullified(v)` (no lock check).
//! - **FAST [current view only]**: Upon `Q1(c)` in `cv`, after the own votes of R3 and R4 and
//!   before R7, latch `fast(c)` and journal `Record::Fast(c, senders)`. The latch does not read
//!   the floor and reports nothing. Replay restores the latch and the senders, and the exit is
//!   computed again from the latch, certification, and the floor.
//! - **R7 FINALIZE [any tracked view <= cv]**: Upon `(fast(c) OR notarized(c))` and
//!   `certified(c)`, if own `Notarize` is unset or `c`, unlocked, neither `Nullify` nor
//!   `Nullified` was sent, and own `Echo` and `Notarized` contain no candidate other than `c`,
//!   set lock and send `Finalize(c)`. Under [`Signed`], the vote carries a signature over
//!   `id(c)`, which is journaled before it is sent. A node can hold a `Finalize` vote on a
//!   latch that gives it no exit.
//! - **R8 DECIDE [any view]**: Upon `finalized(c)` above `highest_finalized.view()`, journal
//!   `Finalized(c)` and report it. Under [`Unsigned`], `finalized(c)` holds by `|FV(c)| >= Q` or
//!   `|F(c)| >= W` and the record carries a local receipt. Under [`Signed`], only a certificate
//!   moves the floor (see below) and the record and the report carry it. A signer also broadcasts
//!   `Finalized(c)` once with its live votes. Then `highest_finalized` becomes `c` and views
//!   strictly below `c.view()` are pruned. Peer votes and `certify` answers for views at or below
//!   the new floor are dropped. A receiver that accepts the statement can count its sender in
//!   `N(c)`, and under [`Unsigned`] also in `FV(c)`, before the next summary. Under
//!   [`Unsigned`], on first start above the journal's finalized view, the configured floor is
//!   journaled as `Record::Floor` before any other effect so a lower floor cannot roll it back,
//!   and it is never reported as `Activity::Finalization`. Under [`Signed`], the configured floor
//!   is a verified certificate: a floor above the journal is journaled once as `Record::Finalized`
//!   with its certificate and reported.
//!   Replay re-reports journaled `Notarization`, `Nullification`, and `Finalized` records strictly
//!   above the configured floor and at or above the restored floor, plus `Certification` for
//!   replayed notarized candidates with a `Certified(true)` record, and prunes sections strictly
//!   below any restored floor above view 0. Under [`Signed`], startup reports the certificate of
//!   a restored floor above genesis, also when it is the configured floor, and replay rejects
//!   a `Floor` record, a receipt in `Finalized`, two `Finalized` records for different
//!   candidates at the same view, and a `Finalized` record that conflicts with the configured
//!   floor at its view.
//! - **R9 STATE / SUMMARY**: Every `t_s` and on any current-view timer (which resets the periodic
//!   `t_s` deadline when it emits a summary), broadcast at most `B = 4` batches per peer per
//!   emission (at most `3 * B = 12` batches within one `t_s` window if `t_s`, `t_l`, and `t_a` all
//!   fire in one view). Batch 0 begins with a fixed-order priority prefix (`Finalized(c*)` when
//!   `c*` is above genesis, newest `NullifiedBitmap` chunk, own votes of `w*`, own votes of `cv`
//!   when stuck or restarted, and of `cv - 1` the own `Notarized` and `Finalize` votes, or every
//!   own vote except `Nullify` while a private candidate is its only exit, capped at 61 items).
//!   All remaining own statements rotate in one order (other views `>= w*` highest-view-first,
//!   older `NullifiedBitmap` chunks, and views below `w*`). Each own chunk spans at most 2048 views
//!   and a batch carries at most two chunks, so the newest chunk and any older chunk fit in batch 0
//!   together. Each emission sends the eligible rotating statements that follow those of the
//!   previous emission. When an emission holds the first rotating statement at or after the
//!   batch-0 cursor, batch 0 takes a run that starts there, and the cursor moves past that run.
//!   While the eligible rotating statements, `w*` and the floor stay the same, a receiver of
//!   every batch sees each of them again within `ceil(L / C)` emissions, and a receiver of batch
//!   0 alone sees each of them, older chunks included, again within `L * ceil(L / C)` emissions,
//!   where `L` counts them and `C` is the least number of them one emission carries. A move of
//!   `w*` reorders the rotation. Across one move, a receiver of every batch sees each rotating
//!   statement of both orders again within `2 * ceil(L / C) - 1` emissions, with `L` and `C`
//!   taken over both orders, and both bounds hold again from the first emission after the move.
//!   Own `Notarized` votes whose certification returned `false` are omitted. Periodic ticks omit
//!   votes cast since the previous summary emission. Timeout summaries include recent eligible
//!   votes in the rotation. Under [`Signed`], each periodic tick (not a timeout summary) of an
//!   identified participant also broadcasts `Have` with its floor view (see below).
//! - **CERTIFY**: Request `certify(round, payload)` the first time `Q1(c)` or `notarized(c)`
//!   holds for a non-finalized candidate. After a restart, request certification again when the
//!   node restores or receives the required evidence, a restored `fast(c)` included, and has no
//!   recorded verdict.
//!
//! # Deviations from IT-Kuplex and Safety Rationale
//!
//! - **No aged quorums**: Plain quorums avoid synchronized clocks. Safety does not rely on
//!   ageing, and leader timeouts absorb the view-entry spread (see the timer recipe of
//!   `Config`).
//! - **Application certification**: `certify` gates R7, notarized exit, and parent eligibility.
//!   These are extra preconditions on honest actions, preserving safety.
//! - **Direct `Nullify` on timeout (no `Bot1`/`W1`)**: Prevents a view whose payload cannot be
//!   certified from stalling after all honest nodes sent `Notarize`. Safety still holds because
//!   R5 checks the lock and R7 checks `!my_nullify`.
//! - **No `Notarize` after `Nullify`**: Extra precondition on honest voting, preserving safety.
//! - **Hash-chained candidate ids**: Extends single-shot IT-Kuplex to chained views where a view
//!   may hold multiple notarized candidates.
//! - **Exit on finalization**: `finalized(c)` satisfies `exit(v)` without waiting for local
//!   certification because finality is already decided.
//! - **Bounded periodic summaries**: Stubborn re-sending of owned statements turns lossy
//!   channels into reliable delivery while bounding per-tick traffic to `B` batches per peer.
//! - **`Finalize(c)` counts in `N(c)`**: Counting `Finalize(c)` as `Notarized(c)` preserves
//!   origin and view safety while ensuring `Q` `Finalize(c)` votes imply `notarized(c)`.
//! - **`Finalize` also on `notarized(c)` without own `Notarize(c)`**: Prevents fast grade-3
//!   votes from moving a voter out of a view before the leader's proposal reaches it and
//!   blocking finalization. Safety holds because the lock guards R2, R3, and R5.
//! - **`Nullify` is never amplified**: Only a local R5 trigger in the current view sends
//!   `Nullify`. Receiving another participant's `Nullify` never makes the node send its own.
//! - **`Echo` counts only `Notarize` in `cv`**: Bounds honest nodes to at most 3 `Echo` and 8
//!   `Notarized` candidates per view independent of `n`, preserved across restarts by journaling
//!   triggering `Notarize` senders with each own `Echo`.
//! - **Fast exits and private parents**: A node can leave its view on a candidate `p` that it
//!   holds as fast and certified, and the next view can build on `p`. A candidate that a quorum
//!   of `Finalize` votes decides has no fast rival in its view: that quorum and a quorum of
//!   `Notarize(r)` for a rival `r` intersect in an honest node (`2Q - n = n - 2f > f`), and no
//!   honest node casts `Notarize` for one candidate and `Finalize` for another in one view (the
//!   lock check of R2, the own-vote checks of R7). So every fast candidate in the view of such a
//!   decision is the decided one, and the ancestry argument for notarized parents covers private
//!   ones. Under both variants a rival of a fast candidate `p` can still be final as an
//!   ancestor of a later decision. Then `p` and its children are never decided. Under
//!   [`Unsigned`] a node can also record that rival as its own decision, through `Finalized`
//!   statements about a descendant. Under [`Signed`] every recorded decision is a quorum of
//!   `Finalize` votes, carried by its certificate. The floor rule restricts private exits and
//!   private parent selection to the immediate child of the local finalized floor. It does not
//!   restrict the public exits.
//! - **Transitive `Finalized(c)` statements count as votes**: Every sender in `F(c)` for a held
//!   candidate above the floor counts in `N(c)` without occupying per-sender `Finalize` vote
//!   slots or raising faults. Under [`Unsigned`], it also counts in `FV(c)`, and either
//!   `|F(c)| >= W` or `|FV(c)| >= Q` decides `c`, letting lagging or withheld nodes reach
//!   `notarized(c)` and adopt common finality safely. Under [`Signed`], statements never decide.
//!
//! # Fast Views
//!
//! A node leaves its current view on `private(c)`: a first-hand quorum of `Notarize` votes for a
//! certified candidate directly on the node's own finalized floor. The leader of the next view
//! may build on `c`, and a voter of that view accepts `c` as the parent while it holds
//! `private(c)`. The floor test runs again on every floor move and at every use, including when a
//! `propose` or `verify` request returns. Safety rests on the quorum argument under "Fast exits
//! and private parents" above.
//!
//! Progress, with a stable network, an application within its bounds that answers from blocks,
//! summaries that repair old evidence, and the property that a current view with an honest
//! leader and a common public parent decides:
//!
//! - **P1**: At a fixed floor `g`, a node takes a private exit only in view `g + 1`, leads on a
//!   private parent only in view `g + 2`, and casts a first vote on a private parent only in
//!   view `g + 2`.
//! - **P2**: A second private step on a child of `p` needs the floor to be exactly `p`. A rival
//!   of `p` cannot enable it.
//! - **P3**: At a fixed floor, only view `g + 2` can be led on private evidence. After a faulty
//!   leader in `g + 1`, or from votes buffered before stabilization, the leader of `g + 2` can
//!   build on a parent that the other honest nodes hold neither as private nor as public, so they
//!   cast no first vote for its proposal. They can still echo it on `W` `Notarize` votes, so the
//!   view can decide or time out. This is not a bound on all lost honest-led views: the public
//!   rules can also lose views while old gaps are not repaired. A block on the final chain can
//!   have an ancestor that no node reports as notarized and whose view most nodes report as
//!   nullified, so a reporter consumer must not read the final chain from `Notarization` and
//!   `Nullification` reports.
//! - **P4**: If all honest floors stay at or below `H`, private exits end above `H + 1` and first
//!   votes on private parents end above `H + 2`. A signed floor that lags at one node disables
//!   private steps at that node only. Its public exit remains.
//! - **P5**: A node locked by its `Finalize` vote without an exit is not stuck. `W` `Nullified`
//!   votes make it send its own `Nullified`, and `Q` of them close the view. A public exit or a
//!   higher floor can release the node first. Otherwise the honest first voters restate their
//!   votes, from `cv` while stuck and from the open `cv - 1` while one view ahead, enabling
//!   `Echo`, `Q2`, and `notarized(c)`.
//! - **P6**: R1 needs nullified gaps only above its public parent, so a leader can build on a
//!   newer public parent while an older view has no public exit. A leader waits only while its
//!   highest public parent lies below a view with no public exit.
//!
//! Speed, with a uniform delay and prompt callbacks, in network hops from the proposal of a view
//! to the entry into the next view:
//!
//! | Situation | Hops |
//! |---|---|
//! | Floor at the parent, with up to `f` silent nodes | 2 |
//! | First view above genesis or a configured floor | 2 |
//! | First successful view after a skipped view | 3, then 2 again |
//! | Latch and certification held before the floor reaches the parent | 2 to 3 |
//! | Pure variant: statements install the parent or a descendant | exit in that turn |
//!
//! In the fourth row the node leaves at the first of two events: the floor reaches the parent,
//! or a public exit holds. In the aligned good case a block is final one hop after its view is
//! left on a quorum. A node whose floor reaches the parent late leaves later. If its decision
//! still arrives at hop three, the late floor shortens the time from its exit to its decision.
//! Two hops are reached, not promised for every delivery order.
//!
//! # Signed-Finalize Variant
//!
//! [`Signed`] wraps an inner certificate scheme. Each `Finalize` vote signs the 32-byte
//! candidate id [`FinalizeSubject`] under the application namespace followed by the suffix
//! `_UNSIGNED_FINALIZE_ID`. The id binds epoch, view, parent view, parent id and payload,
//! so one signature pins the whole ancestry. A [`Certificate::Finalization`] carries the parent
//! id and the inner certificate. A third party rebuilds the candidate from a `Proposal` and the
//! parent id and verifies the inner certificate against the epoch committee.
//!
//! - **Certificate-only floors**: the floor moves only to a candidate whose certificate the node
//!   holds: assembled from `Finalize` signatures, handed over by a peer, configured, or replayed
//!   from its own journal. Every floor move journals `Finalized(c)` with the certificate before it
//!   reports it, prunes, or states it. `Finalized` statements count in `N(c)` only, so `f`
//!   faulty senders cannot move a floor.
//! - **Verification at quorum**: a peer's `Finalize` signature is stored undecoded as pending and
//!   counts in `N(c)` like a `Notarized` vote. When pending and verified signatures of a candidate
//!   reach `Q`, one quorum attempt runs: it returns a certificate, or a verdict for each pending
//!   signature. A failed signature blocks its sender: its pending signatures in every view stop
//!   counting toward a certificate (the sender stays in `N(c)`), and its later input is dropped
//!   until the engine restarts. A quorum of verified signatures assembles at once.
//!   Each randomized check runs on a generator seeded from the statement it checks.
//! - **Hand-over**: a node that missed signatures still gets a certificate from a peer.
//!
//! ```text
//!   peer P (floor view u)                          holder H (floor view w, held h)
//!   periodic tick: held := u, Have(u) --------->   u < h and P not answered since H's tick?
//!                                                          |
//!   verify the certificate, then journal,      <--------- Finalization(floor of H), to P only
//!   report and move the floor if above its own
//! ```
//!
//!   The node drops a certificate from another epoch. In its own epoch it blocks the sender of a
//!   receipt, a proposal at view zero or the last view, or a proposal whose parent view is at or
//!   above its view. It drops a structurally valid certificate at or below the floor. Above the
//!   floor it verifies once and blocks the sender if verification fails. An installed certificate
//!   credits no vote and implies no certify result. With every honest node up and reliable
//!   delivery, each block durable as final at one honest node is covered at every other honest
//!   signer or keyless member within the gap between two periodic ticks at the holder, the same gap
//!   at the receiving node, two deliveries, one certificate verification, and the receiving node's
//!   journal sync. A timeout summary is not a periodic tick. One honest engine at or above the last
//!   block of a paused chain or a finished epoch must keep running until its peers hold a covering
//!   certificate.
//! - **Wire**: every message carries a tag byte: a batch, `Have(round)`, or a finalization sent to
//!   one peer. The pure variant keeps its untagged batches byte for byte.
//! - **Restarts**: a floor certificate journaled before a crash is reported again from the
//!   journal with no peer. A crash before that record is synced can lose the certificate.
//!
//! # Differences from the [simplex](crate::simplex) Engine
//!
//! - Two hops to advance a view in the good case while the parent is the floor (`Notarize`,
//!   enter), three hops after a skipped view, and three votes per node (`Notarize`,
//!   `Notarized`, `Finalize`). Finality takes three hops. Under [`Unsigned`] no
//!   certificate travels on the wire. Under [`Signed`], a finalization certificate travels only
//!   from a holder to a peer that states a lower floor.
//! - One p2p channel carrying bounded statement batches and periodic summaries (and, under
//!   [`Signed`], `Have` rounds and handed-over certificates), with no certificate channel and no
//!   request/response resolver.
//! - Under [`Unsigned`], certificates reported via [`crate::simplex::types::Activity`] are local
//!   signer bitmaps with [`crate::simplex::scheme::Scheme::TRANSFER`] set to
//!   [`crate::simplex::scheme::Transfer::Nothing`]. They cannot convince third parties, and
//!   channel authentication is safety-critical. Under [`Signed`], finalizations are certificates
//!   with [`crate::simplex::scheme::Transfer::Finalizations`], while notarizations and
//!   nullifications stay local signer bitmaps.
//! - A view may report multiple `Notarization` activities. Finalization in a view is unique and
//!   all finalized candidates across honest nodes lie on one `parent_id` chain.
//! - Under [`Unsigned`], a node can report a `Finalization` in a view that some node, itself
//!   included, reported nullified or notarized for another candidate, because `Finalized`
//!   statements can decide an ancestor in that view. Under [`Signed`], a reported `Finalization`
//!   is a certificate, so no honest node reports that view nullified or notarized for another
//!   candidate.
//! - Finalization has no per-view totality: `Activity::Finalization` fires only for each newly
//!   decided tip (not skipped ancestor views), `Proposal` carries `(round, parent_view, payload)`
//!   without `parent_id`, and `CertifiableAutomaton::prepare` is never called. Applications needing
//!   every block walk payload parent links (as Marshal does).
//! - While stuck in `cv`, a node restates eligible `Notarize`, `Echo` and `Nullify` votes for
//!   `cv`. It also restates eligible `Notarize` and `Echo` votes for `cv - 1` while that view is
//!   open. `Scheme::member` and `Scheme::verifier` instances track quorums and emit reports
//!   without casting votes or sending summaries.
//!
//! # Epoch Boundaries
//!
//! Under [`Unsigned`], a lagging node learns that an epoch's last block is final from the
//! periodic summaries of at least `W = f + 1` peers whose engines for that epoch still run and
//! hold that block as final, or from fewer than `W` such statements combined with `Finalize`
//! votes totaling at least `Q`.
//! An orchestrator must keep a finished epoch's engine running (and re-proposing the boundary
//! payload without pruning it) for as long as peers may still need to cross that boundary, so at
//! least `W` honest nodes reach finality at or above it and keep advertising it in periodic
//! summaries. A node keeps each peer's volatile votes in at most 16 future views. It also keeps
//! first `Notarize` votes and leader proposals restored from its own `Echo` and `Fast`
//! records. When the advertised candidates differ, the returning node must also hold the parent
//! links from those candidates to the boundary candidate.
//!
//! What is not covered: fewer than `W` honest finalizers cannot convince lagging peers through
//! `Finalized` statements alone when fewer than `Q` distinct `Finalize` votes and `Finalized`
//! statements are available and the remaining peers cannot finalize a re-proposal. A
//! node further behind than the oldest still-running epoch needs a trusted floor installed out of
//! band. Learning finality by height from peers is not supported.
//!
//! Under [`Signed`], one honest engine of the finished epoch that holds the boundary certificate
//! is enough: it hands the certificate to every identified participant that states a lower floor
//! at its periodic ticks. Marshal also fetches finalization certificates by height, and a node
//! further behind can start from a configured floor that carries a verified certificate.
//!
//! Followers outside the participant set are not supported by either variant: they send no
//! `Have`, so no engine hands them a certificate.
//!
//! # Architecture
//!
//! One engine owns a single consensus actor labeled `actor` under the engine context.
//! There is no separate batcher or resolver actor and no internal mailbox.
//!
//! ```text
//!   +------------------------------------------------------------------------+
//!   | Engine::start((Sender, Receiver))                                      |
//!   |   +------------------------------------------------------------------+ |
//!   |   | Actor (context.child("actor"))                                   | |
//!   |   |   p2p channel (Batch or Message) <---> State (rules R0-R9)       | |
//!   |   |   Clock (t_l, t_a, t_s) -->   |                                  | |
//!   |   |   CertifiableAutomaton <------+--> Journal (section per view)    | |
//!   |   |   Relay / Reporter / Blocker  |      1 sync/turn before effects  | |
//!   |   +------------------------------------------------------------------+ |
//!   +------------------------------------------------------------------------+
//! ```
//!
//! Startup replays every journal section into `State` and calls `State::end_replay` before
//! sending anything or accepting network traffic. On each event-loop turn, any leading proposal
//! relay broadcasts immediately to overlap payload relay with disk sync. All emitted
//! [`Record`](types::Record) values are then appended and synced in one coalesced sync before any
//! vote broadcast, report, peer block, or timer reset runs. Live votes and decision statements are
//! marked `priority = true` (ordered ahead of summaries on the wire, sharing the peer's p2p rate
//! limiter). Application requests (`propose`, `verify`, `certify`) and journal pruning run only
//! after all sends complete.

pub mod scheme;
pub mod types;

cfg_if::cfg_if! {
    if #[cfg(not(target_arch = "wasm32"))] {
        mod state;
        mod actor;
        pub mod config;
        pub use config::Config;
        mod engine;
        pub use engine::Engine;
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod fuzz;
#[cfg(all(test, not(target_arch = "wasm32")))]
mod sim;
#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests;

pub use scheme::{Certificate, FinalizeSubject, Finalizer, Scheme, Signature, Signed, Unsigned};
pub use types::{
    Batch, Candidate, Floor, Id, MAX_BATCH_SIZE, MAX_SUMMARY_BATCHES_PER_TICK, NullifiedBitmap,
    Statement, Vote, max_payload_size,
};
