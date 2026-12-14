//! Signature-free Simplex consensus.
//!
//! This module implements a signature-free variant of [`crate::simplex`] for `n > 3f`
//! (`N3f1`), based on [IT-Kuplex](https://decentralizedthoughts.github.io/2026-06-05-IT-Kuplex/).
//! A statement is authentic because it arrived directly on the sender's authenticated p2p
//! connection. No vote carries a signature, and no certificate convinces a third party.
//!
//! # Model
//!
//! - `n` participants with at most `f = floor((n - 1) / 3)` Byzantine (`Q = n - f`, `W = f + 1`).
//! - Every count is over distinct committee participants of the engine's epoch. Forwarded votes
//!   are never trusted.
//! - Partial synchrony over authenticated, lossy channels with no synchronized clocks.
//! - Fixed rotating leader schedule (`RoundRobin`, one view per leader term, no optimistic
//!   validation). The only handoff before the public exit of a view is the early proposal of the
//!   next leader (EARLY).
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
//! `Floor` record in the node's own journal. It never moves down.
//!
//! # Statements and Mapping to IT-Kuplex
//!
//! Statements travel on one wire channel in bounded batches (at most 64 items). A
//! `NullifiedBitmap` item covers up to 4096 views on the wire, and a summary packs own `Nullified`
//! votes into items of at most 2048 views. The statements map to IT-Kuplex as follows:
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
//! (none)               Finalized(c)       Statement "c is final" (in N and FV, W => final)
//! ```
//!
//! # Local Predicates and Bounds
//!
//! Tracked window: views `v >= highest_finalized.view()`. Peer votes count and R3 to R7 run only
//! strictly above `highest_finalized.view()`. At the floor, summaries can include the signer's
//! `Notarized`, `Finalize`, and bitmap `Nullified` votes. Above `cv`, a node admits each peer's
//! votes in its `K = 16` highest future views. Eviction removes those votes. Below `cv`, only
//! `N(c)`, `Nullified`, `Finalize`, and `Finalized` are counted. `Notarize`, `Echo`, and
//! `Nullify` below `cv` are dropped. Each peer's 4 highest `Finalized` statements (by view) are
//! retained.
//!
//! The future-view bound also applies to `NullifiedBitmap` views. Above `cv`, a node keeps only
//! each peer's `K` highest views. When those views reach a nullified quorum, R0 enters the view
//! after the highest nullified view, so skipped lower views can lack a nullified quorum locally.
//! While those views lack a nullified quorum locally, R1 and R2 cannot propose or verify on a
//! parent below them, because every view between the parent and `cv` must be nullified. Later
//! summaries can fill these gaps. R3 through R9 and CERTIFY still run. If the node leads `cv`,
//! peers can time out waiting for its proposal.
//!
//! Per-sender bounds count at most 3 distinct `Echo` and 8 distinct `Notarized` candidates
//! per view and silently drop the rest. Statements for another epoch are also dropped silently.
//! The local faults are malformed wire bytes, a non-participant sender, conflicting `Notarize` or
//! `Finalize` votes in one view, and `Nullify` with `Finalize` in one view.
//!
//! The node retains its own votes and journaled facts while it tracks a view. `Q1` and `Q2` use
//! the votes it currently holds. `F(c)` is computed over each peer's retained `Finalized`
//! statements and held tuples (with supporters retained on surviving held tuples):
//!
//! ```text
//! Q1(c)        := |Notarize(c)| >= Q
//! Q2(c)        := |Notarize(c) U Echo(c)| >= Q
//! F(c)         := senders stating Finalized(d) where d = c or c is reachable from d via
//!                 parent_id links across held candidate tuples above the floor
//! N(c)         := Notarized(c) U Finalize(c) U F(c)
//! FV(c)        := Finalize(c) U F(c)
//! notarized(c) := |N(c)| >= Q
//! nullified(v) := |Nullified(v)| >= Q
//! finalized(c) := |FV(c)| >= Q  OR  (|F(c)| >= W and c's tuple is held)
//! certified(c) := application answered certify(round, payload) = true
//! exit(v)      := nullified(v) OR exists c: (notarized(c) AND certified(c)) OR finalized(c)
//! ```
//!
//! Voting and recovery flow:
//!
//! ```text
//!   Leader R1 -> Notarize(c) --[R2 verify]--> Q1(c) --[certify]--> R7 Finalize(c) -> R8 Decide
//!                     |                         |                                        ^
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
//!   proposal or `Finalize`. A propose request for the entered view stays pending, whatever its
//!   parent. The node drops a request for any other view. A node enters view `u64::MAX` like any
//!   other view but starts no proposal, verification, or timeout vote in it, so it journals and
//!   sends nothing for that view while it still decides lower views and sends summaries.
//! - **R1 PROPOSE**: Leader of `cv` with no own `Notarize` or `Nullify` in `cv` (also one cast
//!   under EARLY or restored by replay) and no pending request for `cv` picks the highest `w < cv`
//!   with an eligible parent (finalized, notarized and certified, or floor) where every
//!   `w < y < cv` is nullified, requiring the finalized candidate if `w` is the highest finalized
//!   view. It asks the application for a payload, re-checks guards, relays the payload, and casts
//!   `Notarize(c)`. It asks once for a view in one process: an answer on a parent that the floor
//!   has passed meanwhile counts as a decline (R5).
//! - **EARLY [signer, cv = v, u = v + 1 < u64::MAX]**: The leader of `u` asks the application
//!   for a payload of `u` while it is in `v` when all of these hold: no request is pending and none
//!   for `u` was declined; the node holds no own `Notarize` of `u` and no own `Nullified(v)`; and
//!   it cast `Finalize(c)` for a candidate `c` of `v` that holds `Q1(c)` and sits directly on the
//!   floor (`view(c) = floor.view + 1`, and the parent of `c` is the floor by view and id). The
//!   request names the parent `(v, c.payload)`. The node tests these conditions when it asks, not
//!   when the answer comes. An answer while the node is in `v` or `u` and holds no own `Notarize`
//!   or `Nullify` of `u` is relayed, journaled as the node's `Notarize` of `u` on `c`, and then
//!   sent. A decline, or an answer on a parent that the floor has passed, marks `u` as declined
//!   while the node is in `v` (R5 at the entry into `u`) and is R5 in `u`. The node asks once for
//!   `u` in one process. On `Q1(c)` every node can request `certify` and cast `Finalize(c)`
//!   (CERTIFY, R7). Only the leader of `u` proposes on it, and no node enters a view on it. A
//!   follower casts `Notarize` for the early proposal only when `c` is an eligible parent at it
//!   (R2). Its `Echo`, `Notarized` and `Finalize` for the early proposal need no eligible parent
//!   (R3, R4, R7).
//! - **R2 NOTARIZE**: Follower in `cv` takes the leader's first `Notarize(c)`, checks no own
//!   `Notarize` or `Nullify` in `cv`, `my_finalize(cv)` is unset or `c`, certification has not
//!   been requested or recorded for any payload of `cv`, `highest_finalized.view <= w < cv`,
//!   requires `highest_finalized` if `w` equals that view, checks eligible parent
//!   `(w, parent_id)`, intermediate nullifications, and application `verify = true`, then casts
//!   `Notarize(c)`. A `verify` request made before certification may still complete. Missing
//!   ancestry waits for summaries.
//! - **R3 ECHO [current view only]**: Upon `|Notarize(c)| >= W`, send `Echo(c)` if not already
//!   echoed, not own `Notarize(c)`, and lock is unset or `c`. The journal record stores the
//!   triggering `Notarize(c)` senders so replay pins them and preserves the 3-Echo bound across
//!   restarts.
//! - **R4 NOTARIZED**: Upon `Q2(c)` in `cv`, or `|N(c)| >= W` in any tracked view, send
//!   `Notarized(c)` (no lock check).
//! - **R5 NULLIFY [current view only]**: Upon a local timeout trigger in `cv` (`t_l` with no
//!   leader proposal, `t_a`, dropped or failed `propose`, a `propose` answer on a parent that the
//!   floor has passed, a declined early request of `cv` at the entry into `cv`, leader proposal
//!   failing R2 static checks or `verify`, or `certify` returning `false` in `cv`), send
//!   `Nullify(v)` if unlocked and not already sent. Peer votes never trigger `Nullify`.
//! - **R6 NULLIFIED**: Upon `|Nullify(v)| >= Q` in `cv`, or `|Nullified(v)| >= W` in any
//!   tracked view, send `Nullified(v)` (no lock check).
//! - **R7 FINALIZE [any tracked view <= cv]**: Upon `(Q1(c) OR notarized(c))` and
//!   `certified(c)`, if own `Notarize` is unset or `c`, unlocked, neither `Nullify` nor
//!   `Nullified` was sent, and own `Echo` and `Notarized` contain no candidate other than `c`,
//!   set lock and send `Finalize(c)`.
//! - **R8 DECIDE [any view]**: Upon `finalized(c)` above `highest_finalized.view()`, journal
//!   `Finalized(c)` and report it. `finalized(c)` holds by `|FV(c)| >= Q` or `|F(c)| >= W`. The
//!   record carries the bitmap of the participants counted for this decision. A signer also
//!   broadcasts `Finalized(c)` once with its live votes. Then `highest_finalized` becomes `c` and
//!   views strictly below `c.view()` are pruned. Peer votes and `certify` answers for views at or
//!   below the new floor are dropped. A receiver that accepts the statement can count its sender in
//!   `N(c)` and `FV(c)` before the next summary. On first start above the journal's finalized view,
//!   the configured floor is journaled as `Record::Floor` before any other effect so a lower floor
//!   cannot roll it back, and it is never reported as `Activity::Finalization`. Replay re-reports
//!   journaled `Notarization`, `Nullification`, and `Finalized` records strictly above the
//!   configured floor and at or above the restored floor, plus `Certification` for replayed
//!   notarized candidates with a `Certified(true)` record, and prunes the journal sections below
//!   the section of any restored floor above view 0.
//! - **R9 STATE / SUMMARY**: Every `t_s` and on any current-view timer (which resets the periodic
//!   `t_s` deadline when it emits a summary), broadcast at most `B = 4` batches per peer per
//!   emission (at most `3 * B = 12` batches within one `t_s` window if `t_s`, `t_l`, and `t_a` all
//!   fire in one view). Batch 0 begins with a fixed-order priority prefix (`Finalized(c*)` when
//!   `c*` is above genesis, newest `NullifiedBitmap` chunk, own votes of `w*`, own votes of `cv`
//!   when stuck or restarted followed by the own `Notarize` of `cv + 1`, and own votes of `cv - 1`,
//!   capped at 61 items). All remaining own statements rotate in one order (other views `>= w*`
//!   highest-view-first, older
//!   `NullifiedBitmap` chunks, and views below `w*`). Each own chunk spans at most 2048 views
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
//!   votes in the rotation. Entering a view with a replayed own `Notarize` marks that view stuck.
//! - **CERTIFY**: Request `certify(round, payload)` the first time `Q1(c)` or `notarized(c)`
//!   holds for a non-finalized candidate. After a restart, request certification again when the
//!   node restores or receives the required evidence and has no recorded verdict.
//!
//! # Deviations from IT-Kuplex and Safety Rationale
//!
//! - **No aged quorums**: Plain quorums avoid synchronized clocks. Safety does not rely on
//!   ageing, and leader timeouts absorb the `2*delta` view-entry spread.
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
//! - **Early proposal of the next leader**: The leader of `v + 1` builds on `c` when it holds
//!   `Q1(c)` and its own `Finalize(c)`. Its `Notarize` must be safe alone: with the votes of `f`
//!   faulty nodes it reaches `W`, and honest nodes can then cast `Echo`, `Notarized` and `Finalize`
//!   with no parent check. No rival of `c` can collect a quorum of `Finalize` votes in `v`: that
//!   quorum would share an honest voter with `Q1(c)`, and an honest node casts no `Notarize` for
//!   one candidate and `Finalize` for another in one view. `c` sits on the leader's floor, so it
//!   extends every final candidate below, and all final candidates stay on one chain. The cost can
//!   be a lost view: if `c` is never notarized at the followers, they cannot cast `Notarize` for
//!   the early proposal, and view `v + 1` can end at `t_a`. Delays cause this before the network is
//!   synchronous. After that, a faulty leader of `v` causes it with a late proposal when
//!   `t_a - t_l` is less than the view-entry spread plus `Delta` with no local work, or, with a
//!   second faulty node, with a split proposal and any timers. With an honest leader of `v` and
//!   timely delivery, no view is lost. A lost view `v + 1` needs the floor at view `v - 1`, so at
//!   most one view is lost for each floor view.
//! - **`Nullify` is never amplified**: Only a local R5 trigger in the current view sends
//!   `Nullify`. Receiving another participant's `Nullify` never makes the node send its own.
//! - **`Echo` counts only `Notarize` in `cv`**: Bounds honest nodes to at most 3 `Echo` and 8
//!   `Notarized` candidates per view independent of `n`, preserved across restarts by journaling
//!   triggering `Notarize` senders with each own `Echo`.
//! - **Transitive `Finalized(c)` statements count as votes**: Every sender in `F(c)` for a held
//!   candidate above the floor counts in `N(c)` without occupying per-sender `Finalize` vote slots
//!   or raising faults. It also counts in `FV(c)`, and either `|F(c)| >= W` or `|FV(c)| >= Q`
//!   decides `c`, letting lagging or withheld nodes reach `notarized(c)` and adopt common finality
//!   safely.
//!
//! # Differences from the [simplex](crate::simplex) Engine
//!
//! - In the good case a node enters the next view three message hops after the leader's proposal
//!   (leader `Notarize`, voter `Notarize`, then `Notarized`), where simplex takes two. The
//!   leader of the next view proposes one hop before the others enter its view (EARLY) when it
//!   holds `Q1(c)` and its own `Finalize(c)` for a candidate `c` directly on its finalized floor.
//!   Then proposals are two hops apart, as in simplex. With every node up this holds from view 2
//!   on. After a view `x` with no proposal, the leaders of `x + 1` and `x + 2` propose at their
//!   entry: `x` holds no candidate, and `x + 1` is not the view directly after the floor. Each node
//!   casts `Notarize`, `Notarized` and `Finalize`. No certificate travels on the wire.
//! - One p2p channel carrying bounded statement batches and periodic summaries, with no certificate
//!   channel and no request/response resolver.
//! - Certificates reported via [`crate::simplex::types::Activity`] are local signer bitmaps, and
//!   the scheme is non-transferable
//!   ([`crate::simplex::scheme::CertificateVerifier::TRANSFERABLE`] is `false`). They cannot
//!   convince third parties, and channel authentication is safety-critical.
//! - A view may report multiple `Notarization` activities. Finalization in a view is unique and
//!   all finalized candidates across honest nodes lie on one `parent_id` chain.
//! - A node can report a `Finalization` in a view that some node, itself included, reported
//!   nullified or notarized for another candidate, because `Finalized` statements can decide an
//!   ancestor in that view.
//! - Finalization has no per-view totality: `Activity::Finalization` fires only for each newly
//!   decided tip (not skipped ancestor views), `Proposal` carries `(round, parent_view, payload)`
//!   without `parent_id`, and `CertifiableAutomaton::prepare` is never called. Applications needing
//!   every block walk payload parent links (as Marshal does). A final candidate can have a parent
//!   that no node reported as notarized, in a view that every node reported as nullified (EARLY).
//! - Lost `Notarize`, `Echo`, and `Nullify` votes are re-broadcast in summaries only while the
//!   sender remains stuck in `cv`, together with an early `Notarize` of `cv + 1`. `Scheme::member`
//!   and `Scheme::verifier` instances track quorums and emit reports without casting votes or
//!   sending summaries.
//!
//! # Epoch Boundaries
//!
//! A lagging node learns that an epoch's last block is final from the periodic summaries of at
//! least `W = f + 1` peers whose engines for that epoch still run and hold finality at or above
//! that block, or from fewer than `W` such statements combined with `Finalize` votes for the
//! boundary candidate, from at least `Q` distinct senders in total. A node keeps each peer's votes
//! in at most 16 future views. When peers advertise finalized descendants above the boundary, the
//! lagging node must also hold the parent links from those candidates to the boundary candidate.
//!
//! An orchestrator must keep a finished epoch's engine running (re-proposing the boundary payload
//! without pruning its block) while peers can still need to cross that boundary, so at least `W`
//! honest members finalize at or above it and advertise it in periodic summaries. Do not stop that
//! engine when the local node crosses. If faulty members give boundary finality to fewer than `W`
//! honest members and those stop their engines, the other honest members can remain stuck. One safe
//! stop rule is to wait until at least `2f + 1` distinct old-committee members hold the boundary
//! block and its finality on disk (leaving at least `W` honest holders) and continue to serve that
//! finality over authenticated connections after retirement. This engine implements neither part.
//! It reports no count of finality holders, and it sends summaries only while it runs.
//!
//! What is not covered: fewer than `W` honest finalizers cannot convince lagging peers through
//! `Finalized` statements alone when fewer than `Q` distinct `Finalize` votes and `Finalized`
//! statements are available and the remaining peers cannot finalize a re-proposal. Without enough
//! old-epoch evidence or another source of finality, a lagging node needs a trusted floor installed
//! out of band. Learning finality by height from peers is not supported.
//!
//! Followers outside the participant set are not supported.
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
//!   |   |   p2p channel (Batch) <-----> State (rules R0-R9)                | |
//!   |   |   Clock (t_l, t_a, t_s) -->   |                                  | |
//!   |   |   CertifiableAutomaton <------+--> Journal (1,024 views/section) | |
//!   |   |   Relay / Reporter / Blocker  |      ordered syncs, then effects | |
//!   |   +------------------------------------------------------------------+ |
//!   +------------------------------------------------------------------------+
//! ```
//!
//! Startup replays every journal section into `State` and calls `State::end_replay` before
//! sending anything or accepting network traffic. On each event-loop turn, any leading proposal
//! relay broadcasts immediately to overlap payload relay with disk sync. All emitted
//! [`Record`](types::Record) values are then appended in output order to the journal section of
//! their view (one section for each 1,024 views). The actor syncs a section before it appends to
//! another one and syncs the last one before any vote broadcast, report, peer block, or timer
//! reset runs, so a crash keeps a prefix of a turn's records. Pruning removes the sections below
//! the floor's section. Replay applies the records of lower views that share it and drops them
//! when it reaches the floor record, so they restore no vote and cause no report. The engine
//! reads only journals that it wrote in this layout. Start it on a fresh partition in a new epoch:
//! a validator that continues an epoch from an empty partition loses the votes it cast in that
//! epoch. Live votes and decision statements are marked `priority = true` (ordered ahead of
//! summaries on the wire, sharing the peer's p2p rate limiter). Application requests (`propose`,
//! `verify`, `certify`) and journal pruning run only after all sends complete.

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

pub use scheme::{Certificate, Scheme};
pub use types::{
    Batch, Candidate, Floor, Id, MAX_BATCH_SIZE, MAX_SUMMARY_BATCHES_PER_TICK, NullifiedBitmap,
    Statement, Vote, max_payload_size,
};
