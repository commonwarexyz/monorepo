//! Simplex with unsigned votes or signed `Finalize` votes.
//!
//! This module implements two variants of [`crate::simplex`] for `n > 3f`
//! (`N3f1`), based on [IT-Kuplex](https://decentralizedthoughts.github.io/2026-06-05-IT-Kuplex/).
//! A statement is authentic because it arrived directly on the sender's authenticated p2p
//! connection. [`Unsigned`] uses no vote signatures. [`Signed`] signs only `Finalize` so peers
//! can verify a finalization. Use one variant and a dedicated channel per application and epoch.
//! Keep each validator's journal separate from every other variant, validator and epoch.
//!
//! # Model
//!
//! - `n` participants with at most `f = floor((n - 1) / 3)` Byzantine (`Q = n - f`, `W = f + 1`).
//! - Every count is over distinct committee participants of the engine's epoch. Forwarded votes
//!   are never trusted.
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
//! identifies its parent by a hash-chained identifier `id(c)`.
//!
//! ```text
//! candidate c = (round = (epoch, view v), parent_view w, parent_id, payload)
//! id(c)       = SHA-256(DOMAIN || epoch_be || v_be || w_be || parent_id || encode(payload))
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
//! votes into one item for each bucket of 2048 views. The sender splits consecutive live
//! `Nullified` votes into groups of up to 16. It sends a singleton as a vote and each longer group
//! as a bitmap. The table maps the statements to IT-Kuplex.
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
//! (none)               Finalized(c)       Statement "c is final" (see R8)
//! ```
//!
//! # Local Predicates and Bounds
//!
//! The node tracks views at or above `highest_finalized.view()`. Peer votes count and R3 to R7 run
//! only above that view. At the floor, summaries can include the voter's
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
//! the votes it currently holds. The node derives the sender set `F(c)` from retained `Finalized`
//! statements and held tuples. It keeps each sender's support while it holds the tuple.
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
//! finalized(c) := Unsigned: |FV(c)| >= Q OR (|F(c)| >= W and c's tuple is held)
//!                 Signed:   a verified certificate of Q Finalize signatures on id(c)
//! certified(c) := application answered certify(round, payload) = true
//! exit(v)      := nullified(v) OR exists c: (notarized(c) AND certified(c)) OR finalized(c)
//! ```
//!
//! The diagram shows the voting and recovery flow for `Unsigned`.
//!
//! ```text
//!   Leader R1 -> Notarize(c) --[R2 verify]--> Q1(c) --[certify]--> R7 Finalize(c) -> R8 Decide
//!                     |                         |                                        ^
//!                     +--[cv, W Notarize: R3]--> Echo(c)                                 |
//!                     |                          |                                       |
//!                     +--[cv Q2 or any W N: R4]-> Notarized(c) -> exit(v)                |
//!   Own timeout -----[cv unlocked: R5]--> Nullify(v)                                     |
//!                     +--[cv Q Nullify or any W Nullified: R6]--> Nullified(v) -> exit   |
//!   Summary (t_s) ---> Finalized(c*) [R9] + NullifiedBitmap + w* + cv + rest ------------+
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
//!   view while it still decides lower views and sends summaries.
//! - **R1 PROPOSE**: Leader of `cv` with no own `Notarize` or `Nullify` in `cv` picks the
//!   highest `w < cv` with an eligible parent (finalized, notarized and certified, or floor)
//!   where every `w < y < cv` is nullified, requiring the finalized candidate if `w` is the
//!   highest finalized view. It asks the application for a payload, re-checks guards, relays the
//!   payload, and casts `Notarize(c)`. It asks once per view in one process. An answer on a
//!   parent that the floor has passed meanwhile counts as a decline (R5).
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
//!   floor has passed, leader proposal failing R2 static checks or `verify`, or `certify`
//!   returning `false` in `cv`), send `Nullify(v)` if unlocked and not already sent.
//!   A peer's `Nullify` never makes the node send its own.
//! - **R6 NULLIFIED**: Upon `|Nullify(v)| >= Q` in `cv`, or `|Nullified(v)| >= W` in any
//!   tracked view, send `Nullified(v)` (no lock check).
//! - **R7 FINALIZE [any tracked view <= cv]**: Upon `(Q1(c) OR notarized(c))` and
//!   `certified(c)`, if own `Notarize` is unset or `c`, unlocked, neither `Nullify` nor
//!   `Nullified` was sent, and own `Echo` and `Notarized` contain no candidate other than `c`,
//!   set lock and send `Finalize(c)`.
//! - **R8 DECIDE [any view]**: Upon `finalized(c)` above `highest_finalized.view()`, journal
//!   `Finalized(c)` before reporting it. A voter also broadcasts `Finalized(c)` with its live
//!   votes. The node advances its floor to `c` and prunes lower views. It drops peer votes and
//!   `certify` answers at or below the new floor. Both variants count decision statements in
//!   `N(c)`. Only `Unsigned` counts them toward finality. It records the bitmap of the senders
//!   it counted. `Signed` records the certificate.
//!
//!   In `Unsigned`, a configured floor above the journal becomes a `Record::Floor` before any
//!   other effect. The node never reports that record as a finalization. Replay reports
//!   notarizations, nullifications and decisions strictly above the configured floor and at or
//!   above the restored floor. It also reports certification for replayed notarized candidates
//!   with a `Certified(true)` record. Both variants prune sections below the restored floor.
//! - **R9 STATE / SUMMARY**: Every `t_s` and on any current-view timer (which resets the periodic
//!   `t_s` deadline when it emits a summary), broadcast at most `B = 4` batches per peer per
//!   emission (at most `3 * B = 12` batches within one `t_s` window if `t_s`, `t_l`, and `t_a` all
//!   fire in one view). `w*` is the highest view below `cv` with an eligible parent, or the floor
//!   view if none is higher. Batch 0 begins with a fixed-order priority prefix (`Finalized(c*)` when
//!   `c*` is above genesis, the bitmap of the newest own `Nullified` bucket, own votes of `w*`,
//!   own votes of `cv` when stuck or restarted, and own votes of `cv - 1`, capped at 61 items).
//!   The voter rotates through its remaining `Notarized` and `Finalize` votes by descending
//!   view, then through older `Nullified` buckets in descending order. Bucket `b`
//!   holds the own `Nullified` votes of views `2048b + 1` to `2048(b + 1)`, and a batch carries
//!   at most two bitmaps, so the newest bucket and any older bucket fit in batch 0 together. If a
//!   run crosses a bucket boundary, the older part can wait for a later emission. Each emission
//!   sends the eligible rotating statements that follow those of the previous emission.
//!   When an emission holds the first rotating statement after the batch-0 cursor, batch 0 takes
//!   a run that starts there, and the cursor moves to the end of that run. While the eligible
//!   rotating statements and the floor stay the same, a receiver of every batch sees each of them
//!   again within `ceil(L / C)` emissions, and a receiver of batch 0 alone sees each of them,
//!   older buckets included, again within `L * ceil(L / C)` emissions, where `L` counts them
//!   and `C` is the least number of them one emission carries. A move of `w*` moves its votes
//!   between the prefix and the rotation, and the other rotating statements keep their order.
//!   Own `Notarized` votes whose certification returned `false` are omitted. Periodic ticks omit
//!   votes cast since the previous summary emission. Timeout summaries include recent eligible
//!   votes in the rotation.
//! - **CERTIFY**: Request `certify(round, payload)` the first time `Q1(c)` or `notarized(c)`
//!   holds for a non-finalized candidate. After a restart, request certification again when the
//!   node restores or receives the required evidence and has no recorded verdict.
//!
//! # Deviations from IT-Kuplex and Safety Rationale
//!
//! - **No aged quorums**: Plain quorums avoid synchronized clocks. Safety does not rely on
//!   ageing. Include the spread in view entry times when sizing the leader timeout.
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
//! - **Bounded periodic summaries**: A voter sends at most `B` summary batches per peer per tick.
//!   Later summaries can recover lost votes that remain eligible.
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
//! - **Transitive `Finalized(c)` statements count as votes**: Every sender in `F(c)` for a held
//!   candidate above the floor counts in `N(c)` without occupying per-sender `Finalize` vote slots
//!   or raising faults. In `Unsigned` it also counts in `FV(c)`, so a node can decide `c`
//!   from `|F(c)| >= W` or `|FV(c)| >= Q` even when peers withhold some votes.
//!
//! # Signed Finalize
//!
//! Build a [`Verifier::signed`] with a stateless inner signer or a member of its roster.
//! Each `Finalize` signs the [`FinalizeSubject`] under a separate namespace. Its candidate id
//! binds the epoch, view, parent view, parent id and encoded payload. The node records its own
//! signature before sending it. The voter keeps the same lock and eligibility checks as R7.
//!
//! A received `Finalize` counts in `N(c)` on the strength of the authenticated sender. At quorum
//! the node tries to assemble an authenticated certificate for one candidate. Success need
//! not verify each input separately. On failure, the node blocks the senders of signatures
//! identified as invalid. An unsigned `Finalized` statement can help a node notarize a
//! candidate, but only a valid certificate can advance its finalized tip.
//!
//! The node verifies a configured finalization and persists it if it advances the journal.
//! Replay restores the durable certificate and reports it even at the configured floor.
//! A proof covers its ancestors through their parent links. A skipped view need not have a
//! certificate of its own.
//!
//! ## Recovering the latest certificate
//!
//! A faulty signer can send its vote to only one honest member. That member can assemble a
//! certificate even when the others cannot. Routine summaries never carry the certificate.
//! On periodic ticks, each member, including a member without a signing key, broadcasts its
//! certified round and an optional responder. A timeout summary does not count as a tick.
//!
//! ```text
//! C -> all    Have(100, A)        C still lacks a proof above view 100
//! A -> C      Finalization(105)   A sends its newest durable certificate
//! C -> all    Have(105, None)     C has verified and stored the proof
//! ```
//!
//! The requester samples peer views on each tick. It names at most one peer whose advertised
//! view at the previous tick still exceeds the requester's current floor. It rotates through
//! eligible peers in committee order. New claims and intermediate advances do not reset the
//! cursor. This gives local assembly time and prevents a silent high claimant from monopolizing
//! the requests.
//!
//! Only the named member answers, and only if its certified view exceeds the requester's.
//! It sends its newest durable certificate directly to the requester at most once per tick.
//! A restarted holder can answer as soon as it restores its proof. The receiver ignores
//! other epochs and covered views. It verifies an advancing proof and syncs it before reporting.
//! The proof neither credits a vote to the peer nor certifies the block for the application.
//!
//! Recovery needs a live holder, recurring periodic ticks and eventual delivery. Once a
//! holder stays eligible, a complete scan takes at most `n - 1` selections. A lost reply can
//! require another scan. Late replies can overlap retries. Size the channel and the reply
//! budget for the committee and the inner scheme. See [`signed_max_payload_size`].
//! A member that learns a newer certificate first
//! can skip the missing proof entirely.
//!
//! # Differences from the [simplex](crate::simplex) Engine
//!
//! - In the good case a view advances after three message hops (leader `Notarize`, voter
//!   `Notarize`, then `Notarized`) instead of two. Each node casts `Notarize`, `Notarized` and
//!   `Finalize`. The signed variant adds no voting round.
//! - One p2p channel carrying bounded statement batches and periodic summaries, with no certificate
//!   channel and no request/response resolver.
//! - In `Unsigned`, [`crate::simplex::types::CertificateActivity`] reports local signer bitmaps.
//!   In `Signed`, only finalizations transfer. Both modes require authenticated senders. A Marshal
//!   application wrapper takes them through its `report_certificate`, which releases the
//!   wrapper's gates (the mailbox's `report_certificate` does not). Wire it as
//!   `automaton: wrapper.clone()`, `relay: wrapper.clone()` and
//!   `reporter: unsigned::reporter(move |a| wrapper.report_certificate(a))` (see [`reporter`]).
//! - A view may report multiple `Notarization` activities. Finalization in a view is unique and
//!   all finalized candidates across honest nodes lie on one `parent_id` chain.
//! - In `Unsigned`, `Finalized` statements can decide an ancestor in a view that a node
//!   reported as nullified or notarized for another candidate.
//! - Finalization has no per-view totality. `CertificateActivity::Finalization` fires for each
//!   newly decided tip (not skipped ancestor views), `Proposal` carries `(round, parent_view,
//!   payload)` without `parent_id`, and `CertifiableAutomaton::prepare` is never called.
//!   Applications needing every block walk payload parent links (as Marshal does).
//! - Lost `Notarize`, `Echo`, and `Nullify` votes are re-broadcast in summaries only while the
//!   sender remains stuck in `cv`. `Verifier::member` and `Verifier::observer` instances track
//!   quorums and emit reports without casting votes or sending summaries.
//!
//! # Epoch Boundaries
//!
//! ## Signed Finalize
//!
//! Keep a holder of a covering certificate online until lagging members recover it.
//! Retain the blocks they need to verify ancestry. A certificate alone cannot restore a voter's
//! journal or guarantee that a peer will continue serving blocks.
//!
//! ## Pure voting
//!
//! A lagging node learns that an epoch's last block is final from summaries of at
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
//! Fewer than `W` honest finalizers cannot convince lagging peers through
//! `Finalized` statements alone when fewer than `Q` distinct `Finalize` votes and `Finalized`
//! statements are available and the remaining peers cannot finalize a re-proposal. Without enough
//! old-epoch evidence or another source of finality, a lagging node needs a trusted floor installed
//! out of band. Learning finality by height from peers is not supported.
//!
//! An observer counts statements that reach it and sends no votes or summaries. The protocol
//! does not guarantee delivery to nodes outside the committee.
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
//!   |   |   p2p channel         <-----> State (rules R0-R9)                | |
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
//! another one, so a crash keeps a prefix of the appended records. A turn that records an own vote,
//! a decision or a floor syncs before all remaining effects. Every consensus broadcast and prune
//! requires a clean journal. Other receipts can stay dirty until a section switch, a timer, the
//! next required sync or a clean stop. After a crash, a node may not repeat
//! the reports of lost receipts, and it may restart in an earlier view (one plus its highest
//! durable exit) until peers resend their votes. It never loses a vote it sent, a view exit that
//! it journaled before such a vote, or a decision. Pruning removes the sections below
//! the floor's section. Replay applies the records of lower views that share it and drops them
//! when it reaches the floor record, so they restore no vote and cause no report. The engine
//! reads only journals that it wrote in this layout. Start a fresh partition for each new epoch.
//! A validator that continues an epoch from an empty partition loses the votes it cast in that
//! epoch. Live votes and decision statements are marked `priority = true` (ordered ahead of
//! summaries on the wire, sharing the peer's p2p rate limiter). Application requests (`propose`,
//! `verify`, `certify`) and journal pruning run only after all sends complete.

pub mod types;
pub mod verifier;

cfg_if::cfg_if! {
    if #[cfg(not(target_arch = "wasm32"))] {
        mod state;
        mod actor;
        pub mod config;
        pub use config::{Config, reporter};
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

pub use types::{
    Batch, Candidate, Floor, Id, MAX_BATCH_SIZE, MAX_SUMMARY_BATCHES_PER_TICK, NullifiedBitmap,
    Statement, Vote, max_payload_size, signed_max_payload_size,
};
pub use verifier::{
    Certificate, FinalizeSubject, Finalizer, Signature, Signed, Unsigned, Verifier,
};
