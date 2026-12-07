//! Signature-free Simplex consensus.
//!
//! This module implements a signature-free variant of [`crate::simplex`] for `n > 3f`
//! (`N3f1`), based on [IT-Kuplex](https://decentralizedthoughts.github.io/2026-06-05-IT-Kuplex/).
//! No certificates travel on the consensus wire, and all votes are attributed to their
//! authenticated p2p sender. Pure [`Unsigned`] carries no signatures, while [`Signed`] signs only
//! `Finalize`.
//!
//! # Model
//!
//! - `n` participants with at most `f = floor((n - 1) / 3)` Byzantine (`Q = n - f`, `W = f + 1`).
//! - Every count is over distinct committee participants of the engine's epoch. Forwarded votes
//!   and peer-supplied certificates are never trusted.
//! - Partial synchrony over authenticated, lossy channels with no synchronized clocks.
//! - Fixed rotating leader schedule (`RoundRobin`, one view per leader term, no optimistic
//!   validation, no pipelined handoff).
//!
//! # Candidate Values and Hash Chaining
//!
//! A view in unsigned Simplex can hold more than one notarized candidate. Each candidate pins
//! its parent by hash-chained identifier `id(c)` rather than by parent view alone:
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
//! Everything travels on one wire channel as bounded batches (at most 64 items) of these
//! statements (with summary `Nullified` votes packed into view bitmaps of up to 4096 views per
//! item). All statements are unsigned except `Finalize` under [`Signed`]:
//!
//! ```text
//! IT-Kuplex            unsigned Simplex   Meaning
//! -------------------  -----------------  ------------------------------------------
//! Propose / Vote(v,1)  Notarize(c)        Grade 1 vote (leader's Notarize proposes)
//! Vote(v,2,x)          Echo(c)            Grade 2 amplification (current view only)
//! Vote(v,3,x)          Notarized(c)       Grade 3 vote (|N(c)| >= Q => notarized)
//! Bot(v,1)             (removed)          Replaced by direct Nullify on timeout
//! Bot(v,2)             Nullify(v)         Grade 2 bottom vote (own timeout only)
//! Bot(v,3)             Nullified(v)       Grade 3 bottom (|Nullified| >= Q => nullified)
//! Final(v,x)           Finalize(c)        Lock and finality vote (|FV| >= Q => finalized)
//! (none)               Finalized(c)       Statement "I know c is final" (in N, pure FV, W => finalized)
//! ```
//!
//! # Local Predicates and Bounds
//!
//! Tracked window: views `v >= highest_finalized.view()`. Above `cv`, each peer is bounded to
//! its `K = max(16, n)` highest future views, and evicting a peer from a future view removes it from
//! every volatile vote set of that view while preserving journal-backed `Notarize` membership
//! restored from `Record::Echo` or `Record::Fast` (and any leader proposal derived from it) and
//! leaving own votes cast. Under [`Signed`], a peer `Finalize` vote above `cv` is admitted only
//! if the sender already holds that view among its future-view slots or has a free slot. It never
//! evicts and is dropped unverified otherwise, while unsigned kinds still roll the `K`-slot
//! window (recycling a slot allows a later `Finalize` for the new slot's view to be verified, and
//! each verification is paid for by a message from that peer under the p2p rate limit). Below
//! `cv`, only `N(c)`, `Nullified`, `Finalize`, and `Finalized`
//! are counted. `Notarize`, `Echo`, and `Nullify` below `cv` are dropped. Each peer's 4 highest
//! `Finalized` statements (by view) are retained.
//!
//! Per-sender bounds count at most 3 distinct `Echo` and 8 distinct `Notarized` candidates
//! per view and silently drop the rest. Statements for another epoch are also dropped silently.
//! The only local faults are malformed wire bytes, a non-participant sender, an invalid `Finalize`
//! signature or `Finalization` certificate under [`Signed`], conflicting `Notarize` or `Finalize`
//! votes in one view, and `Nullify` with `Finalize` in one view.
//!
//! Local vote, quorum, certification, and exit predicates are monotone and never revert to
//! false. `F(c)` is computed over each peer's retained `Finalized` statements and held tuples
//! (with supporters retained on surviving held tuples):
//!
//! ```text
//! Q1(c)        := |Notarize(c)| >= Q
//! Q2(c)        := |Notarize(c) U Echo(c)| >= Q
//! fast(c)      := Q1(c) held while view(c) == cv (latched and journaled as Record::Fast)
//! F(c)         := senders stating Finalized(d) where d = c or c is reachable from d via
//!                 parent_id links across held candidate tuples above the floor
//! N(c)         := Notarized(c) U Finalize(c) U F(c)
//! FV(c)        := Finalize(c) U F(c)   (Unsigned)
//!              := Finalize(c)          (Signed)
//! notarized(c) := |N(c)| >= Q
//! strong(c)    := fast(c) OR notarized(c)
//! nullified(v) := |Nullified(v)| >= Q
//! finalized(c) := |FV(c)| >= Q  OR  (|F(c)| >= W and c's tuple is held)
//! certified(c) := application answered certify(round, payload) = true
//! exit(v)      := nullified(v) OR exists c: (strong(c) AND certified(c)) OR finalized(c)
//!                 (fast(c) applies only in cv or when restored from Record::Fast)
//! ```
//!
//! Voting and recovery flow (2 trips to enter the next view, 3 trips to finality):
//!
//! ```text
//!   Leader R1 -> Notarize(c) --[R2 verify]--> Q1(c) [cv] -> R3/R4 -> Fast(c) --[certify]--> exit(cv)
//!                     |                         |                                  |
//!                     +--[cv, W Notarize: R3]--> Echo(c)                           +--> R7 Finalize(c) -> R8 Decide
//!                     |                          |                                                            ^
//!                     +--[cv Q2 or any W N: R4]-> Notarized(c) -> notarized(c) -> exit(v)                     |
//!   Own timeout -----[cv unlocked: R5]--> Nullify(v)                                                          |
//!                     +--[cv Q Nullify or any W Nullified: R6]--> Nullified(v) -> exit                        |
//!   Summary (t_s) ---> Finalized(c*) [R9] + NullifiedBitmap + w* + stuck cv + open cv-1 + rest ---------------+
//! ```
//!
//! # Rules and Durability
//!
//! - **R0 ENTER**: A node enters a view at boot (`cv = floor.view + 1`), at end-of-replay
//!   (`cv = 1 + highest restored exit`), or upon `exit(u)` for `u >= cv` (`cv = u + 1`, highest
//!   such `u`). Every entry starts `t_l` and `t_a` afresh, runs R1 if leader, evaluates all
//!   rules across jumped or restored views (including R7 and prior `certify = false` triggers),
//!   and evaluates R1 and R2 on state already held for `cv`. `t_a` is never cancelled by a
//!   proposal or `Finalize`.
//! - **R1 PROPOSE**: Leader of `cv` with no own `Notarize`, `Nullify`, or `Finalize` in `cv`
//!   picks the highest `w < cv` with an eligible parent (finalized, notarized and certified,
//!   fast and certified while no total exit of `w` excludes it, or floor) where every `w < y < cv`
//!   is nullified, requiring the finalized candidate if `w` is the highest finalized view and
//!   otherwise preferring notarized and certified over fast-only. It asks the application for a
//!   payload at most once per view, re-checks guards and parent eligibility when the payload
//!   returns (spending a stale or excluded parent as a failed build), relays the payload, and
//!   casts `Notarize(c)`.
//! - **R2 NOTARIZE**: Follower in `cv` takes the leader's first `Notarize(c)`, checks no own
//!   `Notarize` or `Nullify` in `cv`, `my_finalize(cv)` is unset or `c`, certification has not
//!   already been requested or recorded for `cv`, `highest_finalized.view <= w < cv`, requires
//!   `highest_finalized` if `w` equals that view, checks eligible parent `(w, parent_id)`
//!   (finalized, or `strong(p) AND certified(p)`), intermediate nullifications, and application
//!   `verify = true`, then casts `Notarize(c)`. Missing ancestry waits for summaries.
//! - **R3 ECHO [current view only]**: Upon `|Notarize(c)| >= W`, send `Echo(c)` if not already
//!   echoed, not own `Notarize(c)`, and lock is unset or `c`. The journal record stores the
//!   triggering `Notarize(c)` senders so replay pins them and preserves the 3-Echo bound across
//!   restarts.
//! - **R4 NOTARIZED**: Upon `Q2(c)` in `cv`, or `|N(c)| >= W` in any tracked view, send
//!   `Notarized(c)` (no lock check).
//! - **R5 NULLIFY [current view only]**: Upon a local timeout trigger in `cv` (`t_l` with no
//!   leader proposal, `t_a`, dropped or failed `propose`, leader proposal failing R2 static checks
//!   or `verify`, or `certify` returning `false` in `cv`), send `Nullify(v)` if unlocked and not
//!   already sent. Peer votes never trigger `Nullify`.
//! - **R6 NULLIFIED**: Upon `|Nullify(v)| >= Q` in `cv`, or `|Nullified(v)| >= W` in any
//!   tracked view, send `Nullified(v)` (no lock check).
//! - **FAST [current view only]**: Upon `Q1(c)` in `cv`, after R3 and R4 reach fixpoint and
//!   before R7, latch `fast(c)` and journal `Record::Fast(c, senders)`. Nothing is reported for
//!   `fast(c)` (reports stay tied to `notarized(c)`, `nullified(v)`, and `finalized(c)`).
//! - **R7 FINALIZE [any tracked view <= cv]**: Upon `strong(c)` (`fast(c) OR notarized(c)`) and
//!   `certified(c)`, if own `Notarize` is unset or `c`, unlocked, neither `Nullify` nor
//!   `Nullified` was sent, and own `Echo` and `Notarized` contain no candidate other than `c`,
//!   set lock and send `Finalize(c)`.
//! - **R8 DECIDE [any view]**: Upon `finalized(c)` (by `|FV(c)| >= Q` or `|F(c)| >= W`) above
//!   `highest_finalized.view()`, journal `Finalized(c)`, update `highest_finalized`, and prune
//!   views strictly below `c.view()`. Under [`Unsigned`], both routes report
//!   `Activity::Finalization` with a local receipt. Under [`Signed`], only `Q` signed `Finalize`
//!   votes assemble a certificate and report `Activity::Finalization`, while statement finality
//!   journals a receipt without reporting. At the floor view itself, `Notarized` and `Finalize`
//!   votes for the floor candidate are still counted for R4 (casting own `Notarized` on `W`), R7
//!   still casts own `Finalize` for the floor candidate once certified if its guards hold (first
//!   casting own `Notarized` for that candidate if not yet cast), and
//!   while a statement-derived floor holds no certificate under [`Signed`], valid `Finalize` votes
//!   (including own `Finalize`) for that floor candidate also count toward a floor certificate
//!   upgrade until `Q` votes assemble, journal a second `Record::Finalized` carrying the
//!   certificate, and report it once.
//!   On first start above the journal's finalized view, [`Unsigned`] journals `Record::Floor`
//!   without reporting, whereas [`Signed`] verifies `Floor::Finalized`, journals
//!   `Record::Finalized` carrying its certificate, and reports it. Replay re-reports
//!   `Notarization`, `Nullification`, and `Certification` records strictly above the configured
//!   floor. For `Finalized` records, [`Unsigned`] re-reports strictly above the configured floor,
//!   while [`Signed`] re-reports certified records at `view >= configured_floor.view()` (matching
//!   the floor candidate at equal view, with a certificate taking precedence over a receipt for
//!   the same candidate, and never re-reporting receipts or certificates strictly below a newly
//!   raised floor).
//! - **R9 STATE / SUMMARY**: Every `t_s` and on any current-view timer (which resets the periodic
//!   `t_s` deadline when it emits a summary), broadcast at most `B = 4` batches per peer per
//!   emission (at most `3 * B = 12` batches within one `t_s` window if `t_s`, `t_l`, and `t_a` all
//!   fire in one view). Batch 0 begins with a fixed-order priority prefix (`Finalized(c*)` when `c*` is
//!   above genesis, newest `NullifiedBitmap` chunk, own votes of `w*` where `w*` tracks only total
//!   parents, own votes of `cv` when stuck or restarted, and own votes of `cv - 1` including
//!   `Notarize` and `Echo` while `cv - 1` is open on a fast exit with no total exit, at most 37
//!   statements and capped at 63 items when rotating items exist), followed by a rotating slice of
//!   all remaining own statements (other views `>= w*` highest-view-first, older
//!   `NullifiedBitmap` chunks, and views below `w*`). When `Finalize` carries non-zero signature
//!   bytes ([`Signed`]), the rotating slice is also bounded per peer per tick by
//!   [`summary_rest_byte_budget`] (32 KiB, floored at one maximum-size `Statement`), while the
//!   fixed priority prefix is always sent whole. Nothing is truncated without rotation, and own
//!   `Notarized` votes whose certification returned `false` are omitted. Periodic ticks omit votes
//!   cast since the previous summary emission, while timeout summaries include all own votes.
//! - **CERTIFY**: Request `certify(round, payload)` the first time `Q1(c)`, `fast(c)`, or
//!   `notarized(c)` holds for a non-finalized candidate, and re-request on restart if a crash
//!   occurred before `Record::Certified` was synced.
//!
//! # Deviations from IT-Kuplex and Safety Rationale
//!
//! - **No aged quorums**: Plain quorums avoid synchronized clocks. Safety does not rely on
//!   ageing, and leader timeouts absorb the `4 * Delta + 2 * C` view-entry spread.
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
//! - **`Nullify` is never amplified**: Only local timeouts in `cv` send `Nullify`. This stops
//!   one honest timeout plus `f` Byzantine votes from nullifying a view.
//! - **`Echo` counts only `Notarize` in `cv`**: Bounds honest nodes to at most 3 `Echo` and 8
//!   `Notarized` candidates per view independent of `n`, preserved across restarts by journaling
//!   triggering `Notarize` senders with each own `Echo`.
//! - **Transitive `Finalized(c)` statements count as votes**: Every sender in `F(c)` for a held
//!   candidate above the floor counts in `N(c)` in both variants, and in `FV(c)` under
//!   [`Unsigned`], without occupying per-sender `Finalize` vote slots or raising faults. Under
//!   [`Signed`], `FV(c)` counts only verified `Finalize(c)` votes so some honest node always holds
//!   a certificate at or above every block any honest node treats as final. Either `|F(c)| >= W`
//!   or `|FV(c)| >= Q` decides `c`.
//!
//! # Signed-Finalize Variant
//!
//! Setting the finalizer parameter on [`Scheme`] to [`Signed`] (rather than the default
//! [`Unsigned`]) enables a hybrid mode in which `Finalize` votes carry a cryptographic signature
//! while all other statements remain unsigned. A quorum of `Q` signed `Finalize` votes assembles
//! into a transferable finalization certificate verified through
//! [`commonware_cryptography::certificate::Verifier::verify_certificate`] with
//! [`crate::simplex::scheme::Transfer::Finalizations`].
//!
//! ```text
//!   R7 lock on c          id = id(c)          Q valid sigs           Verifier (Proposal only)
//!   ------------> sign(id) ----------> assemble inner cert --------> rebuild c from (Proposal, parent_id)
//!                  |                           |                     compute id(c), verify inner cert
//!                  v                           v
//!        Record::Vote(Finalize)     Record::Finalized(Finalization { parent_id, certificate })
//!        broadcast Finalize(c, sig) report Activity::Finalization
//! ```
//!
//! - **What is signed and why `id`**: Each signer signs [`FinalizeSubject`], which is the
//!   32-byte hash-chained candidate identifier `id(c)`. Because `id(c)` commits to
//!   `(epoch, view, parent_view, parent_id, payload)`, one signature pins the full ancestry of
//!   `c` and cannot be replayed across epochs, views, or conflicting parents.
//! - **Certificate structure**: [`Certificate::Finalization`] pairs the 32-byte `parent_id` with
//!   the inner quorum certificate. A third party given a standard `Finalization` carrying only
//!   `Proposal(round, parent_view, payload)` rebuilds `Candidate`, hashes `id(c)`, and checks
//!   the inner certificate against the epoch committee.
//! - **Verification and trust**: Any verifier holding the epoch scheme verifies a finalization
//!   certificate independently without trusting the delivering peer or participating in consensus.
//!   By quorum intersection, every verified finalization certificate lies on one parent chain with
//!   every candidate any honest participant treats as final. Notarization and nullification
//!   activities still carry local signer receipts ([`Certificate::Receipt`]) and are never
//!   transferable.
//! - **Certificate hand-over**: Under [`Signed`], the single p2p channel carries a tagged
//!   [`Message`] enum (`Batch`, `Have(Round)`, `Finalization`). Each instance keeps in memory the
//!   highest-view verified certificate it has held during the run (`kept`, view `w`, `0` if none).
//!   `kept` is raised on a configured certified floor, R8 assembly, floor certificate upgrade, peer
//!   certificate hand-over, and certificates reported at end of replay, and is never cleared when
//!   `W` statements advance the floor. At every periodic tick (`t_s`), every instance whose scheme
//!   identifies it as a participant snapshots `held := w`, clears its per-tick `answered` set,
//!   and broadcasts `Have(Round(epoch, w))` even when its summary is empty. On `Have(v)` of its
//!   epoch from participant `P` with `v < held` and `P` not yet in `answered`, the holder adds
//!   `P` to `answered` and unicasts `Message::Finalization(kept)` to `P` alone. Verifier-only
//!   instances send neither `Have` nor answers.
//!
//! ```text
//!   P (lagging participant)                      H (certificate holder)
//!   periodic tick: Have(v) ------------------->  v < held AND P not in answered?
//!     (v = view of kept, 0 = none)                      | yes: add P to answered
//!                                                       v
//!   wrong epoch -> drop                          unicast Finalization(kept) to P
//!   bad structure or bad sig -> block <-----------------+
//!   view <= w or floor conflict -> drop unverified
//!   valid: raise kept, report (above floor: advance floor and prune,
//!          equal floor: upgrade floor cert, below floor: report only)
//! ```
//!
//! - **Application delivery, floor upgrade, and limits**: Under [`Signed`], `Finalized` statements
//!   count toward `N(c)` (notarization support) only and never complete `FV(c)` or assemble a
//!   certificate. A floor advances by `Q` verified `Finalize` votes, by a verified peer
//!   `Finalization` above the floor, or by `W = f + 1` `Finalized` statements. While every honest
//!   participant is up and through replay, with periodic ticks and delivered messages, for every
//!   block above genesis final at an honest participant some honest participant holds `kept` at
//!   or above it and serves lagging identified participants through periodic `Have` hand-over.
//!   Statement-derived finality updates the floor and journals a receipt without reporting
//!   `Activity::Finalization`. The reporter receives `Activity::Finalization` when the engine
//!   assembles a certificate from `Q` signed `Finalize` votes, accepts a verified peer
//!   `Finalization`, starts from a verified certified [`Floor`], or replays a journaled
//!   certificate at or above the configured floor. A verified peer `Finalization` strictly below
//!   a statement-derived floor raises `kept` and reports `Activity::Finalization` without writing
//!   a journal record or altering consensus vote state. An accepted certificate credits no sender
//!   with a vote and implies no local `certify` result. At the floor view itself, `Notarized` and
//!   `Finalize` votes for the floor candidate are still counted for R4 (casting own `Notarized`
//!   on `W`), R7 still casts own signed `Finalize` once certified, and while a statement-derived
//!   floor holds no certificate, valid `Finalize` votes (including own `Finalize`) for that floor
//!   candidate also count toward upgrading the floor to a certificate. Followers outside the
//!   participant set are not supported because nothing is sent to or accepted from instances
//!   outside the participant set (their messages are blocked and never answered). As in the pure
//!   variant, finalization has no per-view totality: a single node or collector can assemble a
//!   valid certificate for a view that other nodes only skip past via a descendant, and
//!   `Activity::Finalization` fires only for newly decided tips or covering certificates.
//! - **Application requirement**: The application must be able to verify and certify a block whose
//!   ancestors it has not yet seen finalized. Local application certification is required to cast
//!   an own `Finalize` vote, while a verified peer `Finalization` advances the floor and
//!   application finality without it, so the floor can move above the application's finalized tip
//!   before Marshal has backfilled.
//! - **Future-view slot admission**: At most `K = max(16, n)` future views are held per peer. A signed
//!   `Finalize` vote above `cv` is verified only when it is admitted into one of that peer's slots
//!   without evicting (the view is already held or a slot is free) and is dropped unverified
//!   otherwise. Admitted unsigned statements can recycle a slot, after which another signed
//!   `Finalize` from that peer for the new slot's view is verified. Each verification is paid for
//!   by a message from that peer, so the p2p rate limit bounds the work.
//! - **Instance and namespace rules**: The inner scheme signs under
//!   `namespace || FINALIZE_NAMESPACE_SUFFIX` (`b"_UNSIGNED_FINALIZE_ID"`), distinct from every
//!   signed Simplex subject suffix. Each deployment must choose a unique base namespace so keys
//!   are never reused across unrelated protocols. Each `(application, variant, epoch, validator)`
//!   instance must use its own p2p channel and journal partition because `Unsigned` and `Signed`
//!   encode `Finalize` differently on the wire and on disk. Non-genesis floors in the signed
//!   variant require a verified `Finalization` certificate rather than a bare candidate.
//! - **Timing**: Set `t_l >= 5 * Delta + 2 * C + P + V + t_s` and
//!   `t_a >= 6 * Delta + 4 * C + P + V + t_s`, where `V` is zero under [`Unsigned`] and bounds
//!   signing one `Finalize`, verifying up to `n` peer `Finalize` signatures in a view, assembling
//!   the certificate, and syncing the journal under [`Signed`]. See [`Config`] for channel sizing
//!   and summary byte bounds.
//!
//! # Variant Comparison
//!
//! | Property | Pure unsigned (`Unsigned`) | Signed-finalize (`Signed<I>`) | Signed Simplex |
//! |---|---|---|---|
//! | Wire signatures | None | `Finalize` only | All votes |
//! | `Transfer` mode | `Transfer::Nothing` | `Transfer::Finalizations` | `Transfer::All` |
//! | Finalization certificates | Local signer receipt | Transferable quorum proof | Transferable quorum proof |
//! | Notarization / Nullification | Local signer receipt | Local signer receipt | Transferable quorum proof |
//! | Notarized candidates / view | Up to 8 | Up to 8 | At most 1 |
//! | Non-genesis [`Floor`] | Bare `Candidate` | Verified `Finalization` | N/A |
//! | Marshal gap repair | Serial `Key::Block` walk | Parallel `Key::Finalized` | Parallel `Key::Finalized` |
//! | P2P channels | 1 | 1 | 3 (votes, certs, resolver) |
//! | Good-case view hops | 2 | 2 | 2 |
//!
//! # Differences from Signed Simplex
//!
//! - Two hops to advance a view in the good case (first-hand `Notarize` quorum plus certify) and
//!   three hops to finality, with three votes per node (`Notarize`, `Notarized`, `Finalize`) and
//!   zero certificates on the wire under `Unsigned` (and sparse unicast `Finalization` hand-over
//!   on demand under `Signed<I>`).
//! - One p2p channel carrying untagged statement batches under `Unsigned`, or tagged batches,
//!   periodic `Have` watermarks, and unicast `Finalization` hand-over under `Signed<I>`, with no
//!   separate certificate channel and no request/response resolver.
//! - Under `Unsigned`, all reported activities carry local signer receipts with
//!   [`crate::simplex::scheme::Transfer::Nothing`]. Under `Signed<I>`, finalization activities
//!   carry transferable quorum proofs with [`crate::simplex::scheme::Transfer::Finalizations`],
//!   while notarization and nullification activities remain local signer receipts.
//! - A view may report multiple `Notarization` activities. Finalization in a view is unique and
//!   all finalized candidates across honest nodes lie on one `parent_id` chain.
//! - Finalization has no per-view totality: `Activity::Finalization` fires only for each newly
//!   decided tip (not skipped ancestor views), `Proposal` carries `(round, parent_view, payload)`
//!   without `parent_id`, and `CertifiableAutomaton::prepare` is never called. Applications needing
//!   every block walk payload parent links (as Marshal does).
//! - Lost `Nullify` votes are re-broadcast in summaries only while the sender remains stuck in
//!   `cv`. Lost `Notarize` and `Echo` votes are re-broadcast while stuck in `cv` or while `cv - 1`
//!   remains open on a fast exit. `Scheme::member` and `Scheme::verifier` instances track
//!   quorums and emit reports without casting votes or sending summaries.
//!
//! # Epoch Boundaries
//!
//! Under [`Unsigned`] (`Transfer::Nothing`), a lagging node learns that an epoch's last block is
//! final from the periodic summaries of at least `W = f + 1` peers whose engines for that epoch
//! still run and hold that block as final, or from fewer than `W` such statements combined with
//! `Finalize` votes totaling at least `Q`. An orchestrator must keep a finished epoch's engine
//! running (and re-proposing the boundary payload without pruning it) for as long as peers may still
//! need to cross that boundary, so at least `W` honest nodes reach finality at or above it and
//! keep advertising it in periodic summaries. Fewer than `W` honest finalizers cannot convince
//! lagging peers through `Finalized` statements alone when fewer than `Q` distinct `Finalize`
//! votes and `Finalized` statements are available and the remaining peers cannot finalize a
//! re-proposal. A node further behind than the oldest still-running epoch needs a trusted floor
//! installed out of band. Followers outside the participant set and learning finality by height
//! from peers are not supported.
//!
//! Under [`Signed`] (`Transfer::Finalizations`), at least one honest holder of a certificate at
//! or above the epoch's last block must keep its engine running until its peers have received a
//! covering certificate via periodic `Have` hand-over (or floor upgrade from peer summaries). The
//! orchestrator's `Marshal::hint_finalized` can also fetch a boundary certificate by height from
//! a next-epoch peer, and older catch-up installs a verified `Floor::Finalized`. Followers outside
//! the participant set are not supported because nothing is sent to or accepted from instances
//! outside the participant set.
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
//!   |   |   p2p channel (Message) <---> State (pure rules R0-R9)           | |
//!   |   |   Clock (t_l, t_a, t_s) -->   |                                  | |
//!   |   |   CertifiableAutomaton <------+--> Journal (section per view)    | |
//!   |   |   Relay / Reporter / Blocker  |      1 sync/turn before effects  | |
//!   |   +------------------------------------------------------------------+ |
//!   +------------------------------------------------------------------------+
//! ```
//!
//! Startup replays every journal section into [`State`] and calls [`State::end_replay`] before
//! sending anything or accepting network traffic. On each event-loop turn, any leading proposal
//! relay broadcasts immediately to overlap payload relay with disk sync. All emitted [`Record`]
//! values are then appended and synced in one coalesced sync before any vote broadcast, report,
//! peer block, or timer reset runs. Live votes are marked `priority = true` (ordered ahead of
//! summaries on the wire, sharing the peer's p2p rate limiter). Application requests (`propose`,
//! `verify`, `certify`) and journal pruning run only after all sends complete.

pub mod scheme;
pub mod state;
pub mod types;

cfg_if::cfg_if! {
    if #[cfg(not(target_arch = "wasm32"))] {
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

pub use scheme::{
    Certificate, FINALIZE_NAMESPACE_SUFFIX, FinalizeNamespace, FinalizeSubject, Finalizer, Never,
    Scheme, Signature, Signed, Unsigned,
};
pub use state::{BlockReason, Output, ReplayError, State, TimeoutReason};
pub use types::{
    Batch, CANDIDATE_ID_DOMAIN, Candidate, FINALIZED_STATEMENTS_PER_SENDER, FUTURE_VIEW_BUDGET,
    Floor, Id, MAX_BATCH_SIZE, MAX_ECHO_PER_SENDER, MAX_NOTARIZED_PER_SENDER,
    MAX_NULLIFIED_BITMAP_VIEWS, MAX_SUMMARY_BATCHES_PER_TICK, MAX_SUMMARY_REST_BYTES_PER_TICK,
    Message, NullifiedBitmap, Record, Statement, Vote, max_payload_size, summary_rest_byte_budget,
};
