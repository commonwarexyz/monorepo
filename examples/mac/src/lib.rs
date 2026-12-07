//! Short signature-free transactions on commonware Simplex.
//!
//! This crate implements the MAC-based transaction authentication protocol of
//! "Short Signature-Free Transactions in Byzantine Consensus" on top of commonware Simplex
//! under the `n >= 5f + 1` fault model with post-quantum cryptography from genesis (ML-DSA-65,
//! ML-KEM-768, ChaCha20-Poly1305, and keyed BLAKE3).
//!
//! Algorithm 1's unbound tags ([`tag::Binding::None`]) are the default so a user submits each
//! transfer over its existing sessions to the next few upcoming leaders (default fanout 3)
//! rather than waiting for one fixed proposer. Validators push rising consensus views to
//! subscribed sessions (`Request::Views` / `Response::View`), and clients take the `(f + 1)`-th
//! highest view to compute upcoming leaders with the validators' round-robin elector. Section
//! 4's proposer binding ([`tag::Binding::Proposer`]) remains an option that saves 2 bits per
//! tag at `n = 50` (23 vs 25 bits) at the cost of binding each submission to one proposer.
//!
//! # Protocol overview
//!
//! ```text
//!  users --TCP, SAKE(ML-KEM-768, ML-DSA-65)+CUPS--> session server --> pool        checker
//!    ^     (Submit / SubmitBatch up to 16)               ^  epoch notices      (seeds, floor,
//!    |  BlockStream (f + 1 signed records)               |                       rejections)
//!    |  Exoware Store <--- Publisher <---+               |                         ^   ^
//!  validators --p2p lookup, SAKE+CUPS----+---------------+-------------------------+   |
//!         | votes, certs, resolver       | RS shards     | columns                 |   |
//!  +------v------------------------------v---------------v-------+                 |   |
//!  | simplex engine (Scheme = reports + ML-DSA-65, N5f1)         |                 |   |
//!  +------+---------------------------------------------+--------+                 |   |
//!         | automaton, relay, reporter                  | activity                 |   |
//!  +------v--------------------+                        |                          |   |
//!  | Gated + MacVoteGate       |<--- notarizations (R) -+                          |   |
//!  |   shards + columns out    |  gate_verify: block + R + column + Checker -------+   |
//!  +------+--------------------+                                                       |
//!  +------v--------------------------+                                                 |
//!  | marshal coding Marshaled        |  propose: R + pool + parallel tags/columns      |
//!  |   shards::Engine (Reed-Solomon) |  verify (certify): public block + R only        |
//!  +------+--------------------------+                                                 |
//!         | finalized blocks, in order (the log)                                       |
//!  +------v--------------------------+                                                 |
//!  | glue::executor                  |  one executed block per finalized block         |
//!  +------+--------------------------+                                                 |
//!  +------v--------------------------+                                                 |
//!  | stateful ordered mode           |  ledger.rs (glue::transfers against QMDB)       |
//!  |   finalized hook ---------------+--> pool prune, checker raise, epoch, wake ------+
//!  +---------------------------------+
//! ```
//!
//! # Erasure-coded dissemination and vote gating
//!
//! Blocks disseminate via `commonware_consensus::marshal::coding` (`Marshaled` and
//! `shards::Engine`) with Reed-Solomon shards (`coding_config_for_participants`). Consensus
//! proposals carry a [`types::BlockCommitment`], and each `Notarize` vote attaches the
//! validator's MAC [`report::Report`] keyed by `(round, commitment)`.
//!
//! ```text
//! Leader prepare (after own vote for parent, or on parent notarization):
//!   pool.select_excluding_slices_snapshot -> Checker + body + column transpose -> PreparedPrefix
//!   -> send EarlyColumn (low prio) -> Handoff::Wait (ready at max(certification, vote + build))
//!
//! Leader propose (once prepare answered Wait and parent is certified):
//!   reuse PreparedPrefix (dropped if (round, parent) differs or a step-bounded walk saw a removal)
//!   -> top up up to (cap - prefix.len) from post-prefix inserts and foreign-parent R rejections
//!   -> Checker + incremental body append + ColumnFinal (or cold Full) -> Block digest
//!   -> stage Report in LeaderReports -> Marshaled RS-encodes block -> Commitment
//!   -> MacVoteGate promotes Report under (round, Commitment)
//!   -> Gated::broadcast requests shard broadcast (high) -> Simplex syncs and publishes vote
//!   -> Gated::report(own Activity::Notarize) sends ColumnFinal or Full (normally after vote)
//!
//! Follower verify (before signing Notarize):
//!   assigned shard passes Merkle check (Marshaled::verify)
//!   + k shards reconstruct full Block (shards::Engine)
//!   + parent + block pass verify_public_block (context, height, R)
//!   + leader column passes Checker (durable rejections) -> Reports.insert
//!   => MacVoteGate resolves true -> Simplex signs Notarize
//!
//! Certify (after notarization):
//!   Marshaled::certify calls Application::verify (public block + R only, no column wait)
//!   so a withheld private column never stalls certification.
//! ```
//!
//! # Paper to code
//!
//! | Paper | Module / type |
//! | --- | --- |
//! | processor `p_i` | validator index in sorted committee, ML-DSA-65 [`types::ValidatorKey`] |
//! | user `u` | ML-DSA-65 key holder, [`types::Account`] = SHA-256 of public key |
//! | key `K_{u,i}` | [`tag::TagKey`] derived per epoch by [`checker::Checker`] |
//! | tag `tg_i` and length `t` | [`tag::Tag`], [`tag::Tags`], [`tag::tag_bits`] |
//! | submission `(tr, tg_1..tg_n)` | [`types::Submission`] sent over [`session`] |
//! | view `h`, `lead(h)` | Simplex `Context::round`, `Context::leader` |
//! | block `(h, H(c), Tr, R)` | [`types::Block`] |
//! | column `gamma_j` | [`types::Column`] over [`mod@column`] |
//! | vote with report `rho` | [`scheme::Vote`], [`report::Report`], [`scheme::Scheme`] |
//! | durable rejection set `Chk` | [`checker::Checker`], [`checker::Mailbox`] |
//! | decide way 2 (`R` in next block) | [`ledger::Ledger`] via [`report::status`] |
//! | decide way 1 (`n - f` agreeing votes) | [`report::fast_path`] (tested, not wired) |
//! | log `F(M)` | executed chain of [`types::Executed`] blocks |
//! | executed block stream | [`publish::Publisher`] and [`publish::BlockStream`] |
//!
//! # Limits
//!
//! Every remote decode is bounded by configuration. [`report::Report::MAX_ENTRIES`] (262,144) is
//! the single per-block transaction ceiling. At `n = 50` and the cap, worst-case sizes are
//! 32,771 B (32.00 KiB) per report, 1.72 MiB (1,804,150 B) per notarization, 24.75 MiB
//! (25,952,256 B) of transfers, 26.47 MiB (27,758,509 B) per compact block, 28.19 MiB
//! (29,562,677 B) per p2p backfill message ([`validator::max_p2p_message_size`]), and 22.00 MiB
//! (23,068,672 B) for the in-memory transaction vector. Session batches carry 1..=16 submissions
//! ([`session::wire::MAX_SUBMIT_BATCH`]) and charge the full batch quota before decoding any
//! submission.
//!
//! Retention windows bound ephemeral and coded-path memory at `n = 50` and the cap (binary MiB =
//! 2^20 B, 25-bit default unbound tags unless noted):
//! - `shards::Engine`: 16 buffered shards per peer (`1.56 MiB` max shard data at `k = 17`,
//!   `24.92 MiB` per peer, `1.19 GiB` across 49 peers) plus 16 commitment records (`775.56 MiB`
//!   for 16 cached full blocks, plus `77.86 MiB` per locally proposed block whose 50 shards remain
//!   cached).
//! - [`application::BuiltColumns`]: 8 proposed blocks of 50 pre-encoded columns (`312.52 MiB` at
//!   25-bit tags, `287.52 MiB` at 23-bit tags).
//! - [`column::Columns`]: per authenticated sender, 4 completed columns by arrival order
//!   (`156.26 MiB` at 25-bit tags, `143.76 MiB` at 23-bit tags), 2 early prefixes keyed by
//!   128-bit sender id (`78.13 MiB` at 25-bit, `71.88 MiB` at 23-bit), and 1 pending finalizer
//!   (`39.06 MiB` at 25-bit, `35.94 MiB` at 23-bit), totaling `273.45 MiB` at 25-bit tags
//!   across 50 senders.
//! - [`application::BlockDigests`]: 16 blocks of transaction digests (`8.00 MiB` per block,
//!   `128.00 MiB` total).
//! - [`application::Application`] prepared prefix: 1 slot (`102.81 MiB` own data at 25-bit tags,
//!   `99.69 MiB` at 23-bit tags, plus up to `88.00 MiB` if all 11 ancestor digest slices miss
//!   [`application::BlockDigests`]).
//! - Compact ledger cache (when no store is configured): 1 parent input block (`48.47 MiB`) plus
//!   8 in-flight execution summaries (`16.00 MiB` each, `128.00 MiB` total).
//! - [`scheme::Reports`]: 256 report rounds (`8.00 MiB` for one local report per round).
//! - [`application::NotarizationCache`]: notarizations at or above the last finalized view
//!   (`1.72 MiB` each).
//! - [`pool::SharedPool`]: defaults to 65 entries per account (one nonce window) and
//!   `max(256, 4 * max_transactions)` total (`1,048,576` entries at the cap, `285.00 MiB` payload
//!   at 25-bit tags before map and slab overhead).
//!
//! Together, these bounded windows sum to `2.93 GiB` (`2,997.67 MiB`, or `3.21 GiB` including
//! the default 4-block pool payload) at worst-case block density, before pool index overhead,
//! active notarizations, and cached shards on locally proposed blocks. Durable rejections are
//! bounded in age to 3 key epochs `[T - 1, T + 1]` rather than by per-epoch count. Session
//! connection and rate limits bound active traffic. Executed blocks, marshal archives, and QMDB
//! history are not pruned in this example.
//!
//! # Differences from the paper
//!
//! 1. **Commonware Simplex** uses nullify votes, certification, on-demand certificate fetches,
//!    leader timeouts, inactive-leader skipping (`SkipPolicy::Enabled`), and silent-voter
//!    forwarding (`ForwardPolicy::SilentVoters`). It runs with round-robin leaders, one view per
//!    term, `Application::prepare` pre-building a local prefix while returning `Handoff::Wait`,
//!    and `Floor::Genesis`.
//! 2. **No column fetch** means a validator missing a column abstains and lets the view time out.
//!    When advancing views, `Plan::Forward` resends this validator's columns for blocks it
//!    proposed to peers whose votes were not observed locally. The coded marshal sends nothing on
//!    a forward, and a validator that missed shards reconstructs from relayed shards or fetches
//!    the block during certification.
//! 3. **Rejections only** means `Checker` persists only rejections durably while valid tags are
//!    recomputed.
//! 4. **Derived keys over ML-KEM sessions** derive per-epoch keys from a per-epoch seed at each
//!    validator and deliver them over an ML-KEM-768 / ML-DSA-65 session (no Merkle batching of
//!    transcripts). A zero tag for a validator without a key fails verification except with
//!    probability `2^-t`, and mismatches are recorded durably.
//! 5. **Height-scoped key epochs** scope keys, tags, and `Checker` rejections by key epochs over
//!    block heights, bounding the age of durable rejection state to three epochs. Transactions
//!    expire two key epochs after the one they were tagged for, and senders re-tag on expiry.
//! 6. **Fixed validator set** runs one Simplex engine across all key epochs under a single
//!    never-ending consensus epoch (`FixedEpocher` of `u64::MAX`). Validator-set changes are not
//!    wired.
//! 7. **Waiting for `R`** makes a leader wait in `Application::propose` for its parent's
//!    notarization without fetching it explicitly. If `R` never arrives, the view times out.
//! 8. **One-block execution lag (way 2 only)** settles a block's transactions when the next block
//!    finalizes with `R`. Way 1 (`report::fast_path`) is implemented and tested but not wired.
//! 9. **Log membership vs settlement** maps status `yes` to log inclusion, while balance and
//!    windowed nonce settlement are enforced by `glue::transfers`, producing `Applied` or
//!    `Dropped`. Each account tracks its lowest unconsumed nonce (`base`) plus a 64-bit run-ahead
//!    bitmap covering `base + 1 ..= base + 64`: in-window unconsumed nonces apply in any order,
//!    while replays, `u64::MAX`, and nonces beyond `base + 64` settle `Dropped` without changing
//!    account state. Validators configured with an Exoware store publish signed executed block
//!    records via [`publish::Publisher`], and clients read verified records through
//!    [`publish::BlockStream`]. `Applied` is the only outcome the client concludes. A transfer is
//!    applied once an accepted block (`f + 1` matching validator signatures) marks it applied, or
//!    `f + 1` distinct validators report an account state with `consumed(nonce)` (below `base` or
//!    bitmap bit set) via `Request::Account`. Otherwise the helper returns `NotConfirmed` carrying
//!    what was observed (whether an accepted block reported `Dropped` and the `(f + 1)`-th highest
//!    `base` nonce), which is an observation rather than a negative outcome.
//! 10. **Two notions of epoch** keep consensus epochs (fixed at epoch 0 here) separate from key
//!     epochs over executed heights.
//! 11. **Upcoming-leader fanout and pushed view stream** let clients subscribe to consensus
//!     view changes (`Request::Views` -> coalesced `Response::View`) over their existing
//!     sessions and submit unbound transfers to the next `fanout` leaders (default 3) using
//!     the validators' `RoundRobin` elector. While proposing, a validator excludes every
//!     transaction from its own unprocessed ancestors, and excludes from other leaders'
//!     unprocessed ancestors only the transactions whose notarization `R` reached `2f + 1` yes
//!     votes. After execution, each validator prunes its own block's ordered transactions and
//!     every transaction settled as `Applied` or `Dropped`. A transfer rejected under another
//!     leader stays eligible so a faulty leader cannot burn it. Within the 64-slot account nonce
//!     window, order between a sender's transfers does not matter: a leader that orders a later
//!     in-window nonce first applies it harmlessly, and a stranded transfer costs one resend.
//!     Callers keep pipelined nonces at most 64 beyond the lowest unconfirmed nonce, matching the
//!     validator's default per-account pool cap of one full window (65 pending submissions).
//!
//! # Executed block publishing
//!
//! The [`publish`] module writes each validator's execution records signed under
//! [`PUBLISH_NAMESPACE`] to an Exoware store and reads them back through [`publish::BlockStream`].
//! A reader accepts a height once `f + 1` distinct validators sign the identical record for that
//! height. When a validator configures a store, each archived [`types::Executed`] block retains
//! its `settled` and `pending` transfer lists for [`publish::Publisher`]. When no store is
//! configured, archived [`types::Executed`] blocks omit both transfer lists, and execution reads
//! the parent block's pending transfers from a 1-block memory cache of the parent input block or,
//! after a restart, from marshal's finalized block archive. Whether a store is configured is fixed
//! for a validator's data directory and checked at startup against any non-genesis executed tip.

/// Namespace for validator-to-validator p2p handshakes.
pub const P2P_NAMESPACE: &[u8] = b"_COMMONWARE_MAC_P2P";

/// Namespace for user-to-validator session handshakes.
pub const SESSION_NAMESPACE: &[u8] = b"_COMMONWARE_MAC_SESSION";

/// Namespace for Simplex consensus votes and certificates.
pub const CONSENSUS_NAMESPACE: &[u8] = b"_COMMONWARE_MAC_CONSENSUS";

/// Namespace for signed executed block records published to an Exoware store.
pub const PUBLISH_NAMESPACE: &[u8] = b"_COMMONWARE_MAC_PUBLISH";

pub mod application;
pub mod checker;
pub mod column;
pub mod gate;
pub mod ledger;
pub mod pool;
pub mod publish;
pub mod report;
pub mod scheme;
pub mod session;
pub mod tag;
pub mod types;
pub mod validator;

#[cfg(test)]
mod e2e_tests;
#[cfg(test)]
mod ordering_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_consensus::{
        simplex::{
            scheme::Namespace as SimplexNamespace,
            types::{Proposal, Subject},
        },
        types::{Epoch, Round, View},
    };
    use commonware_cryptography::{
        Digest as _, Signer as _, Verifier as _,
        certificate::{Namespace as _, Subject as _},
        ml_dsa::{MlDsa65, PrivateKey as MlDsaPrivateKey},
        sha256::Digest as Sha256Digest,
        transcript::{Transcript, Version as TranscriptVersion},
    };
    use commonware_math::algebra::Random as _;
    use commonware_utils::{test_rng, union, union_unique};

    #[test]
    fn namespaces_are_distinct_and_prefix_disjoint() {
        let all = [
            P2P_NAMESPACE,
            SESSION_NAMESPACE,
            CONSENSUS_NAMESPACE,
            PUBLISH_NAMESPACE,
        ];
        for ns in all {
            assert!(ns.starts_with(b"_COMMONWARE_MAC_"));
        }

        // Pairwise distinct and none is a prefix of another (guards plain suffix unions).
        for (i, a) in all.iter().enumerate() {
            for (j, b) in all.iter().enumerate() {
                if i == j {
                    continue;
                }
                assert_ne!(a, b);
                assert!(!b.starts_with(a), "namespace {a:?} must not prefix {b:?}");
            }
        }

        // Simplex extensions of CONSENSUS_NAMESPACE do not collide with p2p or session namespaces.
        let proposal = Proposal::new(
            Round::new(Epoch::zero(), View::new(1)),
            View::zero(),
            Sha256Digest::EMPTY,
        );
        let derived = SimplexNamespace::derive(CONSENSUS_NAMESPACE);
        let notarize_ns = Subject::Notarize {
            proposal: &proposal,
        }
        .namespace(&derived);
        let nullify_ns = Subject::<Sha256Digest>::Nullify {
            round: proposal.round,
        }
        .namespace(&derived);
        let finalize_ns = Subject::Finalize {
            proposal: &proposal,
        }
        .namespace(&derived);
        let p2p_stream_ns = union(P2P_NAMESPACE, b"_STREAM");
        let p2p_tracker_ns = union(P2P_NAMESPACE, b"_TRACKER_IP");
        let consensus_seed_ns = union(CONSENSUS_NAMESPACE, b"_SEED");
        let extended: [&[u8]; 9] = [
            P2P_NAMESPACE,
            SESSION_NAMESPACE,
            PUBLISH_NAMESPACE,
            p2p_stream_ns.as_slice(),
            p2p_tracker_ns.as_slice(),
            notarize_ns,
            nullify_ns,
            finalize_ns,
            consensus_seed_ns.as_slice(),
        ];
        // Pairwise distinct across all protocol suffixes, and cross-family prefix-disjoint.
        for (i, a) in extended.iter().enumerate() {
            for (j, b) in extended.iter().enumerate() {
                if i == j {
                    continue;
                }
                assert_ne!(a, b);
                if *a != P2P_NAMESPACE {
                    assert!(!b.starts_with(a), "{a:?} must not prefix {b:?}");
                }
            }
        }

        // Length-delimited union_unique outputs remain pairwise disjoint across all extensions.
        let sample = b"payload";
        let framed: Vec<Vec<u8>> = extended.iter().map(|ns| union_unique(ns, sample)).collect();
        for (i, a) in framed.iter().enumerate() {
            for (j, b) in framed.iter().enumerate() {
                if i != j {
                    assert_ne!(a, b);
                }
            }
        }

        // Cross-protocol SAKE transcript vs Simplex vote signing domains are mutually unusable.
        let mut rng = test_rng();
        let sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let pk = sk.public_key();
        let sake_session = Transcript::new(SESSION_NAMESPACE, TranscriptVersion::V1)
            .fork(b"_COMMONWARE_CRYPTOGRAPHY_SAKE")
            .summarize();
        let sake_p2p = Transcript::new(&p2p_stream_ns, TranscriptVersion::V1)
            .fork(b"_COMMONWARE_CRYPTOGRAPHY_SAKE")
            .summarize();
        assert_ne!(sake_session, sake_p2p);
        let sig_session = sake_session.sign(&sk);
        assert!(sake_session.verify(&pk, &sig_session));
        assert!(!sake_p2p.verify(&pk, &sig_session));
        assert!(!pk.verify(notarize_ns, sake_session.as_ref(), &sig_session));
        assert!(!pk.verify(
            consensus_seed_ns.as_slice(),
            sake_session.as_ref(),
            &sig_session
        ));
        assert!(!pk.verify(PUBLISH_NAMESPACE, sake_session.as_ref(), &sig_session));
    }
}
