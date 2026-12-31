//! Ordered delivery of finalized blocks.
//!
//! # Architecture
//!
//! The core of the module is the unified [`core::Actor`]. It marshals finalized blocks into order by:
//!
//! - Receiving uncertified blocks from a broadcast mechanism
//! - Receiving notarizations and finalizations from consensus
//! - Reconstructing a total order of finalized blocks
//! - Providing a backfill mechanism for missing blocks
//!
//! The actor interacts with several components:
//! - [`crate::Reporter`]: Receives ordered, finalized blocks at-least-once
//! - [`crate::simplex`]: Provides consensus messages
//! - Application: Provides verified blocks
//! - [`commonware_broadcast::buffered`]: Provides uncertified blocks (standard mode)
//! - [`coding::shards::Engine`]: Provides erasure-coded shards (coding mode)
//! - [`resolver`]: Provides a backfill mechanism for missing blocks
//!
//! # Design
//!
//! ## Delivery
//!
//! The actor delivers each finalized block from its starting height onward, in height order and
//! at least once. Installing a floor can skip ahead. A restart or a floor installation can
//! redeliver already reported blocks with fresh acknowledgements, so reporters must handle
//! duplicates.
//!
//! ## Finalization
//!
//! The actor uses a view-based model to track the state of the chain. Each view corresponds
//! to a potential block in the chain. The actor will only finalize a block (and its ancestors)
//! if it has a corresponding finalization from consensus.
//!
//! _It is possible that there may exist multiple finalizations for the same block in different views. Marshal
//! only concerns itself with verifying a valid finalization exists for a block, not that a specific finalization
//! exists. This means different Marshals may have different finalizations for the same block persisted to disk._
//!
//! ## Backfill
//!
//! The actor provides a backfill mechanism for missing blocks. If the actor notices a gap in its
//! knowledge of finalized blocks, it will request the missing blocks from its peers. This lets
//! the actor catch up to the rest of the network if it falls behind. When notarizations stay
//! local, [Counted Pages](#counted-pages) can repair a gap from its lowest height.
//!
//! ## Message Sizes
//!
//! Marshal sends requests, responses, and errors through its resolver on the backfill network, and
//! its buffer ([`commonware_broadcast::buffered`] or [`coding::shards::Engine`]) disseminates
//! blocks or their shards. `V` and `S` are the variant and certificate verifier given to
//! [`max_payload_size`]:
//!
//! ```text
//! Any payload on a muxer subchannel:
//!
//! +---------------------------+---------+
//! | subchannel (varint, 1-10) | payload |
//! +---------------------------+---------+
//!
//! Request for Key::Block (tag 0, subject 0):
//!
//! +--------+---------+-------------+----------------------------------+
//! | id (8) | tag (1) | subject (1) | commitment (V::Commitment::SIZE) |
//! +--------+---------+-------------+----------------------------------+
//!
//! Request for Key::Finalized (tag 0, subject 1):
//!
//! +--------+---------+-------------+-----------------------+
//! | id (8) | tag (1) | subject (1) | height (varint, 1-10) |
//! +--------+---------+-------------+-----------------------+
//!
//! Request for Key::Notarized (tag 0, subject 2):
//!
//! +--------+---------+-------------+----------------------+---------------------+
//! | id (8) | tag (1) | subject (1) | epoch (varint, 1-10) | view (varint, 1-10) |
//! +--------+---------+-------------+----------------------+---------------------+
//!
//! Response for Key::Block (tag 1):
//!
//! +--------+---------+----------------------+----------------+
//! | id (8) | tag (1) | length (varint, 1-5) | backfill block |
//! +--------+---------+----------------------+----------------+
//!
//! Response for Key::Finalized (tag 1):
//!
//! +--------+---------+----------------------+--------------+-------------------+
//! | id (8) | tag (1) | length (varint, 1-5) | finalization | application block |
//! +--------+---------+----------------------+--------------+-------------------+
//!
//! Response for Key::Notarized (tag 1):
//!
//! +--------+---------+----------------------+--------------+----------------+
//! | id (8) | tag (1) | length (varint, 1-5) | notarization | backfill block |
//! +--------+---------+----------------------+--------------+----------------+
//!
//! Error (tag 2):
//!
//! +--------+---------+
//! | id (8) | tag (1) |
//! +--------+---------+
//!
//! Notarization or finalization:
//!
//! +----------------------+---------------------+-----------------------------------+
//! | epoch (varint, 1-10) | view (varint, 1-10) | parent (varint, 1-10)             |
//! +----------------------+-----------+---------+-----------------------------------+
//! | commitment (V::Commitment::SIZE) | certificate (up to S::max_certificate_size) |
//! +----------------------------------+---------------------------------------------+
//!
//! Backfill block under standard, and each buffered broadcast message:
//!
//! +---------------------------------------------------------+
//! | application block (up to the application block bound)   |
//! +---------------------------------------------------------+
//!
//! Backfill block under coding:
//!
//! +---------------------------------------------------------+-------------------+
//! | application block (up to the application block bound)   | coding config (4) |
//! +---------------------------------------------------------+-------------------+
//!
//! Shard:
//!
//! +------------------+-----------+-------+
//! | commitment (100) | index (2) | chunk |
//! +------------------+-----------+-------+
//!
//! Chunk (Reed-Solomon):
//!
//! +----------------------------+---------------------+-----------------------+
//! | shard length (varint, 1-5) | shard (shard width) | index (2)             |
//! +----------------+-----------+---------------------+-----------------------+
//! | leaf count (4) | sibling count (varint, 1-5)     | siblings (n x digest) |
//! +----------------+---------------------------------+-----------------------+
//! ```
//!
//! [`max_payload_size`] sizes every varint at its widest, every certificate at
//! `S::max_certificate_size` for committees of at most the given size, and every backfill block at
//! its bound. It returns the larger of the backfill and buffer bounds.
//!
//! The buffer bound is the application block bound under [`standard`]. Under [`coding`], it is
//! the largest shard bound for the backfill block bound across committees of 4 to the given size.
//!
//! The application block bound is what
//! [`BoundedBlock::max_encode_size`](crate::BoundedBlock::max_encode_size) reports for
//! [`Config::block_codec_config`]. Every application block marshal holds must fit within it: the
//! blocks [`Application::prepare`](crate::Application::prepare) and
//! [`Application::propose`](crate::Application::propose) return, the genesis anchor, and every
//! block passed to [`core::Mailbox`].
//!
//! Every network that carries backfill or the buffer must admit [`max_payload_size`], or its
//! [`prefixed`] size when marshal runs on a muxer subchannel. The counted channel carries
//! messages of at most [`counted::max_payload_size`]. [`coding::shards::Engine`] also
//! relays the shards it receives, so its receiver must yield no payload larger than its sender's
//! network admits.
//!
//! Every node that runs marshal on one network must give marshal and its buffer the same block
//! codec configuration and limits. Across restarts, neither the application block bound nor the
//! `max_message_size` of a network that carries backfill or the buffer may decrease while stored
//! blocks remain.
//!
//! [`prefixed`]: commonware_p2p::utils::mux::prefixed
//!
//! ## Storage
//!
//! The actor uses a combination of internal and external ([`store::Certificates`],
//! [`store::Blocks`]) storage to store blocks and finalizations. Internal storage (prunable
//! on-disk caches) is used for data that is only needed for a short period of time, such as
//! unverified blocks or, when they transfer, notarizations. External storage (archive
//! backends) is used to persist finalized blocks and certificates.
//!
//! Marshal stores finalized blocks from a configurable starting height (or, floor) onward.
//! This allows for state sync from a specific height rather than from genesis. The floor
//! is supplied as a finalization. Marshal obtains the corresponding block asynchronously,
//! from local storage, the buffer, or peers, before dispatching application blocks starting
//! at that height. Installing a floor may prune older history if [`store::Blocks`] supports
//! pruning, but keeps the stored block preceding the floor.
//!
//! _History below the starting height may be unavailable to peers. This feature is only
//! recommended for applications that support state sync and do not require full block history to
//! participate in consensus._
//!
//! ## Scheme Changes
//!
//! Marshal uses one certificate verifier type. With [`commonware_cryptography::impl_certificate_indexed!`], an application
//! generates a flat, zero-`dyn` multi-era verifier whose provider selects the active era by
//! epoch. The wrapper preserves each scheme's native certificate encoding with no tag byte, so
//! marshal can read certificates stored or served by peers running the original schemes. It
//! never signs, so each era's engine runs on its own scheme and marshal takes the engine's
//! certificates through `report_certificate`. The application implements
//! [`CertificateVerifier`](crate::simplex::scheme::CertificateVerifier) for the generated verifier
//! and declares its transferability there.
//!
//! ```text
//!   epochs         0..5                5..9                9..
//!   engine         on A                on B                on C
//!                    |                   |                   |
//!             Certificate::A      Certificate::B      Certificate::C
//!                    +-------------------+-------------------+
//!                                        v
//!                         marshal on indexed Verifier
//! ```
//!
//! One provider configuration decodes stored certificates from every epoch. The application
//! opens its [`store::Certificates`] archive with `Provider::certificate_codec_config_unbounded`
//! of the provider it gives marshal, as marshal does for its own caches.
//!
//! ## Reads of Finalized Heights
//!
//! The actor is the only writer of [`store::Blocks`] and [`store::Certificates`]. A separate
//! task holds their [`store::BlockReader`] and [`store::CertificateReader`]. Height lookups from
//! [`core::Mailbox`] go straight to that task. Peer requests wait for the actor to forward them.
//! Once forwarded, their reads can finish while the actor writes or waits for a sync.
//!
//! ```text
//!  lookup by height --> reader task --hit-----------------> caller
//!                            |
//!                            +--miss or pending floor-----> actor --> caller
//!
//!  peer request     --> actor --> reader task --hit-------> peer
//! ```
//!
//! Each store publishes writes by the time their sync completes. A hit can precede durability.
//! A local miss joins the actor's queue behind earlier messages. If a read is interrupted, the
//! reader drops the reply and both tasks stop.
//!
//! A prune request leaves the published views available. Each store removes heights from
//! its view as it prunes. A read that already loaded a view may still return a removed
//! height. An overflowed lookup below a queued prune can miss immediately.
//!
//! After a floor request returns, the actor handles local height lookups until it applies
//! or discards the floor, including while it waits for the anchor block. [`Start::Floor`]
//! routes even the first lookup through the actor. Other startup modes let readers serve
//! stored heights during recovery.
//!
//! Before reopening the archives, finish or cancel all outstanding reads.
//!
//! ## Serving Blocks and Notarizations
//!
//! Marshal uses its live index to prepare a read without copying the index. The reader
//! keeps the selected records alive across I/O.
//!
//! ```text
//! peer asks for       actor selects                    reader checks
//! block commitment    one candidate per store  ----->  key and full commitment
//! notarized round     proof and block by view  ----->  round and full commitment
//! ```
//!
//! The actor pairs a proof and block only when both index entries are in memory and name
//! the same digest. Otherwise it reads the proof first and looks up the commitment it names.
//! If the key is ambiguous, the record is unflushed or the store cannot prepare the read,
//! the actor handles the lookup itself.
//!
//! ## Durability
//!
//! Marshal stores finalized blocks in [`store::Blocks`] and their finalizations in
//! [`store::Certificates`]. After it writes a block and its finalization, it syncs both stores
//! before it delivers the block in an [`Update::Block`]. When consensus reports a finalization,
//! marshal first syncs it into its cache.
//!
//! Messages that wait together share these syncs. Marshal caches all their finalizations with one
//! sync per epoch, handles the messages in order, and then syncs both stores once.
//!
//! If either archive sync is interrupted, the actor stops without delivering the block
//! or waiting for the other sync. A write failure returned to the actor is fatal.
//!
//! ```text
//!                                 marshal waits    later      both syncs in flight
//!                                 |<-------->|     messages   |<------>|
//!  consensus              report--.
//!  cache                          w==========#-----.
//!  store::Blocks                                   w..........========#
//!  store::Certificates                             w..........================#
//!  application                                                                  > Update::Block(H)
//!
//!  a stop in              <------- 1 --------|---------- 2 -----------|-- 3 --|--- 4 --->
//!  is sure to leave
//!    in the cache                                        f                f       f
//!    in Blocks                                                            B       B
//!    in Certificates                                                              f
//!
//!  w buffered write    . no sync yet    = sync in flight    # durable    --. then    > delivery
//!  f finalization of H    B block H
//! ```
//!
//! Marshal delivers a block only when [`store::Certificates`] durably holds a finalization at or
//! above the block's height, so acknowledging a delivered block never moves the
//! [processed height](core::Processed) above the highest stored finalization. Every stored block
//! below a finalized block is one of its ancestors, so that finalization also covers a block that
//! has none of its own. The block at height zero is delivered without one, and a locally trusted
//! anchor ([`Start::Anchor`]) advances the processed height without storing a certificate. The
//! rule applies to every block [`store::Blocks`] serves, including a block that marshal did not
//! write.
//!
//! The two syncs run concurrently, so a process that stops between them (span 3) can leave one
//! store holding a height that the other lacks. The figure draws [`store::Blocks`] finishing
//! first. A restart can then find either of two states:
//!
//! - A finalization without its block. Marshal tries to recover the block from local data or
//!   peers, and it does not deliver that height until it has the block.
//! - A block above every stored finalization. Marshal does not deliver it until a finalization
//!   at or above its height is durable. A finalization that consensus reported is cached before
//!   its block is written, so at startup marshal restores the cached finalization of the highest
//!   such block that has one. A finalization delivered by the resolver is not cached, and marshal
//!   does not request one. Its block waits until its height is hinted again with
//!   [`core::Mailbox::hint_finalized`] (when finalizations transfer) or a finalization at or above
//!   its height is stored.
//!
//! After a restart that follows an interrupted sync:
//!
//! | Height | [`store::Blocks`] | [`store::Certificates`] |
//! |--------|-------------------|-------------------------|
//! | H-2    | stored            | stored                  |
//! | H-1    | stored            | stored                  |
//! | H      | stored            | missing                 |
//!
//! If the cache lacks the finalization of H, [`Identifier::Latest`] is the block at H-1 and marshal
//! delivers through H-1. It delivers H once a finalization for H or a later height is durable.
//!
//! A block can also be stored without a finalization while marshal fills a gap. Marshal can reach
//! an ancestor of a finalized block by following parent links, and a block stored this way may
//! never receive a finalization of its own. [`core::Mailbox::get_finalization`] can return `None`
//! for such a block even after marshal delivers it.
//!
//! ## Certificate Transferability
//!
//! A [`CertificateVerifier`](crate::simplex::scheme::CertificateVerifier) declares which
//! certificates a peer can verify. Marshal trusts local consensus reports in every mode.
//! The table compares `Transfer::All` with `Transfer::Nothing`.
//!
//! With `Transfer::Finalizations`, Marshal verifies floors, serves finalizations and honors
//! `hint_finalized`. It keeps sibling gates and uses commitment fetches for notarized blocks.
//! It walks parents below a known tip without requesting a separate certificate for each height.
//!
//! | Area | Transferable | Non-transferable |
//! |---|---|---|
//! | Local reports | Marshal trusts local reports. Consensus notarizes at most one payload per view. | Marshal trusts local reports. Consensus can notarize and certify several payloads per view. |
//! | Sibling certification gates | `certify` drops other gates of the same round | Sibling gates of the same round stay live until claimed or pruned |
//! | `CommitmentFallback::FetchByRound` and `hint_notarized` | Fetches `Key::Notarized { round }` (served once notarized) | Fetches `Key::Block(commitment)` with the same round bound (served by any peer holding the block) |
//! | `DigestFallback::FetchByRound` | Fetches `Key::Notarized { round }` | Issues no network fetch and waits for local availability only |
//! | Gap repair | Parent walkback plus up to `max_repair` parallel `Key::Finalized { height }` | Marshal walks parent commitments with `Key::Block`. With [`core::Actor::start_counted`], it also schedules bodies for decided pages among the lowest `max_repair` missing heights. |
//! | Serving `Key::Finalized` / `Key::Notarized` | Serves both to peers | Answers both as unavailable without faulting the requester |
//! | Notarizations archive | Keeps at most one notarization per round, and `certified` waits for its sync and the block's | Keeps none (no partition, write or sync), and `certified` waits for the block's sync alone |
//! | `hint_finalized` | Issues targeted `Key::Finalized { height }` | Does nothing |
//! | `Start::Floor` and `set_floor` | Verifies certificate via `provider.scoped(epoch)` (panics if invalid or missing) | Logs a warning and trusts the supplied floor without consulting the provider. A gap-free chain through a later finalization can prove that marshal already processed a missing floor block. A round that is too high permanently denies round-bound fetches at or below it. |
//! | `get_finalization` | Returns the stored finalization | Returns the stored local receipt, or `None` if Marshal has no finalization for that height. |
//! | Stored block above every finalization | Released by `hint_finalized` or a later finalization | Marshal can restore a cached finalization on restart. A covering finalization or a floor can also release the block. |
//!
//! The pure `simplex::unsigned` engine uses `Transfer::Nothing`. Its quorum receipts contain at
//! least `Q` participants. A decision based on `Finalized` statements needs at least `f + 1`.
//! The signed variant uses `Transfer::Finalizations`. A covering certificate lets Marshal
//! recover ancestor blocks without a certificate at each height.
//!
//! ### Counted Pages
//!
//! When notarizations stay local, [`core::Actor::start_counted`] adds a counted channel that
//! repairs gaps below the tip. When `f + 1` committee members send the same final commitments,
//! Marshal can fetch those bodies. It delivers each contiguous prefix in order while the
//! parent walk continues. A fetch for a height that another path stores in the
//! meantime stays in the resolver until the resolver accepts a response or the processed height
//! reaches that height.
//! Counted pages recover commitments only at or below the local finalized tip. To cross an
//! epoch boundary, a lagging node needs local finality evidence, a configured floor or a
//! transferable finalization from a peer.
//! The [`counted`] module describes the channel, its wire format and the bounds an operator
//! configures.
//!
//! ### Epoch Boundaries
//!
//! With a non-transferable scheme, marshal cannot raise its finalized tip by asking peers. A
//! lagging node learns that the last block of an epoch is final only from the consensus engine of
//! that epoch, so an orchestrator must keep a finished epoch's engine and Marshal wrapper running
//! (without pruning the boundary block) while peers may still need to cross that boundary. A node
//! further behind than the oldest running epoch needs a trusted floor installed out of band via
//! [`Start::Floor`] or [`core::Mailbox::set_floor`].
//!
//! ## Limitations and Future Work
//!
//! - Only works with [crate::simplex] rather than general consensus.
//! - With transferable notarizations, assumes at most one notarization per view.
//! - Uses [`broadcast::buffered`](`commonware_broadcast::buffered`) for broadcasting and receiving
//!   uncertified blocks from the network.

use crate::{
    Block,
    types::{Height, Round},
};
use commonware_cryptography::{Digest, Digested};
use commonware_storage::archive;
use commonware_utils::{Acknowledgement, acknowledgement::Exact};

mod config;
pub use config::{Config, Start};
mod limits;
pub use limits::max_payload_size;

pub mod ancestry;
pub(crate) mod application;
pub mod coding;
pub mod core;
commonware_macros::stability_mod!(ALPHA, pub mod counted);
pub mod resolver;
pub mod standard;
pub mod store;

#[cfg(all(test, feature = "arbitrary"))]
mod conformance;

#[cfg(test)]
pub mod mocks;

#[cfg(test)]
mod counted_tests;

#[cfg(test)]
mod transfer_tests;

#[cfg(test)]
mod unsigned_tests;

/// An identifier for a block request.
pub enum Identifier<D: Digest> {
    /// The height of the block to retrieve.
    Height(Height),
    /// The digest of the block to retrieve.
    Digest(D),
    /// The block named by the highest finalization in [`store::Certificates`]. Marshal may lack
    /// this block and some of the blocks below it, and it delivers no block above this block's
    /// height. The Durability section of the [module docs](self) explains both.
    Latest,
}

// Allows using u64 directly for convenience.
impl<D: Digest> From<Height> for Identifier<D> {
    fn from(src: Height) -> Self {
        Self::Height(src)
    }
}

// Allows using &Digest directly for convenience.
impl<D: Digest> From<&D> for Identifier<D> {
    fn from(src: &D) -> Self {
        Self::Digest(*src)
    }
}

// Allows using archive identifiers directly for convenience.
impl<D: Digest> From<archive::Identifier<'_, D>> for Identifier<D> {
    fn from(src: archive::Identifier<'_, D>) -> Self {
        match src {
            archive::Identifier::Index(index) => Self::Height(Height::new(index)),
            archive::Identifier::Key(key) => Self::Digest(*key),
        }
    }
}

/// An update reported to the application, either a new finalized tip or a finalized block.
///
/// Finalized tips are reported as soon as known, whether or not we hold all blocks up to that height.
/// Finalized blocks are reported from the starting height onward, in height order without gaps.
/// Installing a floor can skip ahead. A restart or a floor installation can redeliver already
/// reported blocks with fresh acknowledgements.
#[derive(Clone, Debug)]
pub enum Update<B: Block, A: Acknowledgement = Exact> {
    /// A new finalized tip and the finalization round.
    ///
    /// This update can be reported before the finalized block and finalization archives complete
    /// a durable sync. Applications must not use this update as a storage durability signal.
    /// [`Update::Block`] signals that its block is durable.
    Tip(Round, Height, B::Digest),
    /// A new finalized block and an [Acknowledgement] for the application to signal once processed.
    ///
    /// Marshal waits to mark a block as delivered until the application explicitly acknowledges the
    /// update. Dropping an [Acknowledgement] while marshal still waits for it stops marshal.
    ///
    /// Cloning the update shares the immutable block, so applications can fan it out without requiring
    /// block clones. Marshal only considers the block delivered once every acknowledgement is handled.
    ///
    /// Marshal only emits a block after durably persisting it, so applications that keep state
    /// derived from a block can read the same block after a restart. See [core::Processed] for
    /// the block that backs the processed height.
    Block(Digested<B>, A),
}
