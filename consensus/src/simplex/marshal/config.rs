use crate::{
    Block,
    simplex::types::{Finalization, Notarization},
    types::{Epoch, Epocher, ViewDelta},
};
use commonware_codec::Codec;
use commonware_cryptography::{
    Digest, Digestible,
    certificate::{Provider, Verifier},
};
use commonware_parallel::Strategy;
use commonware_runtime::buffer::paged::CacheRef;
use commonware_storage::journal::segmented::value_cache::ValueCache;
use std::num::{NonZeroU64, NonZeroUsize};

/// Startup anchor for marshal.
///
/// Durable progress from a previous run takes precedence when it already supersedes the configured
/// anchor. That progress includes the processed round floor. The round floor covers every
/// finalization round seen for a processed block or an installed floor anchor, and every round of
/// an epoch that ends at or below such a block. A later start neither verifies nor fetches a floor
/// whose round the processed round floor covers.
pub enum Start<S: Verifier, C: Digest, B> {
    /// Start from the height-zero genesis block.
    Genesis(B),
    /// Start from a locally trusted, already-processed anchor block.
    ///
    /// The anchor is stored as finalized and recorded as processed without a finalization
    /// certificate or pruning. Installing it does not advance `Identifier::Latest`, which reads
    /// the highest stored finalization. `Latest` trails the anchor when no finalization at or
    /// above it is stored, and may already be above it when a successor is finalized. Delivery and
    /// gap repair begin at the height above it, and the round floor covers every epoch ending at
    /// or below the anchor. Durable progress above the anchor takes precedence on restart. The anchor height must be less than `u64::MAX`.
    Anchor(B),
    /// Start from a finalized commitment.
    ///
    /// If the round is still uncovered, marshal verifies the finalization. When its
    /// block is missing, a gap-free chain from the processed height through a later
    /// finalization can prove that the block was already processed. Marshal checks
    /// again as blocks and finalizations arrive.
    Floor(Finalization<S, C>),
}

/// Marshal configuration.
///
/// # Epocher and Provider Coverage
///
/// Any height marshal is asked to sync must be covered by both the
/// [epocher](Self::epocher) and the [provider](Self::provider). If either returns `None` for a
/// requested height, responses to resolver requests for it are ignored: the request is retired
/// without validating the response, attributing it to the serving peer, or retrying. If the data
/// is no longer needed (say a duplicate request for a height we've long since processed), this is
/// harmless. However, failing to provide either the epocher or the provider for a height we still
/// require to process the canonical chain will lead marshal to stall.
///
/// ## Safe Pruning
///
/// Applications may prune epocher/provider entries once the last processed
/// height passes a prune target. The last processed height can be
/// derived from an `Update::Block` at height `H` as
/// `H - max_pending_acks` (the maximum backlog of blocks the application can buffer).
pub struct Config<P, ES, T, AB, B, SB, C = <AB as Digestible>::Digest>
where
    AB: Block + Codec,
    C: Digest,
    P: Provider<Scope = Epoch>,
    ES: Epocher,
    T: Strategy,
{
    /// Provider of the verifier of each epoch. A coding marshal also reads its roster.
    ///
    /// Must cover every epoch that contains heights the marshal will sync.
    pub provider: P,

    /// Configuration for epoch lengths across block height ranges.
    ///
    /// Must cover every height the marshal will sync.
    pub epocher: ES,

    /// Startup anchor for marshal's processed floor.
    pub start: Start<P::Verifier, C, B>,

    /// The prefix to use for all partitions.
    ///
    /// Derived cache partition names append up to 56 bytes, so this prefix must be at most
    /// 199 bytes to stay within `Storage`'s 255-byte partition name limit.
    pub partition_prefix: String,

    /// Size of backfill request/response mailbox.
    pub mailbox_size: NonZeroUsize,

    /// Minimum number of views to retain temporary data after the application processes a block.
    ///
    /// Useful for keeping around information that peers may desire to have. Data is kept for at
    /// least this many views behind the previously witnessed finalization round. That round
    /// advances with the finalizations of processed blocks and installed floor anchors.
    ///
    /// Views restart with each epoch, so the views the window lacks in that round's epoch are
    /// counted one per height below the epoch, and the epoch containing the lowest such height is
    /// kept whole. Where the [epocher](Self::epocher) cannot place those heights, each earlier
    /// epoch counts for one view, so at most this many earlier epochs stay.
    ///
    /// ```text
    /// window of 10 views behind the previously witnessed round P, epochs of 4 heights
    /// (`=` kept, `.` eligible for pruning)
    ///
    ///   P = (8, 15)   ep 7 ........ | ep 8  . . . . . = = = = = = = = = = P
    ///                 the window fits in epoch 8, so prune below (8, 5) and all earlier epochs
    ///
    ///   P = (8, 3)    ep 5 ........ | ep 6 = = = = | ep 7 = = = = | ep 8  = = = P
    ///                 epoch 8 has 3 of the 10 views, and the 7 heights below it reach into epoch 6
    /// ```
    pub view_retention: ViewDelta,

    /// Number of views in each section of the round cache, which marshal deletes in whole sections.
    /// Blocks cached by height use the same number of heights.
    ///
    /// Keep this value fixed for the life of a [partition prefix](Self::partition_prefix). Startup
    /// panics if a stored item maps to a different section.
    pub prunable_items_per_section: NonZeroU64,

    /// The page cache to use for the freezer journal.
    pub page_cache: CacheRef,

    /// Cache of the blocks in every epoch's block archives, or `None` to read them from storage.
    ///
    /// A block stored in several of these archives takes an entry in each until its section is
    /// pruned, so size the cache in entries rather than blocks. Share it with the
    /// finalized-blocks store to hold both under one capacity.
    pub block_cache: Option<ValueCache<SB>>,

    /// Cache of every epoch's notarizations, or `None` to read them from storage.
    pub notarization_cache: Option<ValueCache<Notarization<P::Verifier, C>>>,

    /// Cache of every epoch's finalizations, or `None` to read them from storage. Share it with
    /// the finalizations store to hold both under one capacity.
    pub finalization_cache: Option<ValueCache<Finalization<P::Verifier, C>>>,

    /// The size of the replay buffer for storage archives.
    pub replay_buffer: NonZeroUsize,

    /// The size of the write buffer for the key journal of storage archives.
    pub key_write_buffer: NonZeroUsize,

    /// The size of the write buffer for the value journal of storage archives.
    pub value_write_buffer: NonZeroUsize,

    /// Codec configuration for the block type.
    /// [`max_payload_size`](crate::simplex::marshal::max_payload_size) sizes marshal's payloads from the
    /// block bound this configuration reports.
    pub block_codec_config: AB::Cfg,

    /// Maximum number of missing finalized heights fetched from peers at a time.
    ///
    /// Repair fetches the lowest missing heights above the processed height and moves up as they
    /// fill, so a larger value fills a gap with more parallel requests. Blocks requested by
    /// commitment, hints, and subscriptions are not counted.
    ///
    /// It is also the most deliveries marshal handles between two passes over its mailbox. A
    /// delivered notarized or certified block waits for its own flush, so such a batch can hold
    /// the next mailbox message for up to this many flushes.
    pub max_repair: NonZeroUsize,

    /// Maximum number of dispatched blocks awaiting application acknowledgement,
    /// with up to twice this many finalized blocks retained in memory for subsequent
    /// dispatch without archive reads.
    pub max_pending_acks: NonZeroUsize,

    /// Strategy for parallel operations.
    pub strategy: T,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        simplex::{
            marshal::{coding::types::CodedBlock, mocks::block::Block},
            scheme::ed25519,
            types::Context,
        },
        types::{FixedEpocher, coding::Commitment},
    };
    use commonware_coding::ReedSolomon;
    use commonware_cryptography::{
        certificate::ConstantProvider,
        ed25519::PublicKey,
        sha256::{Digest as Sha256Digest, Sha256},
    };
    use commonware_parallel::Sequential;

    #[test]
    fn config_compiles_with_distinct_application_and_start_blocks() {
        type AB = Block<Sha256Digest, Context<Sha256Digest, PublicKey>>;
        type TestCommitment = Commitment<AB, ReedSolomon<Sha256>, Sha256>;
        type B = CodedBlock<AB, ReedSolomon<Sha256>, Sha256>;
        type Provider = ConstantProvider<ed25519::Scheme<PublicKey>, Epoch>;

        fn assert_well_formed<T>() {}

        assert_well_formed::<Config<Provider, FixedEpocher, Sequential, AB, B, B, TestCommitment>>(
        );
    }
}
