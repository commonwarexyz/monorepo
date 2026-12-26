//! Marshal configuration.

use crate::multimmit::config::Protocol;
use commonware_cryptography::Digest;
use commonware_runtime::buffer::paged::CacheRef;
use commonware_storage::journal::segmented::value_cache::Capacity;
use commonware_utils::{NZU64, NZUsize};
use std::num::{NonZeroU64, NonZeroUsize};

/// Resource bounds of one marshal instance.
///
/// Every bound is a memory, disk or bandwidth budget, and none decides correctness. Defaults derive
/// from [`Limits::max_block_bytes`] where a bound must fit whole blocks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Largest encoded block, header included.
    pub max_block_bytes: NonZeroUsize,
    /// Most delivered outputs awaiting the application's acknowledgement.
    pub max_pending_acks: NonZeroUsize,
    /// Most requests queued from the public mailbox. Each of custody, block subscriptions, block
    /// lookups and certificate lookups also admits this many distinct outstanding keys and this
    /// many additional replies for duplicate keys. Progress and floor queries each have their own
    /// allowance of this size. Pruning and installation each have a separate slot.
    pub mailbox_size: NonZeroUsize,
    /// Pending custody appends, including subscribed broadcasts. Must fit one maximum block.
    /// Staging more fails with [`Error::Busy`](super::Error::Busy) until appends catch up.
    pub max_staged_bytes: NonZeroUsize,
    /// Largest value one resolver response carries. A proof is sent in one response, so this
    /// must cover [`CodecConfig::max_proof_bytes`] as well as a maximum block with its framing.
    ///
    /// [`CodecConfig::max_proof_bytes`]: crate::multimmit::types::CodecConfig::max_proof_bytes
    pub max_response_bytes: NonZeroUsize,
    /// Bytes of block bodies kept in memory ahead of delivery.
    pub max_hot_bytes: NonZeroUsize,
    /// Bytes reserved for peer and broadcast lookups plus queued and running bulk appends.
    /// Must fit a maximum response so an empty budget always permits progress.
    pub max_fetch_bytes: NonZeroUsize,
    /// Most peer requests served at once. An independent allowance of the same size
    /// limits concurrent verification of certificates fetched through the mailbox.
    pub max_serving: NonZeroUsize,
    /// Bytes of history records waiting in the consensus feed. Marshal fails when the backlog
    /// exceeds this bound, since dropping a record would lose a link of the history.
    pub max_record_backlog_bytes: NonZeroUsize,
    /// Stored blocks cached in memory once written or read, or `None` to read every stored block
    /// from storage. These come on top of [`Self::max_hot_bytes`]. Pruning also drops cached blocks
    /// it retains, unless they are in a segment still being written or read.
    pub cached_blocks: Option<Capacity>,
    /// Stored proof parts cached in memory once written or read, or `None` to read every stored
    /// part from storage. Pruning drops cached parts as it does cached blocks.
    pub cached_proofs: Option<Capacity>,
    /// Blocks per storage segment, fixed when the namespace is created.
    pub blocks_per_segment: NonZeroU64,
    /// Proof parts per storage segment, fixed when the namespace is created.
    pub proofs_per_segment: NonZeroU64,
    /// Bytes buffered by each journal writer.
    pub write_buffer: NonZeroUsize,
    /// Bytes buffered while replaying index journals, and the read-ahead of value reads.
    pub replay_buffer: NonZeroUsize,
}

impl Default for Limits {
    fn default() -> Self {
        Self::for_block_bytes(NZUsize!(1024 * 1024))
    }
}

/// Default memory budget passed to [`Limits::within_memory`].
const DEFAULT_MEMORY_BYTES: NonZeroUsize = NZUsize!(1024 * 1024 * 1024);

/// Most values that [`Limits::for_block_bytes`] caches of each kind.
const DEFAULT_CACHED_VALUES: NonZeroUsize = NZUsize!(1024);

/// Most bytes of blocks that [`Limits::for_block_bytes`] caches.
const DEFAULT_CACHED_BLOCK_BYTES: usize = 128 * 1024 * 1024;

/// Most bytes of proof parts that [`Limits::for_block_bytes`] caches.
const DEFAULT_CACHED_PROOF_BYTES: usize = 32 * 1024 * 1024;

/// Number of journal writers: the custody and bulk block streams and the proofs log.
const WRITERS: usize = 3;

impl Limits {
    /// Returns the default bounds for blocks of at most `max_block_bytes`, sized by
    /// [`Self::within_memory`] to fit within 1 GiB of memory.
    pub fn for_block_bytes(max_block_bytes: NonZeroUsize) -> Self {
        let block = max_block_bytes.get();

        // Segments of about 128 MiB, each holding at least the 16 blocks of a full response.
        let blocks_per_segment = (128 * 1024 * 1024 / block).max(16) as u64;
        Self {
            max_block_bytes,
            max_pending_acks: NZUsize!(128),
            mailbox_size: NZUsize!(1024),
            max_staged_bytes: max_block_bytes,
            max_response_bytes: NonZeroUsize::new(16 * block + 64)
                .expect("response bound must be nonzero"),
            max_hot_bytes: max_block_bytes,
            max_fetch_bytes: max_block_bytes,
            max_serving: NZUsize!(16),
            max_record_backlog_bytes: max_block_bytes,
            cached_blocks: Some(Capacity {
                values: DEFAULT_CACHED_VALUES,
                bytes: NonZeroUsize::new(block.saturating_mul(128).min(DEFAULT_CACHED_BLOCK_BYTES))
                    .expect("block cache must be nonzero"),
            }),
            cached_proofs: Some(Capacity {
                values: DEFAULT_CACHED_VALUES,
                bytes: NonZeroUsize::new(block.saturating_mul(32).min(DEFAULT_CACHED_PROOF_BYTES))
                    .expect("proof cache must be nonzero"),
            }),
            blocks_per_segment: NonZeroU64::new(blocks_per_segment)
                .expect("blocks per segment must be nonzero"),
            proofs_per_segment: NZU64!(1024),
            write_buffer: NZUsize!(1024 * 1024),
            replay_buffer: NZUsize!(1024 * 1024),
        }
        .within_memory(DEFAULT_MEMORY_BYTES)
    }

    /// Returns these bounds with the memory budgets sized so that [`Self::memory_bound`] is at
    /// most `memory_bytes`, or as close to it as one block per budget allows.
    ///
    /// The fixed parts (delivered blocks awaiting acknowledgement, responses being served, cached
    /// blocks and proof parts, and journal buffers) are taken first. Of the rest, bodies held ahead
    /// of delivery and fetches in flight take three eighths each, and staged blocks and the record
    /// backlog one eighth each. Each budget holds at least what one block or one response needs. A
    /// budget raised to that floor takes it from the others in proportion, so the bound is exceeded
    /// only when the fixed parts and the floors alone exceed `memory_bytes`.
    pub fn within_memory(mut self, memory_bytes: NonZeroUsize) -> Self {
        let block = self.max_block_bytes.get();
        let share = memory_bytes.get().saturating_sub(self.fixed_memory());

        // Budgets in order: hot bodies, fetches, staged blocks and the record backlog.
        let weights = [3, 3, 1, 1];
        let floors = [block, self.max_response_bytes.get(), block, block];
        let mut sizes = floors;
        let mut floored = [false; 4];

        // Every pass that raises a budget to its floor lowers the others' level, so at most four
        // passes settle.
        loop {
            let (taken, weight) = (0..4).fold((0usize, 0usize), |(taken, weight), i| {
                if floored[i] {
                    (taken.saturating_add(floors[i]), weight)
                } else {
                    (taken, weight + weights[i])
                }
            });
            if weight == 0 {
                break;
            }
            let rest = share.saturating_sub(taken);
            let mut settled = true;
            for i in 0..4 {
                if floored[i] {
                    continue;
                }
                let size = rest / weight * weights[i];
                if size < floors[i] {
                    floored[i] = true;
                    settled = false;
                }
                sizes[i] = size.max(floors[i]);
            }
            if settled {
                break;
            }
        }
        let [hot, fetch, staged, backlog] =
            sizes.map(|size| NonZeroUsize::new(size).expect("floors must be nonzero"));
        self.max_hot_bytes = hot;
        self.max_fetch_bytes = fetch;
        self.max_staged_bytes = staged;
        self.max_record_backlog_bytes = backlog;
        self
    }

    /// Returns the most bytes of blocks, responses, records and buffers these bounds let one
    /// marshal hold in memory at once.
    ///
    /// Indexes of retained blocks and records come on top and grow with what the application
    /// retains (about 130 bytes per held block).
    pub const fn memory_bound(&self) -> usize {
        self.fixed_memory()
            .saturating_add(self.max_hot_bytes.get())
            .saturating_add(self.max_fetch_bytes.get())
            .saturating_add(self.max_staged_bytes.get())
            .saturating_add(self.max_record_backlog_bytes.get())
    }

    /// Returns the memory the bounds hold regardless of the budget: delivered blocks awaiting
    /// acknowledgement, responses being served, cached blocks and proof parts, and journal buffers.
    const fn fixed_memory(&self) -> usize {
        let delivered = self
            .max_pending_acks
            .get()
            .saturating_mul(self.max_block_bytes.get());
        let serving = self
            .max_serving
            .get()
            .saturating_mul(self.max_response_bytes.get());
        let blocks = match self.cached_blocks {
            Some(capacity) => capacity.bytes.get(),
            None => 0,
        };
        let proofs = match self.cached_proofs {
            Some(capacity) => capacity.bytes.get(),
            None => 0,
        };
        let buffers = self
            .write_buffer
            .get()
            .saturating_mul(WRITERS)
            .saturating_add(self.replay_buffer.get());
        delivered
            .saturating_add(serving)
            .saturating_add(blocks)
            .saturating_add(proofs)
            .saturating_add(buffers)
    }
}

/// Configuration of one marshal instance (one epoch).
pub struct Config<D: Digest, C> {
    /// Validated epoch definition shared with consensus.
    pub(super) protocol: Protocol<D>,
    /// Prefix of every partition, also used as a metric label. Holds only ASCII letters, digits
    /// and underscores.
    pub partition_prefix: String,
    /// Page cache for index journals.
    pub page_cache: CacheRef,
    /// Bounds used to decode block bodies.
    pub body_codec_config: C,
    /// Resource bounds.
    pub limits: Limits,
}

/// A configuration that cannot run.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    /// The partition prefix is empty or holds characters other than letters, digits and
    /// underscores.
    #[error("invalid partition prefix")]
    InvalidPartitionPrefix,
    /// A response cannot carry one maximum-size block.
    #[error("responses cannot carry one maximum-size block")]
    ResponseTooSmall,
    /// Custody cannot stage one maximum-size block.
    #[error("the staging budget cannot carry one maximum-size block")]
    StagingTooSmall,
    /// Fetches cannot carry one maximum-size response.
    #[error("the fetch budget cannot carry one maximum-size response")]
    FetchTooSmall,
}

impl<D: Digest, C> Config<D, C> {
    /// Creates a configuration for the engine's validated epoch with default [`Limits`].
    pub fn new(
        protocol: &Protocol<D>,
        partition_prefix: String,
        page_cache: CacheRef,
        body_codec_config: C,
    ) -> Self {
        Self {
            protocol: protocol.clone(),
            partition_prefix,
            page_cache,
            body_codec_config,
            limits: Limits::default(),
        }
    }

    /// Replaces the resource bounds.
    pub const fn with_limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    /// Checks that the configuration can run.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.partition_prefix.is_empty()
            || !self
                .partition_prefix
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        {
            return Err(ConfigError::InvalidPartitionPrefix);
        }
        let limits = &self.limits;

        // A count prefix of at most nine bytes precedes the blocks of a response.
        if limits.max_response_bytes.get() < limits.max_block_bytes.get().saturating_add(9) {
            return Err(ConfigError::ResponseTooSmall);
        }
        if limits.max_staged_bytes < limits.max_block_bytes {
            return Err(ConfigError::StagingTooSmall);
        }
        if limits.max_fetch_bytes < limits.max_response_bytes {
            return Err(ConfigError::FetchTooSmall);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn budgets_fit_the_memory_they_are_sized_within() {
        for block in [64 * 1024, 300 * 1024, 1024 * 1024, 4 * 1024 * 1024] {
            let block = NonZeroUsize::new(block).unwrap();
            for memory in [512 << 20, 1 << 30, 12 << 30] {
                let limits = Limits::for_block_bytes(block)
                    .within_memory(NonZeroUsize::new(memory).unwrap());

                // A budget too small for the fixed parts and one block or response per budget
                // is exceeded by exactly those floors.
                if limits.fixed_memory() + 3 * block.get() + limits.max_response_bytes.get()
                    <= memory
                {
                    assert!(
                        limits.memory_bound() <= memory,
                        "memory bound must fit {memory} bytes for block {block}"
                    );
                }

                // Every budget still fits one block, and fetches one response.
                assert!(limits.max_hot_bytes >= block && limits.max_staged_bytes >= block);
                assert!(limits.max_fetch_bytes >= limits.max_response_bytes);
            }
        }
    }

    #[test]
    fn default_caches_scale_with_blocks_up_to_a_bound() {
        for (block, blocks, proofs) in [
            (64 << 10, 8 << 20, 2 << 20),
            (1 << 20, 128 << 20, 32 << 20),
            (4 << 20, 128 << 20, 32 << 20),
        ] {
            let limits = Limits::for_block_bytes(NonZeroUsize::new(block).unwrap());
            assert_eq!(limits.cached_blocks.unwrap().bytes.get(), blocks);
            assert_eq!(limits.cached_proofs.unwrap().bytes.get(), proofs);
        }
    }

    #[test]
    fn cached_values_take_from_the_budgets() {
        let limits = Limits {
            cached_blocks: None,
            cached_proofs: None,
            ..Limits::for_block_bytes(NZUsize!(1024 * 1024))
        }
        .within_memory(DEFAULT_MEMORY_BYTES);
        let cached = Limits {
            cached_blocks: Some(Capacity {
                values: NZUsize!(64),
                bytes: NZUsize!(64 << 20),
            }),
            cached_proofs: Some(Capacity {
                values: NZUsize!(4),
                bytes: NZUsize!(4 << 20),
            }),
            ..limits
        };
        assert_eq!(
            cached.fixed_memory() - limits.fixed_memory(),
            (64 << 20) + (4 << 20)
        );
        let sized = cached.within_memory(DEFAULT_MEMORY_BYTES);
        assert!(sized.memory_bound() <= DEFAULT_MEMORY_BYTES.get());
        assert!(sized.max_hot_bytes < limits.max_hot_bytes);
    }

    #[test]
    fn floors_take_from_the_other_budgets_rather_than_exceed_the_memory() {
        let block = NZUsize!(1024 * 1024);
        let limits = Limits::for_block_bytes(block);
        let floors = 3 * block.get() + limits.max_response_bytes.get();

        // Just above the fixed parts, the fetch floor exceeds its share and the other budgets
        // shrink to make room.
        for extra in [
            floors,
            floors + 1,
            20 << 20,
            32 << 20,
            33 << 20,
            64 << 20,
            200 << 20,
        ] {
            let memory = limits.fixed_memory() + extra;
            let sized = limits.within_memory(NonZeroUsize::new(memory).unwrap());
            assert!(
                sized.memory_bound() <= memory,
                "memory bound must fit {extra} bytes above the fixed parts"
            );
            assert!(sized.max_hot_bytes >= block && sized.max_staged_bytes >= block);
            assert!(sized.max_record_backlog_bytes >= block);
            assert!(sized.max_fetch_bytes >= sized.max_response_bytes);
        }

        // Below the floors, each budget holds exactly its floor.
        let sized = limits.within_memory(NonZeroUsize::new(limits.fixed_memory() + 1).unwrap());
        assert_eq!(sized.memory_bound(), limits.fixed_memory() + floors);
    }

    #[test]
    fn a_tiny_budget_keeps_one_block_per_budget() {
        let block = NZUsize!(1024 * 1024);
        let limits = Limits::for_block_bytes(block).within_memory(NZUsize!(1));
        assert_eq!(limits.max_hot_bytes, block);
        assert_eq!(limits.max_staged_bytes, block);
        assert_eq!(limits.max_record_backlog_bytes, block);
        assert_eq!(limits.max_fetch_bytes, limits.max_response_bytes);
    }
}
