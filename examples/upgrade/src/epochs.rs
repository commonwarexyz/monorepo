//! The era of every epoch a node has entered, kept across restarts.
//!
//! Each entered epoch is appended as a 9-byte fixed-size record to a
//! [commonware_storage::journal::contiguous::fixed::Journal]. Each record holds the epoch number
//! and the era byte. The marshal mode and verifying committee follow from the era
//! ([Era::dissemination], [Era::committee]), so neither is stored separately.
//!
//! ```text
//!   record (9 bytes)    | epoch (u64, big-endian) | era (u8) |
//!
//!   enter epoch e       append (e, era) -> sync journal -> set e in schedule -> start engine
//!   restart             replay journal  -> fill both schedules               -> open archives
//! ```
//!
//! Each marshal (standard and coding) picks the committee of a certificate from the certificate's
//! epoch through its own [indexed::Index]. Storing the era per epoch preserves the committee of
//! every certificate across restarts, even when later eras share a certificate encoding:
//!
//! ```text
//!   epoch       ..  C-1      C        ..   D        ..   E ..
//!   era         ..  FnDsa    Rekeyed  ..   MlKem1024     WotsC
//!   committee   ..  FnDsa    Rekeyed  ..   Rekeyed       WotsC
//!   marshal     ..  coding   coding   ..   coding        coding
//! ```
//!
//! Marshal reads stored certificates while it starts, so both schedules must name their epochs
//! before their archives open. Separate schedules ensure the standard marshal verifies only
//! standard epochs and the coding marshal verifies only coding epochs.

use crate::{
    config::IO_BUFFER_SIZE,
    types::{Committee, Dissemination, Era},
};
use commonware_codec::{Buf, Error as CodecError, FixedSize, Read, ReadExt as _, Write};
use commonware_consensus::types::Epoch;
use commonware_cryptography::certificate::indexed;
use commonware_runtime::{BufMut, ReadOptions, buffer::paged::CacheRef};
use commonware_storage::{
    Context,
    journal::contiguous::{
        Contiguous as _,
        fixed::{self, Journal},
    },
};
use commonware_utils::NZU64;
use futures::{StreamExt as _, pin_mut};
use std::{collections::BTreeMap, num::NonZeroU64};

/// Number of epoch entries stored in each journal blob.
const ITEMS_PER_BLOB: NonZeroU64 = NZU64!(1024);

/// Fixed-size journal record naming the era of one entered epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Entry {
    epoch: Epoch,
    era: Era,
}

impl Write for Entry {
    fn write(&self, buf: &mut impl BufMut) {
        self.epoch.get().write(buf);
        self.era.to_u8().write(buf);
    }
}

impl FixedSize for Entry {
    const SIZE: usize = u64::SIZE + u8::SIZE;
}

impl Read for Entry {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        let epoch = Epoch::new(u64::read(buf)?);
        let raw = u8::read(buf)?;
        let era = Era::from_u8(raw).ok_or(CodecError::Invalid("Era", "unknown era byte"))?;
        Ok(Self { epoch, era })
    }
}

/// Names the era of each epoch the node enters, in an append-only journal and in the schedules
/// each marshal reads.
pub struct Epochs<E: Context> {
    /// Committee of each standard-marshal epoch.
    standard: indexed::Index<Epoch, Committee>,

    /// Committee of each coding-marshal epoch.
    coding: indexed::Index<Epoch, Committee>,

    /// Era recorded for each entered epoch.
    eras: BTreeMap<Epoch, Era>,

    /// Append-only journal of entered epochs. Empty while a write is in flight.
    journal: Option<Journal<E, Entry>>,
}

impl<E: Context> Epochs<E> {
    /// Opens the journal in `partition` and populates both schedules from every stored epoch.
    pub async fn init(context: E, partition: String, page_cache: CacheRef) -> Self {
        let journal = Journal::<E, Entry>::init(
            context,
            fixed::Config {
                partition,
                items_per_blob: ITEMS_PER_BLOB,
                page_cache,
                write_buffer: IO_BUFFER_SIZE,
                replay_buffer: IO_BUFFER_SIZE,
            },
        )
        .await
        .expect("the epochs journal must open");

        let standard = indexed::Index::new();
        let coding = indexed::Index::new();
        let mut eras = BTreeMap::new();
        {
            let stream = journal
                .replay(journal.bounds(), IO_BUFFER_SIZE, ReadOptions::DONT_CACHE)
                .await
                .expect("the epochs journal must replay");
            pin_mut!(stream);
            while let Some(batch) = stream.next().await {
                let batch = batch.expect("stored epoch entries must decode");
                for (_, entry) in batch {
                    if let Some(previous) = eras.insert(entry.epoch, entry.era) {
                        assert_eq!(
                            previous, entry.era,
                            "stored epoch must keep the era it was first named with"
                        );
                    }
                    match entry.era.dissemination() {
                        Dissemination::Standard => standard.set(entry.epoch, entry.era.committee()),
                        Dissemination::Coding => coding.set(entry.epoch, entry.era.committee()),
                    }
                }
            }
        }
        Self {
            standard,
            coding,
            eras,
            journal: Some(journal),
        }
    }

    /// Returns the schedule the standard marshal verifies and decodes certificates with.
    pub fn standard_schedule(&self) -> indexed::Index<Epoch, Committee> {
        self.standard.clone()
    }

    /// Returns the schedule the coding marshal and shard engine use.
    pub fn coding_schedule(&self) -> indexed::Index<Epoch, Committee> {
        self.coding.clone()
    }

    /// Returns the era recorded for `epoch`, if entered.
    pub fn era(&self, epoch: Epoch) -> Option<Era> {
        self.eras.get(&epoch).copied()
    }

    /// Names `epoch` as `era`, on disk and then in the schedule of `era.dissemination()`.
    ///
    /// # Panics
    ///
    /// Panics if `epoch` is already named with a different era, if the write fails, or if an
    /// earlier call was dropped during its write.
    pub async fn name(&mut self, epoch: Epoch, era: Era) {
        assert!(
            self.journal.is_some(),
            "an earlier call must not be dropped while it writes the epochs journal"
        );

        // Refuse another assignment before anything is written, so the disk keeps the first one.
        if let Some(&stored) = self.eras.get(&epoch) {
            assert_eq!(
                stored, era,
                "an epoch must keep the era it was first named with"
            );
            return;
        }

        let journal = self.journal.take().expect("checked above");
        let entry = Entry { epoch, era };
        let (journal, _) = journal
            .append(&entry)
            .await
            .expect("the epoch assignment must be appended to the journal");
        let journal = journal
            .sync()
            .await
            .expect("the epoch assignment must be synced to disk");
        self.journal = Some(journal);
        self.eras.insert(epoch, era);
        match era.dissemination() {
            Dissemination::Standard => self.standard.set(epoch, era.committee()),
            Dissemination::Coding => self.coding.set(epoch, era.committee()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{PAGE_CACHE_SIZE, PAGE_SIZE};
    use commonware_runtime::{
        Blob as _, Metrics as _, Runner as _, Storage as _, Supervisor as _, WriteOptions,
        buffer::paged::CHECKSUM_SIZE, deterministic,
    };

    /// Parses one Prometheus counter from `context.encode()`.
    fn metric(encoded: &str, name: &str) -> u64 {
        encoded
            .lines()
            .find_map(|line| {
                let value = line.strip_prefix(name)?.strip_prefix(' ')?;
                value.parse().ok()
            })
            .unwrap_or_else(|| panic!("missing metric {name} in:\n{encoded}"))
    }

    /// Returns a fresh page cache matching the node configuration.
    fn page_cache() -> CacheRef {
        CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE)
    }

    /// Checks that a restart reads the era and schedule of every epoch back from disk, and that
    /// epochs before and after the key change keep their own FN-DSA committees.
    #[test]
    fn names_survive_a_restart() {
        deterministic::Runner::default().start(|context| async move {
            // Name one epoch of each era before shutdown.
            let named = [
                (
                    Era::Classical,
                    Dissemination::Standard,
                    Committee::Classical,
                ),
                (Era::MlDsa, Dissemination::Coding, Committee::MlDsa),
                (Era::FnDsa, Dissemination::Coding, Committee::FnDsa),
                (Era::Rekeyed, Dissemination::Coding, Committee::Rekeyed),
                (Era::MlKem1024, Dissemination::Coding, Committee::Rekeyed),
                (Era::WotsC, Dissemination::Coding, Committee::WotsC),
            ];
            let mut epochs =
                Epochs::init(context.child("first"), "epochs".into(), page_cache()).await;
            for (epoch, (era, _, _)) in (0..).map(Epoch::new).zip(named) {
                epochs.name(epoch, era).await;
            }
            drop(epochs);

            // Open the journal again. Each schedule names the epochs of its marshal alone.
            let epochs = Epochs::init(context.child("second"), "epochs".into(), page_cache()).await;
            for (epoch, (era, dissemination, committee)) in (0..).map(Epoch::new).zip(named) {
                let (own, other) = match dissemination {
                    Dissemination::Standard => {
                        (epochs.standard_schedule(), epochs.coding_schedule())
                    }
                    Dissemination::Coding => (epochs.coding_schedule(), epochs.standard_schedule()),
                };
                assert_eq!(own.get(epoch), Some(committee));
                assert_eq!(other.get(epoch), None);
                assert_eq!(epochs.era(epoch), Some(era));
            }
            assert_eq!(epochs.era(Epoch::new(6)), None);
        });
    }

    /// Checks that naming an epoch twice with the same era is a no-op before and after a restart.
    #[test]
    fn naming_same_epoch_twice_is_idempotent() {
        deterministic::Runner::default().start(|context| async move {
            let mut epochs =
                Epochs::init(context.child("first"), "epochs".into(), page_cache()).await;
            epochs.name(Epoch::new(0), Era::Classical).await;
            epochs.name(Epoch::new(1), Era::MlDsa).await;

            // Repeating an already-named epoch writes nothing to storage.
            let before = metric(&context.encode(), "runtime_storage_write_bytes_total");
            epochs.name(Epoch::new(0), Era::Classical).await;
            epochs.name(Epoch::new(1), Era::MlDsa).await;
            let after = metric(&context.encode(), "runtime_storage_write_bytes_total");
            assert_eq!(after, before);
            drop(epochs);

            // Reopening and naming the same epochs again also writes nothing.
            let mut epochs =
                Epochs::init(context.child("second"), "epochs".into(), page_cache()).await;
            let before = metric(&context.encode(), "runtime_storage_write_bytes_total");
            epochs.name(Epoch::new(0), Era::Classical).await;
            epochs.name(Epoch::new(1), Era::MlDsa).await;
            let after = metric(&context.encode(), "runtime_storage_write_bytes_total");
            assert_eq!(after, before);
            assert_eq!(epochs.era(Epoch::new(0)), Some(Era::Classical));
            assert_eq!(epochs.era(Epoch::new(1)), Some(Era::MlDsa));
        });
    }

    /// Checks that naming an already-named epoch with another era panics, even when both eras
    /// share the same committee and marshal mode.
    #[commonware_macros::should_abort(
        expected = "an epoch must keep the era it was first named with"
    )]
    fn naming_same_epoch_with_different_era_panics() {
        deterministic::Runner::default().start(|context| async move {
            let mut epochs =
                Epochs::init(context.child("first"), "epochs".into(), page_cache()).await;
            epochs.name(Epoch::new(10), Era::Rekeyed).await;
            drop(epochs);

            let mut epochs =
                Epochs::init(context.child("second"), "epochs".into(), page_cache()).await;
            epochs.name(Epoch::new(10), Era::MlKem1024).await;
        });
    }

    /// Checks that non-consecutive epochs starting past zero survive a restart and leave gaps
    /// unnamed in both schedules.
    #[test]
    fn non_consecutive_epochs_survive_restart() {
        deterministic::Runner::default().start(|context| async move {
            let sparse = [
                (Epoch::new(5), Era::MlDsa),
                (Epoch::new(9), Era::FnDsa),
                (Epoch::new(20), Era::MlKem1024),
            ];
            let mut epochs =
                Epochs::init(context.child("first"), "epochs".into(), page_cache()).await;
            for (epoch, era) in sparse {
                epochs.name(epoch, era).await;
            }
            drop(epochs);

            let epochs = Epochs::init(context.child("second"), "epochs".into(), page_cache()).await;
            for (epoch, era) in sparse {
                assert_eq!(epochs.era(epoch), Some(era));
                assert_eq!(epochs.coding_schedule().get(epoch), Some(era.committee()));
                assert_eq!(epochs.standard_schedule().get(epoch), None);
            }
            for gap in [0, 4, 6, 10, 21].map(Epoch::new) {
                assert_eq!(epochs.era(gap), None);
                assert_eq!(epochs.standard_schedule().get(gap), None);
                assert_eq!(epochs.coding_schedule().get(gap), None);
            }
        });
    }

    /// Checks that a torn trailing write past the last synced page does not corrupt earlier
    /// entries on restart.
    #[test]
    fn torn_tail_recovers_earlier_entries() {
        deterministic::Runner::default().start(|context| async move {
            let mut epochs =
                Epochs::init(context.child("first"), "epochs".into(), page_cache()).await;
            let initial = [
                (Epoch::new(0), Era::Classical),
                (Epoch::new(1), Era::Classical),
                (Epoch::new(2), Era::MlDsa),
            ];
            for (epoch, era) in initial {
                epochs.name(epoch, era).await;
            }
            drop(epochs);

            // Append corrupt bytes past the synced physical page to model a torn tail write.
            let (blob, size) = context
                .open("epochs-blobs", &0u64.to_be_bytes())
                .await
                .unwrap();
            blob.write_at(size, vec![0xFF; 5], WriteOptions::default())
                .await
                .unwrap();
            blob.sync().await.unwrap();
            drop(blob);

            // Recovery truncates the torn tail and preserves every earlier synced epoch.
            let mut epochs =
                Epochs::init(context.child("second"), "epochs".into(), page_cache()).await;
            for (epoch, era) in initial {
                assert_eq!(epochs.era(epoch), Some(era));
            }
            epochs.name(Epoch::new(3), Era::FnDsa).await;
            drop(epochs);

            let epochs = Epochs::init(context.child("third"), "epochs".into(), page_cache()).await;
            assert_eq!(epochs.era(Epoch::new(3)), Some(Era::FnDsa));
        });
    }

    /// Checks that naming one more epoch writes a constant number of bytes and storage operations
    /// across multiple pages and a blob rollover.
    #[test]
    fn write_cost_is_constant() {
        deterministic::Runner::default().start(|context| async move {
            let mut epochs =
                Epochs::init(context.child("first"), "epochs".into(), page_cache()).await;

            // Measure the bytes and write operations of naming one epoch at three depths:
            // early in blob 0, after crossing multiple pages, and in blob 1 after a rollover.
            let sample_epochs = [2u64, 250, ITEMS_PER_BLOB.get() + 50];
            let mut samples = Vec::new();
            let total = *sample_epochs.last().unwrap() + 1;
            for epoch in 0..total {
                let before_bytes = metric(&context.encode(), "runtime_storage_write_bytes_total");
                let before_writes = metric(&context.encode(), "runtime_storage_writes_total");
                let era = if epoch < 2 {
                    Era::Classical
                } else {
                    Era::MlDsa
                };
                epochs.name(Epoch::new(epoch), era).await;
                if sample_epochs.contains(&epoch) {
                    let encoded = context.encode();
                    let delta_bytes =
                        metric(&encoded, "runtime_storage_write_bytes_total") - before_bytes;
                    let delta_writes =
                        metric(&encoded, "runtime_storage_writes_total") - before_writes;
                    samples.push((epoch, delta_bytes, delta_writes));
                }
            }

            // Every sampled epoch writes one physical tail page plus one small checkpoint record.
            let physical_page = u64::from(PAGE_SIZE.get()) + CHECKSUM_SIZE;
            let (_, first_bytes, first_writes) = samples[0];
            assert!(
                first_bytes > 0 && first_bytes <= physical_page + 64,
                "single epoch write should stay near one physical page: {samples:?}"
            );
            for &(epoch, bytes, writes) in &samples[1..] {
                assert_eq!(
                    bytes, first_bytes,
                    "epoch {epoch} wrote {bytes} bytes instead of {first_bytes}: {samples:?}"
                );
                assert_eq!(
                    writes, first_writes,
                    "epoch {epoch} issued {writes} writes instead of {first_writes}: {samples:?}"
                );
            }

            // All named epochs replay cleanly across the blob boundary.
            drop(epochs);
            let epochs = Epochs::init(context.child("second"), "epochs".into(), page_cache()).await;
            for epoch in 0..total {
                let expected = if epoch < 2 {
                    Era::Classical
                } else {
                    Era::MlDsa
                };
                assert_eq!(epochs.era(Epoch::new(epoch)), Some(expected));
            }
        });
    }
}
