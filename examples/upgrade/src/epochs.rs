//! The scheme and marshal dissemination mode of every epoch a node has entered, kept across
//! restarts.
//!
//! Each marshal (standard and coding) picks the scheme of a certificate from the certificate's
//! epoch through its own [indexed::Index]. A node names an epoch on disk first, then inserts it
//! into the schedule of the marshal that owns that epoch:
//!
//! ```text
//!   enter epoch e    write (e, era, mode) to disk -> name e in mode's schedule -> start engine
//!   restart          read every (e, era, mode)    -> populate both schedules   -> open archives
//! ```
//!
//! Marshal reads stored certificates while it starts, so both schedules must name their epochs
//! before their archives open. Keeping separate schedules ensures the standard marshal only
//! verifies standard epochs and the coding marshal only verifies coding epochs.

use crate::types::{Dissemination, Era};
use commonware_consensus::types::Epoch;
use commonware_cryptography::certificate::indexed;
use commonware_storage::{
    Context,
    metadata::{self, Metadata},
};
use commonware_utils::sequence::U64;
use std::collections::BTreeMap;

/// Packs an [Era] and a [Dissemination] mode into one byte for durable storage.
const fn encode_entry(era: Era, dissemination: Dissemination) -> u8 {
    era.to_u8() | (dissemination.to_u8() << 4)
}

/// Decodes a packed [Era] and [Dissemination] mode from storage.
const fn decode_entry(raw: u8) -> Option<(Era, Dissemination)> {
    let Some(era) = Era::from_u8(raw & 0x0F) else {
        return None;
    };
    let Some(dissemination) = Dissemination::from_u8(raw >> 4) else {
        return None;
    };
    Some((era, dissemination))
}

/// Names the era and dissemination mode of each epoch the node enters, on disk and in the
/// schedules each marshal reads.
pub struct Epochs<E: Context> {
    /// Era of each standard-marshal epoch.
    standard: indexed::Index<Epoch, Era>,

    /// Era of each coding-marshal epoch.
    coding: indexed::Index<Epoch, Era>,

    /// Dissemination mode of every entered epoch.
    disseminations: BTreeMap<Epoch, Dissemination>,

    /// Packed `(era, dissemination)` of each entered epoch. Empty while a write is in flight.
    store: Option<Metadata<E, U64, u8>>,
}

impl<E: Context> Epochs<E> {
    /// Opens the store in `partition` and populates both schedules from every stored epoch.
    pub async fn init(context: E, partition: String) -> Self {
        let store = Metadata::<E, U64, u8>::init(
            context,
            metadata::Config {
                partition,
                codec_config: (),
            },
        )
        .await
        .expect("the epochs store must open");
        let standard = indexed::Index::new();
        let coding = indexed::Index::new();
        let mut disseminations = BTreeMap::new();
        for epoch in store.keys() {
            let raw = *store.get(epoch).expect("stored epoch must have an entry");
            let (era, dissemination) = decode_entry(raw).expect("stored epoch byte must be valid");
            let epoch = Epoch::new(u64::from(epoch));
            match dissemination {
                Dissemination::Standard => standard.set(epoch, era),
                Dissemination::Coding => coding.set(epoch, era),
            }
            disseminations.insert(epoch, dissemination);
        }
        Self {
            standard,
            coding,
            disseminations,
            store: Some(store),
        }
    }

    /// Returns the schedule the standard marshal verifies and decodes certificates with.
    pub fn standard_schedule(&self) -> indexed::Index<Epoch, Era> {
        self.standard.clone()
    }

    /// Returns the schedule the coding marshal and shard engine use.
    pub fn coding_schedule(&self) -> indexed::Index<Epoch, Era> {
        self.coding.clone()
    }

    /// Returns the dissemination mode recorded for `epoch`, if entered.
    pub fn dissemination(&self, epoch: Epoch) -> Option<Dissemination> {
        self.disseminations.get(&epoch).copied()
    }

    /// Names `epoch` as `(era, dissemination)`, on disk and then in that mode's schedule.
    ///
    /// # Panics
    ///
    /// Panics if `epoch` is already named with a different era or dissemination mode, if the write
    /// fails, or if an earlier call was dropped during its write.
    pub async fn name(&mut self, epoch: Epoch, era: Era, dissemination: Dissemination) {
        let key = U64::new(epoch.get());
        let encoded = encode_entry(era, dissemination);
        let store = self
            .store
            .take()
            .expect("an earlier call must not be dropped while it writes the epochs store");

        // Refuse another assignment before anything is written, so the disk keeps the first one.
        let store = match store.get(&key) {
            Some(stored) => {
                assert_eq!(
                    *stored, encoded,
                    "an epoch must keep the era and dissemination it was first named with"
                );
                store
            }
            None => store
                .put_sync(key, encoded)
                .await
                .expect("the epoch assignment must be written to disk"),
        };
        self.store = Some(store);
        match dissemination {
            Dissemination::Standard => self.standard.set(epoch, era),
            Dissemination::Coding => self.coding.set(epoch, era),
        }
        self.disseminations.insert(epoch, dissemination);
    }
}
