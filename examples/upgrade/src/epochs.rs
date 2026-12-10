//! The scheme of every epoch a node has entered, kept across restarts.
//!
//! Marshal picks the scheme of a certificate from the certificate's epoch, through a
//! [multi::Schedule]. A node names an epoch in the schedule when it enters it, and writes the
//! name to disk first:
//!
//! ```text
//!   enter epoch e    write (e, era) to disk  ->  name e in the schedule  ->  start the engine
//!   restart          read every (e, era)     ->  name each one           ->  open the archives
//! ```
//!
//! Marshal reads stored certificates while it starts, so the schedule must name their epochs
//! before marshal opens its archives. Every epoch that has a stored certificate was entered,
//! and so is on disk.
//!
//! A node cannot verify a certificate of an epoch it has not entered, so a node that is behind
//! names epochs one at a time as the [orchestrator](crate::orchestrator) moves it ahead.

use crate::types::Era;
use commonware_consensus::types::Epoch;
use commonware_cryptography::certificate::multi;
use commonware_storage::{
    Context,
    metadata::{self, Metadata},
};
use commonware_utils::sequence::U64;

/// Names the era of each epoch the node enters, on disk and in the schedule marshal reads.
pub struct Epochs<E: Context> {
    /// Era of each named epoch. Clones share it with the provider marshal verifies with.
    schedule: multi::Schedule<Epoch, Era>,

    /// Encoded era of each entered epoch. Empty while a write is in flight.
    store: Option<Metadata<E, U64, u8>>,
}

impl<E: Context> Epochs<E> {
    /// Opens the store in `partition` and names every epoch it holds.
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
        let schedule = multi::Schedule::new();
        for epoch in store.keys() {
            let raw = *store.get(epoch).expect("stored epoch must have an era");
            let era = Era::from_u8(raw).expect("stored era byte must be valid");
            schedule.set(Epoch::new(u64::from(epoch)), era);
        }
        Self {
            schedule,
            store: Some(store),
        }
    }

    /// Returns the schedule marshal verifies and decodes certificates with. Clones share their
    /// entries, so it includes every epoch named later.
    pub fn schedule(&self) -> multi::Schedule<Epoch, Era> {
        self.schedule.clone()
    }

    /// Names `epoch` as `era`, on disk and then in the schedule.
    ///
    /// # Panics
    ///
    /// Panics if `epoch` is already named with a different era, if the write fails, or if an
    /// earlier call was dropped during its write.
    pub async fn name(&mut self, epoch: Epoch, era: Era) {
        let key = U64::new(epoch.get());
        let encoded = era.to_u8();
        let store = self
            .store
            .take()
            .expect("an earlier call must not be dropped while it writes the epochs store");

        // Refuse another era before anything is written, so the disk keeps the first one.
        let store = match store.get(&key) {
            Some(stored) => {
                assert_eq!(
                    *stored, encoded,
                    "an epoch must keep the era it was first named with"
                );
                store
            }
            None => store
                .put_sync(key, encoded)
                .await
                .expect("the era of the epoch must be written to disk"),
        };
        self.store = Some(store);
        self.schedule.set(epoch, era);
    }
}
