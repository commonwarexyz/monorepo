//! The era and marshal dissemination mode of every epoch a node has entered, kept across
//! restarts.
//!
//! Each marshal (standard and coding) picks the committee of a certificate from the
//! certificate's epoch through its own [indexed::Index]. A node names an epoch on disk first,
//! then inserts it into the schedule of the marshal that owns that epoch:
//!
//! ```text
//!   enter epoch e    write (e, era, mode) to disk -> name e in mode's schedule -> start engine
//!   restart          read every (e, era, mode)    -> populate both schedules   -> open archives
//! ```
//!
//! A schedule names the [Committee] of the era ([Era::committee]). The store is the only
//! durable record of it, so a certificate keeps the committee of its epoch across restarts,
//! whatever committees later epochs name:
//!
//! ```text
//!   epoch       ..  C-1      C        ..   D        ..
//!   era         ..  FnDsa    Rekeyed  ..   MlKem1024
//!   committee   ..  FnDsa    Rekeyed  ..   Rekeyed
//! ```
//!
//! Marshal reads stored certificates while it starts, so both schedules must name their epochs
//! before their archives open. Keeping separate schedules ensures the standard marshal only
//! verifies standard epochs and the coding marshal only verifies coding epochs.

use crate::types::{Committee, Dissemination, Era};
use commonware_consensus::types::Epoch;
use commonware_cryptography::certificate::indexed;
use commonware_storage::{
    Context,
    metadata::{self, Metadata},
};
use commonware_utils::sequence::U64;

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
    /// Committee of each standard-marshal epoch.
    standard: indexed::Index<Epoch, Committee>,

    /// Committee of each coding-marshal epoch.
    coding: indexed::Index<Epoch, Committee>,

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
        for epoch in store.keys() {
            let raw = *store.get(epoch).expect("stored epoch must have an entry");
            let (era, dissemination) = decode_entry(raw).expect("stored epoch byte must be valid");
            let epoch = Epoch::new(u64::from(epoch));
            match dissemination {
                Dissemination::Standard => standard.set(epoch, era.committee()),
                Dissemination::Coding => coding.set(epoch, era.committee()),
            }
        }
        Self {
            standard,
            coding,
            store: Some(store),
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

    /// Returns the dissemination mode recorded for `epoch`, if entered.
    pub fn dissemination(&self, epoch: Epoch) -> Option<Dissemination> {
        let raw = *self.store.as_ref()?.get(&U64::new(epoch.get()))?;
        decode_entry(raw).map(|(_, dissemination)| dissemination)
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
            Dissemination::Standard => self.standard.set(epoch, era.committee()),
            Dissemination::Coding => self.coding.set(epoch, era.committee()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_runtime::{Runner as _, Supervisor as _, deterministic};

    /// Checks that a restart reads the committee and the marshal of every epoch back from disk,
    /// and that an epoch before and an epoch after the key change keep their own FN-DSA
    /// committees.
    #[test]
    fn names_survive_a_restart() {
        deterministic::Runner::default().start(|context| async move {
            // Name one epoch of four eras, as a node that runs through them does.
            let named = [
                (
                    Era::Classical,
                    Dissemination::Standard,
                    Committee::Classical,
                ),
                (Era::FnDsa, Dissemination::Coding, Committee::FnDsa),
                (Era::Rekeyed, Dissemination::Coding, Committee::Rekeyed),
                (Era::MlKem1024, Dissemination::Coding, Committee::Rekeyed),
            ];
            let mut epochs = Epochs::init(context.child("first"), "epochs".into()).await;
            for (epoch, (era, dissemination, _)) in (0..).map(Epoch::new).zip(named) {
                epochs.name(epoch, era, dissemination).await;
            }
            drop(epochs);

            // Open the store again. Each schedule names the epochs of its marshal alone.
            let epochs = Epochs::init(context.child("second"), "epochs".into()).await;
            for (epoch, (_, dissemination, committee)) in (0..).map(Epoch::new).zip(named) {
                let (own, other) = match dissemination {
                    Dissemination::Standard => {
                        (epochs.standard_schedule(), epochs.coding_schedule())
                    }
                    Dissemination::Coding => (epochs.coding_schedule(), epochs.standard_schedule()),
                };
                assert_eq!(own.get(epoch), Some(committee));
                assert_eq!(other.get(epoch), None);
                assert_eq!(epochs.dissemination(epoch), Some(dissemination));
            }
            assert_eq!(epochs.dissemination(Epoch::new(4)), None);
        });
    }
}
