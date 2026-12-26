//! A single durable record stored in one metadata partition.

use super::Error;
use commonware_codec::Codec;
use commonware_runtime::Handle;
use commonware_storage::{
    Context,
    metadata::{self, Metadata},
};
use commonware_utils::sequence::Unit;

/// One durable value in its own metadata partition.
///
/// Mutations take the metadata handle for their duration. A failed or canceled mutation leaves
/// the record without a handle, and every later operation returns [`Error::Poisoned`].
pub(crate) struct DurableRecord<E: Context, S: Codec> {
    metadata: Option<Metadata<E, Unit, S>>,
}

impl<E: Context, S: Codec> DurableRecord<E, S> {
    /// Opens the record stored in `partition`.
    pub(crate) async fn init(
        context: E,
        partition: String,
        codec_config: S::Cfg,
    ) -> Result<Self, Error> {
        let metadata = Metadata::init(
            context,
            metadata::Config {
                partition,
                codec_config,
            },
        )
        .await?;
        Ok(Self {
            metadata: Some(metadata),
        })
    }

    /// Returns the current value, if one was stored or staged.
    pub(crate) fn get(&self) -> Result<Option<&S>, Error> {
        Ok(self.metadata.as_ref().ok_or(Error::Poisoned)?.get(&Unit))
    }

    /// Replaces the value in memory without starting durability.
    pub(crate) fn stage(&mut self, value: S) -> Result<(), Error> {
        self.metadata
            .as_mut()
            .ok_or(Error::Poisoned)?
            .put(Unit, value);
        Ok(())
    }

    /// Replaces the value and waits until it is durable.
    pub(crate) async fn put_sync(&mut self, value: S) -> Result<(), Error> {
        let metadata = self.metadata.take().ok_or(Error::Poisoned)?;
        self.metadata = Some(metadata.put_sync(Unit, value).await?);
        Ok(())
    }

    /// Starts durability for the staged value and returns its completion handle.
    pub(crate) async fn start_sync(&mut self) -> Result<Handle<()>, Error> {
        let metadata = self.metadata.take().ok_or(Error::Poisoned)?;
        let (metadata, sync) = metadata.start_sync().await?;
        self.metadata = Some(metadata);
        Ok(sync)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_runtime::{Runner as _, Supervisor as _, deterministic};

    #[test]
    fn staged_and_synced_values_persist() {
        deterministic::Runner::default().start(|context| async move {
            // A synced value, then a staged value synced later, both persist.
            let mut record =
                DurableRecord::<_, u64>::init(context.child("first"), "durable_record".into(), ())
                    .await
                    .unwrap();
            assert_eq!(record.get().unwrap(), None);
            record.put_sync(7).await.unwrap();
            record.stage(9).unwrap();
            let sync = record.start_sync().await.unwrap();
            sync.await.unwrap();
            assert_eq!(record.get().unwrap(), Some(&9));
            drop(record);

            // Reopening the first partition finds the last synced value.
            let reopened =
                DurableRecord::<_, u64>::init(context.child("second"), "durable_record".into(), ())
                    .await
                    .unwrap();
            assert_eq!(reopened.get().unwrap(), Some(&9));
        });
    }
}
