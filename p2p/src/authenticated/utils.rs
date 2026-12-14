//! Test streams for authenticated peer actors.

use commonware_runtime::{Error, IoBufs};
use commonware_stream::{Receiver as StreamReceiver, Sender as StreamSender};
use commonware_utils::channel::mpsc;
use std::{convert::Infallible, iter};

/// Records each submitted batch and waits for permission to finish the write.
pub(super) struct GatedSender {
    started: mpsc::UnboundedSender<Vec<Vec<u8>>>,
    release: mpsc::UnboundedReceiver<()>,
}

impl GatedSender {
    pub(super) fn new() -> (
        Self,
        mpsc::UnboundedReceiver<Vec<Vec<u8>>>,
        mpsc::UnboundedSender<()>,
    ) {
        let (started, batches) = mpsc::unbounded_channel();
        let (resume, release) = mpsc::unbounded_channel();
        (Self { started, release }, batches, resume)
    }
}

impl StreamSender for GatedSender {
    type Error = Infallible;

    async fn send(&mut self, msg: impl Into<IoBufs> + Send) -> Result<(), Self::Error> {
        self.send_many(iter::once(msg)).await
    }

    async fn send_many<I>(&mut self, messages: I) -> Result<(), Self::Error>
    where
        I: IntoIterator + Send,
        I::Item: Into<IoBufs> + Send,
        I::IntoIter: Send,
    {
        let batch: Vec<Vec<u8>> = messages
            .into_iter()
            .map(|m| m.into().coalesce().as_ref().to_vec())
            .collect();
        let _ = self.started.send(batch);
        let _ = self.release.recv().await;
        Ok(())
    }
}

pub(super) struct ChannelReceiver(pub(super) mpsc::UnboundedReceiver<IoBufs>);

impl StreamReceiver for ChannelReceiver {
    type Error = Error;

    async fn recv(&mut self) -> Result<IoBufs, Self::Error> {
        self.0.recv().await.ok_or(Error::Closed)
    }
}
