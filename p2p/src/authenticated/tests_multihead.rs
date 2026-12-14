//! Test streams for authenticated peer actors.

use commonware_runtime::{Error, IoBufs};
use commonware_stream::{Receiver as StreamReceiver, Sender as StreamSender};
use commonware_utils::channel::{mpsc, oneshot};
use std::{convert::Infallible, future::pending};

/// Lets `allow` writes through, then signals the first stalled write.
pub(super) struct StalledSender {
    pub(super) allow: usize,
    pub(super) stalled: Option<oneshot::Sender<()>>,
}

impl StreamSender for StalledSender {
    type Error = Infallible;

    async fn send(&mut self, _: impl Into<IoBufs> + Send) -> Result<(), Self::Error> {
        if self.allow > 0 {
            self.allow -= 1;
            return Ok(());
        }
        if let Some(tx) = self.stalled.take() {
            let _ = tx.send(());
        }
        pending().await
    }
}

pub(super) struct ChannelReceiver(pub(super) mpsc::UnboundedReceiver<IoBufs>);

impl StreamReceiver for ChannelReceiver {
    type Error = Error;

    async fn recv(&mut self) -> Result<IoBufs, Self::Error> {
        self.0.recv().await.ok_or(Error::Closed)
    }
}
