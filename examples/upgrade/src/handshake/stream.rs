//! Dispatch each connection to the record protocol its peer set selects.

use crate::types::PublicKey;
use commonware_cryptography::ChaCha20Poly1305;
use commonware_runtime::{IoBufs, Sink, Stream};
use commonware_stream::{self as stream, cups, sake};
use commonware_stream_wots_c as wots_c;
use tracing::debug;

/// An error opening or using an authenticated connection.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The requested protocol or credential is unavailable for this peer.
    #[error("unknown stream protocol or credential")]
    Rejected,
    /// Reading the protocol selector failed.
    #[error(transparent)]
    Read(#[from] commonware_runtime::Error),
    /// The SAKE handshake failed.
    #[error(transparent)]
    Sake(#[from] sake::Error),
    /// A CUPS record failed.
    #[error(transparent)]
    Cups(#[from] cups::Error),
    /// The WOTS+C handshake or a signed record failed.
    #[error(transparent)]
    WotsC(#[from] wots_c::Error),
}

pub(super) const SAKE: u8 = 0;
pub(super) const WOTS_C: u8 = 1;

/// In a mixed network, prefix the dialer's first write with the protocol selector.
/// A handshake that rejects its own credential before writing sends nothing.
pub struct Tagged<O> {
    pub(super) sink: O,
    pub(super) tag: Option<&'static [u8; 1]>,
}

impl<O: Sink> Sink for Tagged<O> {
    async fn send(
        &mut self,
        bufs: impl Into<IoBufs> + Send,
    ) -> Result<(), commonware_runtime::Error> {
        let mut bufs = bufs.into();
        if let Some(tag) = self.tag.take() {
            bufs.prepend(tag.into());
        }
        self.sink.send(bufs).await
    }
}

/// Outbound records on the authenticated link.
pub enum Sender<O: Sink> {
    /// Encrypted CUPS records.
    Cups(cups::Sender<ChaCha20Poly1305, Tagged<O>>),
    /// Signed WOTS+C records.
    WotsC(wots_c::Sender<Tagged<O>>),
}

impl<O: Sink> stream::Sender for Sender<O> {
    type Error = Error;

    async fn send(&mut self, message: impl Into<IoBufs> + Send) -> Result<(), Error> {
        match self {
            Self::Cups(tx) => tx.send(message).await?,
            Self::WotsC(tx) => tx.send(message).await?,
        }
        Ok(())
    }

    async fn send_many<I>(&mut self, messages: I) -> Result<(), Error>
    where
        I: IntoIterator + Send,
        I::Item: Into<IoBufs> + Send,
        I::IntoIter: Send,
    {
        match self {
            Self::Cups(tx) => tx.send_many(messages).await?,
            Self::WotsC(tx) => tx.send_many(messages).await?,
        }
        Ok(())
    }
}

/// Inbound records on the authenticated link.
pub enum Receiver<I: Stream> {
    /// Encrypted CUPS records.
    Cups(cups::Receiver<ChaCha20Poly1305, I>),
    /// Signed WOTS+C records and the peer that sent them.
    WotsC(wots_c::Receiver<I>, PublicKey),
}

impl<I: Stream> stream::Receiver for Receiver<I> {
    type Error = Error;

    async fn recv(&mut self) -> Result<IoBufs, Error> {
        match self {
            Self::Cups(rx) => Ok(rx.recv().await?),
            Self::WotsC(rx, peer) => {
                let message = rx.recv().await?;
                debug!(%peer, bytes = message.len(), "received WOTS+C message");
                Ok(message)
            }
        }
    }
}
