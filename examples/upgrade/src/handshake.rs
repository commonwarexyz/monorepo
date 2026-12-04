//! Observe which suite each connection of a node runs under.

use crate::{
    keys::{self, Handshake, Suite},
    types::PublicKey,
};
use commonware_runtime::{Clock, Sink, Stream};
use commonware_stream::Upgrader;
use commonware_utils::{sync::Mutex, vec::NonEmptyVec};
use rand_core::CryptoRng;
use std::{future::Future, sync::Arc};
use tracing::info;

/// One completed handshake: the node that completed it, its peer, and the suite it ran under.
pub type Connection = (PublicKey, PublicKey, Suite);

/// Log of completed handshakes. Clones share one log, so several nodes can write to it.
#[derive(Clone, Default)]
pub struct Connections(Arc<Mutex<Vec<Connection>>>);

impl Connections {
    /// Returns every handshake completed so far, oldest first.
    pub fn snapshot(&self) -> Vec<Connection> {
        self.0.lock().clone()
    }

    /// Adds a completed handshake to the log.
    fn record(&self, local: PublicKey, peer: PublicKey, suite: Suite) {
        info!(%peer, handshake = ?keys::era(&suite), "connected");
        self.0.lock().push((local, peer, suite));
    }
}

/// Upgrader that runs [Handshake] and records each connection it completes.
///
/// Each side of a connection records it once, with the suite of its peer:
///
/// ```text
///   A dials B     A records (A, B, suite of B)
///                 B records (B, A, suite of A)
/// ```
#[derive(Clone)]
pub struct Observed {
    inner: Handshake,
    connections: Connections,
}

impl Observed {
    /// Returns an upgrader that runs `inner` and records its connections in `connections`.
    pub const fn new(inner: Handshake, connections: Connections) -> Self {
        Self { inner, connections }
    }
}

impl Upgrader for Observed {
    const MAX_SIZE: u32 = <Handshake as Upgrader>::MAX_SIZE;

    type Name = PublicKey;
    type Suite = Suite;
    type Error = <Handshake as Upgrader>::Error;
    type Sender<I: Stream, O: Sink> = <Handshake as Upgrader>::Sender<I, O>;
    type Receiver<I: Stream, O: Sink> = <Handshake as Upgrader>::Receiver<I, O>;

    fn name(&self) -> PublicKey {
        self.inner.name()
    }

    async fn dial<C, I, O>(
        self,
        context: C,
        namespace: &[u8],
        max_message_size: u32,
        peer: PublicKey,
        suite: Suite,
        stream: I,
        sink: O,
    ) -> Result<(Self::Sender<I, O>, Self::Receiver<I, O>), Self::Error>
    where
        C: Clock + CryptoRng,
        I: Stream,
        O: Sink,
    {
        let Self { inner, connections } = self;
        let local = inner.name();
        let connection = inner
            .dial(
                context,
                namespace,
                max_message_size,
                peer.clone(),
                suite.clone(),
                stream,
                sink,
            )
            .await?;
        connections.record(local, peer, suite);
        Ok(connection)
    }

    async fn listen<C, I, O, B, F>(
        self,
        context: C,
        namespace: &[u8],
        max_message_size: u32,
        bouncer: B,
        stream: I,
        sink: O,
    ) -> Result<(PublicKey, Suite, Self::Sender<I, O>, Self::Receiver<I, O>), Self::Error>
    where
        C: Clock + CryptoRng,
        I: Stream,
        O: Sink,
        B: FnOnce(PublicKey) -> F + Send,
        F: Future<Output = Option<NonEmptyVec<Suite>>> + Send,
    {
        let Self { inner, connections } = self;
        let local = inner.name();
        let (peer, suite, sender, receiver) = inner
            .listen(context, namespace, max_message_size, bouncer, stream, sink)
            .await?;
        connections.record(local, peer.clone(), suite.clone());
        Ok((peer, suite, sender, receiver))
    }
}
