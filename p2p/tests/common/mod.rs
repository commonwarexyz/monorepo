//! Helpers shared by the integration tests of authenticated networks: the handshake suites of a
//! staged rollout, the upgraders that run them, and an upgrader that records every connection.

use commonware_cryptography::{Blake3, ChaCha20Poly1305, Sha3_256, Signer, ed25519};
use commonware_cryptography_ml_dsa::{self as ml_dsa, MlDsa65};
use commonware_cryptography_ml_kem::MlKem768;
use commonware_parallel::Sequential;
use commonware_runtime::{Clock, IoBufs, Sink, Stream, deterministic};
use commonware_stream::{
    Admission, SakeCups, SakeCupsSuite, Sender as StreamSender, Upgrader,
    cups::{self, Cups},
    sake::{self, Identity, Sake},
};
use commonware_utils::{Array, sync::Mutex};
use rand_core::CryptoRng;
use std::{fmt::Debug, future::Future, sync::Arc, time::Duration};

pub const SYNCHRONY_BOUND: Duration = Duration::from_secs(5);
pub const MAX_HANDSHAKE_AGE: Duration = Duration::from_secs(10);

/// Handshake a peer set assigns to one peer.
pub type Suite = SakeCupsSuite;

/// Returns the suite of a peer named by its Ed25519 key, with X25519, SAKE V0, and CUPS V0.
pub fn v0_suite() -> Suite {
    SakeCupsSuite::keyed::<ed25519::PublicKey, _, Blake3>(
        sake::X25519,
        sake::KeyedVersion::V0,
        cups::Version::V0,
    )
}

/// Returns the suite of a peer named by its Ed25519 key, with X25519, SAKE V1, and CUPS V1.
pub fn v1_suite() -> Suite {
    SakeCupsSuite::keyed::<ed25519::PublicKey, _, Blake3>(
        sake::X25519,
        sake::KeyedVersion::V1,
        cups::Version::V1,
    )
}

/// Returns the suite of a peer whose name is a label for the ML-DSA-65 `key`, with ML-KEM-768
/// and CUPS V1. SAKE V2 uses the SHA3-256 transcript.
pub fn post_quantum_suite(key: ml_dsa::PublicKey<MlDsa65>) -> Suite {
    SakeCupsSuite::named::<_, _, Sha3_256>(key, MlKem768, 0, cups::Version::V1)
}

/// Entry of a peer named by its Ed25519 key, with X25519.
pub type Keyed = cups::Entry<sake::Keyed<ed25519::PublicKey, sake::X25519>>;

/// Entry of a peer whose name is a label for its ML-DSA-65 key, with ML-KEM-768.
pub type PostQuantum = cups::Entry<sake::Named<ml_dsa::PublicKey<MlDsa65>, MlKem768, Sha3_256>>;

/// Returns the entry that makes [v0_suite], from the handshake of `upgrader`.
pub fn v0_entry<N: Array>(upgrader: &SakeCups<N, ChaCha20Poly1305>) -> Keyed {
    upgrader.keyed(sake::X25519, sake::KeyedVersion::V0, cups::Version::V0)
}

/// Returns the entry that makes [v1_suite], from the handshake of `upgrader`.
pub fn v1_entry<N: Array>(upgrader: &SakeCups<N, ChaCha20Poly1305>) -> Keyed {
    upgrader.keyed(sake::X25519, sake::KeyedVersion::V1, cups::Version::V1)
}

/// Returns the entry that makes [post_quantum_suite], from the handshake of `upgrader`.
pub fn post_quantum_entry<N: Array>(upgrader: &SakeCups<N, ChaCha20Poly1305>) -> PostQuantum {
    upgrader.named(MlKem768, 0, cups::Version::V1)
}

/// Handshakes of upgrader `U` as (local name, peer name, suite).
pub type Used<U> = Arc<
    Mutex<
        Vec<(
            <U as Upgrader>::Name,
            <U as Upgrader>::Name,
            <U as Upgrader>::Suite,
        )>,
    >,
>;

/// Connections of upgrader `U` that closed, as (local name, peer name, suite, number of
/// handshakes completed before the close).
pub type Closed<U> = Arc<
    Mutex<
        Vec<(
            <U as Upgrader>::Name,
            <U as Upgrader>::Name,
            <U as Upgrader>::Suite,
            usize,
        )>,
    >,
>;

/// Sending half of a connection of upgrader `U` that records when it is dropped.
pub struct Watched<U: Upgrader, T>
where
    U::Name: Clone,
    U::Suite: Clone,
{
    inner: T,
    connection: (U::Name, U::Name, U::Suite),
    used: Used<U>,
    closed: Closed<U>,
}

impl<U: Upgrader, T> Drop for Watched<U, T>
where
    U::Name: Clone,
    U::Suite: Clone,
{
    fn drop(&mut self) {
        let (local, peer, suite) = self.connection.clone();
        let completed = self.used.lock().len();
        self.closed.lock().push((local, peer, suite, completed));
    }
}

impl<U: Upgrader, T: StreamSender> StreamSender for Watched<U, T>
where
    U::Name: Clone + Send + Sync + 'static,
    U::Suite: Clone + Send + Sync + 'static,
{
    type Error = T::Error;

    fn send(
        &mut self,
        message: impl Into<IoBufs> + Send,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        self.inner.send(message)
    }

    fn send_many<I>(&mut self, messages: I) -> impl Future<Output = Result<(), Self::Error>> + Send
    where
        I: IntoIterator + Send,
        I::Item: Into<IoBufs> + Send,
        I::IntoIter: Send,
    {
        self.inner.send_many(messages)
    }
}

/// Upgrader that records each dial it starts, the suite of each connection `inner` completes,
/// and when each connection closes.
#[derive(Clone)]
pub struct Recorded<U: Upgrader> {
    pub inner: U,
    pub dialed: Used<U>,
    pub used: Used<U>,
    pub closed: Closed<U>,
}

impl<U: Upgrader> Recorded<U>
where
    U::Name: Clone,
    U::Suite: Clone,
{
    /// Records the completed handshake of a connection and watches its sending half.
    fn watch<T>(&self, connection: (U::Name, U::Name, U::Suite), inner: T) -> Watched<U, T> {
        self.used.lock().push(connection.clone());
        Watched {
            inner,
            connection,
            used: self.used.clone(),
            closed: self.closed.clone(),
        }
    }
}

impl<U: Upgrader> Upgrader for Recorded<U>
where
    U::Name: Clone + Send + Sync + 'static,
    U::Suite: Clone + Send + Sync + 'static,
{
    const MAX_SIZE: u32 = U::MAX_SIZE;

    type Name = U::Name;
    type Suite = U::Suite;
    type Error = U::Error;
    type Sender<I: Stream, O: Sink> = Watched<U, U::Sender<I, O>>;
    type Receiver<I: Stream, O: Sink> = U::Receiver<I, O>;

    fn name(&self) -> U::Name {
        self.inner.name()
    }

    fn pairs(own: &U::Suite, peer: &U::Suite) -> bool {
        U::pairs(own, peer)
    }

    async fn dial<C, I, O>(
        self,
        context: C,
        namespace: &[u8],
        max_message_size: u32,
        peer: U::Name,
        suite: U::Suite,
        own: Option<U::Suite>,
        stream: I,
        sink: O,
    ) -> Result<(U::Suite, Self::Sender<I, O>, Self::Receiver<I, O>), U::Error>
    where
        C: Clock + CryptoRng,
        I: Stream,
        O: Sink,
    {
        let local = self.inner.name();
        self.dialed
            .lock()
            .push((local.clone(), peer.clone(), suite.clone()));
        let (own, sender, receiver) = self
            .inner
            .clone()
            .dial(
                context,
                namespace,
                max_message_size,
                peer.clone(),
                suite.clone(),
                own,
                stream,
                sink,
            )
            .await?;
        Ok((own, self.watch((local, peer, suite), sender), receiver))
    }

    async fn listen<C, I, O, B, F>(
        self,
        context: C,
        namespace: &[u8],
        max_message_size: u32,
        bouncer: B,
        stream: I,
        sink: O,
    ) -> Result<
        (
            U::Name,
            U::Suite,
            U::Suite,
            Self::Sender<I, O>,
            Self::Receiver<I, O>,
        ),
        U::Error,
    >
    where
        C: Clock + CryptoRng,
        I: Stream,
        O: Sink,
        B: FnOnce(U::Name) -> F + Send,
        F: Future<Output = Admission<U::Suite>> + Send,
    {
        let local = self.inner.name();
        let (peer, suite, own, sender, receiver) = self
            .inner
            .clone()
            .listen(context, namespace, max_message_size, bouncer, stream, sink)
            .await?;
        let sender = self.watch((local, peer.clone(), suite.clone()), sender);
        Ok((peer, suite, own, sender, receiver))
    }
}

/// Returns the upgrader of the peer named `name`, with one configuration for each key it holds.
/// `ed25519` is `None` for a peer that never had an Ed25519 key.
pub fn rollout<N>(
    name: N,
    ed25519: Option<ed25519::PrivateKey>,
    key: ml_dsa::PrivateKey<MlDsa65>,
) -> SakeCups<N, ChaCha20Poly1305> {
    let mut identity = Identity::new(name);
    if let Some(signer) = ed25519 {
        identity = identity.with::<Blake3>(signer, sake::X25519);
    }
    identity = identity.with::<Sha3_256>(key, MlKem768);
    Cups::new(Sake::new(
        identity,
        SYNCHRONY_BOUND,
        MAX_HANDSHAKE_AGE,
        Sequential,
    ))
}

/// Stock upgrader over Ed25519.
pub type Stock = SakeCups<ed25519::PublicKey, ChaCha20Poly1305>;

/// Returns the stock upgrader of a peer named by its Ed25519 key.
pub fn stock(signer: ed25519::PrivateKey) -> Stock {
    Cups::new(Sake::new(
        Identity::new(signer.public_key()).with::<Blake3>(signer, sake::X25519),
        SYNCHRONY_BOUND,
        MAX_HANDSHAKE_AGE,
        Sequential,
    ))
}

/// Returns the port a peer listens on after peer set `set`.
///
/// A fresh port on restart forces other peers to learn the new address.
pub fn port(set: u64, index: usize) -> u16 {
    9_000 + 100 * u16::try_from(set).unwrap() + u16::try_from(index).unwrap()
}

/// Checks that `count` connections under the `old` suite closed, each end once, after handshakes
/// under the suite that replaces it recorded from position `since` of `used`. `new` returns that
/// suite for a connection to a peer. The first end of a connection to close had completed its own
/// handshake under it. The second close may be caused by either end, so it only follows a
/// handshake completed by either end.
pub fn replaced<K: PartialEq, S: PartialEq + Debug>(
    used: &[(K, K, S)],
    since: usize,
    closed: &[(K, K, S, usize)],
    old: &S,
    new: impl Fn(&K) -> S,
    count: usize,
) {
    assert_eq!(closed.len(), count);
    for (index, (local, peer, suite, completed)) in closed.iter().enumerate() {
        assert_eq!(suite, old, "each dropped sender must be of the old suite");
        assert!(
            !closed[..index]
                .iter()
                .any(|(l, p, _, _)| l == local && p == peer),
            "each end must close its connection once"
        );
        let replaced = |from: &K, to: &K| {
            used[since..*completed]
                .iter()
                .any(|(l, p, s)| l == from && p == to && *s == new(to))
        };
        let first = !closed[..index]
            .iter()
            .any(|(l, p, s, _)| l == peer && p == local && s == suite);
        if first {
            assert!(
                replaced(local, peer),
                "the first end to close must have completed its replacement handshake"
            );
        } else {
            assert!(
                replaced(peer, local) || replaced(local, peer),
                "the second end must close after a replacement handshake completed"
            );
        }
    }
}

/// Waits until `done` holds, checking every 100ms. Panics with `what` if it does not hold
/// within a minute.
pub async fn wait_for(
    context: &deterministic::Context,
    what: &str,
    mut done: impl FnMut() -> bool,
) {
    let deadline = context.current() + Duration::from_secs(60);
    while !done() {
        assert!(context.current() < deadline, "{what}");
        context.sleep(Duration::from_millis(100)).await;
    }
}
