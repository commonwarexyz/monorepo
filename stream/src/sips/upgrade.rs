use super::protocol::{self, max_size, split};
use crate::{Admission, Receiver, Role, SakeCups, Secret, Sender, Upgrader, cups, sake};
use commonware_codec::CodecFixedShared;
use commonware_cryptography::{
    Cipher, Kem, PublicKey,
    handshake::sake::authentication::{Authentication, Keys, Session},
    transcript::{Hasher, Transcript},
};
use commonware_macros::boxed;
use commonware_parallel::{Sequential, Strategy};
use commonware_runtime::{Clock, IoBufs, Sink, Stream};
use rand_core::CryptoRng;
use std::{future::Future, marker::PhantomData};

/// What a handshake establishes for the records of its entry.
pub enum Material<R: Keys> {
    /// The secret of a KEM.
    Cups(Secret),
    /// The record keys of an authentication exchange.
    Sips(Session<R>),
}

impl<R: Keys, H: Hasher> From<Transcript<H>> for Material<R> {
    fn from(transcript: Transcript<H>) -> Self {
        Self::Cups(transcript.into())
    }
}

impl<R: Keys> From<Session<R>> for Material<R> {
    fn from(session: Session<R>) -> Self {
        Self::Sips(session)
    }
}

/// The record protocol of an entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Records {
    Cups(cups::Version),
    Sips,
}

/// How to run [SakeSips] with one peer: its SAKE suite and the records that follow.
///
/// Only an entry of [SakeSips] makes one, so the exchange always matches the records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Suite {
    handshake: sake::Suite,
    records: Records,
}

impl Suite {
    /// Returns the SAKE V2 scheme byte, or `None` for V0 and V1.
    pub const fn scheme(&self) -> Option<u8> {
        self.handshake.scheme()
    }

    /// Builds the suite of a [SakeSips::keyed] entry without a local signer.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn keyed<P: PublicKey, K: Kem, H: Hasher>(
        kem: K,
        version: sake::KeyedVersion,
        cups: cups::Version,
    ) -> Self {
        Self {
            handshake: sake::Suite::keyed::<P, K, H>(kem, version),
            records: Records::Cups(cups),
        }
    }

    /// Builds the suite of a [SakeSips::named] entry without a local signer.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn named<P: PublicKey, K: Kem, H: Hasher>(
        key: P,
        kem: K,
        scheme: u8,
        cups: cups::Version,
    ) -> Self {
        Self {
            handshake: sake::Suite::named::<P, K, H>(key, kem, scheme),
            records: Records::Cups(cups),
        }
    }

    /// Builds the suite of a [SakeSips::sips] entry without a local signer.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn sips<R: Keys, H: Hasher>(key: impl PublicKey, scheme: u8) -> Self {
        Self {
            handshake: sake::Suite::named::<_, _, H>(key, Authentication::<R>::default(), scheme),
            records: Records::Sips,
        }
    }
}

impl AsRef<sake::Suite> for Suite {
    fn as_ref(&self) -> &sake::Suite {
        &self.handshake
    }
}

/// A SAKE entry and the records that follow it.
#[derive(Clone, Debug)]
pub struct Entry<E> {
    handshake: E,
    records: Records,
}

impl<E: crate::Entry<Suite = sake::Suite>> crate::Entry for Entry<E> {
    type Suite = Suite;
    type Key = E::Key;

    fn suite(&self, key: &E::Key) -> Suite {
        Suite {
            handshake: self.handshake.suite(key),
            records: self.records,
        }
    }
}

/// [Upgrader] that runs [SAKE](sake::Sake) between peers named by `N`, then the records the
/// peer's [Suite] selects: [CUPS](crate::cups) sealed by `C`, or [SIPS](crate::sips) signed by `R`.
///
/// ```text
///   entry    SAKE                              records
///   keyed    V0, V1   KEM  -> shared secret    CUPS
///   named    V2       KEM  -> shared secret    CUPS
///   sips     V2       keys -> session          SIPS
/// ```
///
/// One listener serves entries of both kinds under one name, so a node changes record protocols by
/// tracking a new peer set. Each entry fixes its own identity key type, exchange and transcript
/// hasher.
///
/// [Self::keyed] and [Self::named] create the same entries as the methods of those names on
/// [SakeCups]. Their suites have a different Rust type and the same bytes on the wire, so a peer
/// still on [SakeCups] can connect. As there, assign each V2 entry its own scheme byte.
///
/// Register every key on the [Identity](sake::Identity). A key for a [Self::sips] entry takes
/// [Authentication] in place of a KEM.
///
/// # Cipher
///
/// `C` seals CUPS records and never touches SIPS ones. It is part of the type because it
/// determines the sender and receiver types, so a node with only SIPS entries still names
/// one and never runs it.
///
/// `C` has no default. The handshake does not commit the cipher, so two peers of a CUPS entry
/// that name different ciphers complete it and then fail on the first record. Keep the cipher
/// of the existing [SakeCups] when moving to this type.
///
/// # Panics
///
/// Like [cups::Cups], panics if a caller supplies an own suite that does not pair with the
/// suite of the peer.
pub struct SakeSips<N, C, R: Keys, S = Sequential> {
    /// Handshake shared by all entries.
    pub handshake: sake::Sake<N, Material<R>, S>,

    // `fn()` keeps the upgrader `Send` and `Sync` for any cipher.
    cipher: PhantomData<fn() -> C>,
}

impl<N: Clone, C, R: Keys, S: Clone> Clone for SakeSips<N, C, R, S> {
    fn clone(&self) -> Self {
        Self::new(self.handshake.clone())
    }
}

impl<N, C, R: Keys, S> SakeSips<N, C, R, S> {
    /// Runs `handshake`, then the records of the selected entry.
    pub const fn new(handshake: sake::Sake<N, Material<R>, S>) -> Self {
        Self {
            handshake,
            cipher: PhantomData,
        }
    }
}

impl<N: CodecFixedShared + Clone + 'static, C: Cipher, R: Keys, S> SakeSips<N, C, R, S> {
    /// Creates a CUPS entry at SAKE V2, as [SakeCups::named] does.
    ///
    /// # Panics
    ///
    /// Panics if the identity has no signer registered under `(P, K, H)`.
    pub fn named<P: PublicKey, K: Kem, H: Hasher>(
        &self,
        kem: K,
        scheme: u8,
        cups: cups::Version,
    ) -> Entry<sake::Named<P, K, H>> {
        Entry {
            handshake: self.handshake.named(kem, scheme),
            records: Records::Cups(cups),
        }
    }

    /// Creates a CUPS entry at SAKE V0 or V1, as [SakeCups::keyed] does.
    ///
    /// # Panics
    ///
    /// Panics unless the identity holds a signer for `(P, K, H)` whose public key matches
    /// the local name's encoding.
    pub fn keyed<P: PublicKey, K: Kem, H: Hasher>(
        &self,
        kem: K,
        version: sake::KeyedVersion,
        cups: cups::Version,
    ) -> Entry<sake::Keyed<P, K, H>> {
        Entry {
            handshake: self.handshake.keyed(kem, version),
            records: Records::Cups(cups),
        }
    }

    /// Creates a SIPS entry at SAKE V2 with `scheme`.
    ///
    /// # Panics
    ///
    /// Panics if the identity has no signer registered under `(P, Authentication<R>, H)`.
    pub fn sips<P: PublicKey, H: Hasher>(
        &self,
        scheme: u8,
    ) -> Entry<sake::Named<P, Authentication<R>, H>> {
        Entry {
            handshake: self.handshake.named(Authentication::<R>::default(), scheme),
            records: Records::Sips,
        }
    }

    #[allow(clippy::type_complexity)]
    fn split<I: Stream, O: Sink>(
        material: Material<R>,
        records: Records,
        role: Role,
        stream: I,
        sink: O,
        limit: u32,
    ) -> (
        Half<cups::Sender<C, O>, protocol::Sender<R, O>>,
        Half<cups::Receiver<C, I>, protocol::Receiver<R, I>>,
    ) {
        match (records, material) {
            (Records::Cups(version), Material::Cups(secret)) => {
                let (tx, rx) = SakeCups::<N, C>::split(secret, version, role, stream, sink, limit);
                (Half::Cups(tx), Half::Cups(rx))
            }
            (Records::Sips, Material::Sips(session)) => {
                let (tx, rx) = split(session, role, stream, sink, limit);
                (Half::Sips(Box::new(tx)), Half::Sips(Box::new(rx)))
            }
            _ => unreachable!("an entry pairs each exchange with its records"),
        }
    }
}

/// A record error from the selected protocol.
#[derive(Debug, thiserror::Error)]
pub enum HalfError {
    /// A CUPS record failed.
    #[error(transparent)]
    Cups(#[from] cups::Error),
    /// A SIPS record failed.
    #[error(transparent)]
    Sips(#[from] protocol::Error),
}

/// One direction of an authenticated connection. The selected protocol owns the record format.
pub enum Half<A, B> {
    /// A CUPS stream.
    Cups(A),
    /// A SIPS stream, boxed so its signing state does not enlarge every CUPS connection.
    Sips(Box<B>),
}

impl<A: Sender<Error = cups::Error>, B: Sender<Error = protocol::Error>> Sender for Half<A, B> {
    type Error = HalfError;

    async fn send(&mut self, message: impl Into<IoBufs> + Send) -> Result<(), Self::Error> {
        match self {
            Self::Cups(tx) => tx.send(message).await?,
            Self::Sips(tx) => tx.send(message).await?,
        }
        Ok(())
    }

    async fn send_many<I>(&mut self, messages: I) -> Result<(), Self::Error>
    where
        I: IntoIterator + Send,
        I::Item: Into<IoBufs> + Send,
        I::IntoIter: Send,
    {
        match self {
            Self::Cups(tx) => tx.send_many(messages).await?,
            Self::Sips(tx) => tx.send_many(messages).await?,
        }
        Ok(())
    }
}

impl<A: Receiver<Error = cups::Error>, B: Receiver<Error = protocol::Error>> Receiver
    for Half<A, B>
{
    type Error = HalfError;

    async fn recv(&mut self) -> Result<IoBufs, Self::Error> {
        Ok(match self {
            Self::Cups(rx) => rx.recv().await?,
            Self::Sips(rx) => rx.recv().await?,
        })
    }
}

impl<N: CodecFixedShared + Clone + 'static, C: Cipher, R: Keys, S: Strategy> Upgrader
    for SakeSips<N, C, R, S>
{
    const MAX_SIZE: u32 = if SakeCups::<N, C>::MAX_SIZE < max_size::<R>() {
        SakeCups::<N, C>::MAX_SIZE
    } else {
        max_size::<R>()
    };
    type Name = N;
    type Suite = Suite;
    type Error = sake::Error;
    type Sender<I: Stream, O: Sink> = Half<cups::Sender<C, O>, protocol::Sender<R, O>>;
    type Receiver<I: Stream, O: Sink> = Half<cups::Receiver<C, I>, protocol::Receiver<R, I>>;

    fn name(&self) -> N {
        self.handshake.identity().name().clone()
    }

    fn pairs(own: &Suite, peer: &Suite) -> bool {
        own.records == peer.records && own.handshake.pairs(&peer.handshake)
    }

    #[boxed]
    async fn dial<E, I, O>(
        self,
        context: E,
        namespace: &[u8],
        max_message_size: u32,
        peer: N,
        suite: Suite,
        own: Option<Suite>,
        mut stream: I,
        mut sink: O,
    ) -> Result<(Suite, Self::Sender<I, O>, Self::Receiver<I, O>), Self::Error>
    where
        E: Clock + CryptoRng,
        I: Stream,
        O: Sink,
    {
        assert!(
            max_message_size <= Self::MAX_SIZE,
            "maximum message size exceeds stream limit"
        );
        assert!(
            own.as_ref().is_none_or(|own| Self::pairs(own, &suite)),
            "own suite does not pair with the suite of the peer"
        );

        // The entry that made the suite fixed the records its exchange can open.
        let Suite { handshake, records } = suite;
        let (handshake, material) = self
            .handshake
            .connect(
                context,
                namespace,
                peer,
                (handshake, own.map(|o| o.handshake)),
                &mut stream,
                &mut sink,
            )
            .await?;
        let (tx, rx) = Self::split(
            material,
            records,
            Role::Dialer,
            stream,
            sink,
            max_message_size,
        );
        Ok((Suite { handshake, records }, tx, rx))
    }

    #[boxed]
    async fn listen<E, I, O, B, F>(
        self,
        context: E,
        namespace: &[u8],
        max_message_size: u32,
        bouncer: B,
        mut stream: I,
        mut sink: O,
    ) -> Result<(N, Suite, Suite, Self::Sender<I, O>, Self::Receiver<I, O>), Self::Error>
    where
        E: Clock + CryptoRng,
        I: Stream,
        O: Sink,
        B: FnOnce(N) -> F + Send,
        F: Future<Output = Admission<Suite>> + Send,
    {
        // Keep the record selection attached to the exact pair SAKE admits.
        assert!(
            max_message_size <= Self::MAX_SIZE,
            "maximum message size exceeds stream limit"
        );
        let admit = move |peer| async move {
            let pairs = bouncer(peer)
                .await
                .pairs
                .into_iter()
                .map(|(suite, own)| {
                    assert!(
                        own.as_ref().is_none_or(|own| Self::pairs(own, &suite)),
                        "own suite of an admitted pair does not pair with its peer suite"
                    );
                    ((suite.handshake, suite.records), own.map(|o| o.handshake))
                })
                .collect();
            Admission::new(pairs)
        };

        // Return only the credentials and record keys of the completed handshake.
        let (peer, remote, records, local, material) = self
            .handshake
            .accept(context, namespace, admit, &mut stream, &mut sink)
            .await?;
        let (tx, rx) = Self::split(
            material,
            records,
            Role::Listener,
            stream,
            sink,
            max_message_size,
        );
        let remote = Suite {
            handshake: remote,
            records,
        };
        let local = Suite {
            handshake: local,
            records,
        };
        Ok((peer, remote, local, tx, rx))
    }
}

#[cfg(test)]
mod tests {
    use super::{super::mocks::Counted, *};
    use crate::{
        Entry as _,
        sake::{Identity, KeyedVersion, Sake, X25519},
    };
    use commonware_cryptography::{
        Blake3, ChaCha20Poly1305, Sha3_256, Signer as _, ed25519, secp256r1::standard as secp256r1,
    };
    use commonware_parallel::{Rayon, rayon::ThreadPoolBuilder};
    use commonware_runtime::{Runner as _, Supervisor as _, deterministic, mocks, tokio};
    use commonware_utils::{NZUsize, sync::Mutex};
    use futures::join;
    use std::{
        thread::{self, ThreadId},
        time::Duration,
    };

    type Name = ed25519::PublicKey;
    type Node = SakeSips<Name, ChaCha20Poly1305, Counted>;

    const BOUND: Duration = Duration::from_secs(5);

    fn name(seed: u64) -> Name {
        ed25519::PrivateKey::from_seed(seed).public_key()
    }

    fn signing(seed: u64) -> secp256r1::PrivateKey {
        secp256r1::PrivateKey::from_seed(seed)
    }

    fn node(seed: u64) -> Node {
        let identity = Identity::new(name(seed))
            .with::<Blake3>(ed25519::PrivateKey::from_seed(seed), X25519)
            .with::<Sha3_256>(signing(seed), Authentication::<Counted>::default());
        Node::new(Sake::new(identity, BOUND, BOUND, Sequential))
    }

    /// Dials `listener` under `dialed` while it admits `accepted`, and exchanges a batch and a reply.
    async fn exchange<D: Upgrader<Name = Name>>(
        context: &deterministic::Context,
        (dialer, dialed): (D, D::Suite),
        listener: Node,
        accepted: Vec<Suite>,
    ) -> Suite {
        let (d_sink, l_stream) = mocks::Channel::init();
        let (l_sink, d_stream) = mocks::Channel::init();
        let (dialed, accepted) = join!(
            dialer.dial(
                context.child("dialer"),
                b"sips",
                1024,
                listener.name(),
                dialed,
                None,
                d_stream,
                d_sink
            ),
            listener.listen(
                context.child("listener"),
                b"sips",
                1024,
                |_| async move { accepted.into() },
                l_stream,
                l_sink
            )
        );
        let (_, mut d_tx, mut d_rx) = dialed.unwrap();
        let (_, suite, _, mut l_tx, mut l_rx) = accepted.unwrap();

        d_tx.send_many([b"one".as_slice(), b"two"]).await.unwrap();
        for expected in [b"one", b"two"] {
            assert_eq!(l_rx.recv().await.unwrap().coalesce().as_ref(), expected);
        }
        l_tx.send(b"reply".as_slice()).await.unwrap();
        assert_eq!(d_rx.recv().await.unwrap().coalesce().as_ref(), b"reply");
        suite
    }

    static SIGNED_ON: Mutex<Vec<ThreadId>> = Mutex::new(Vec::new());

    /// Signs slowly and records the threads that sign.
    struct Slow;

    impl Keys for Slow {
        const DOMAIN: &'static [u8] = Counted::DOMAIN;
        const PARAMETERS: &'static [u8] = Counted::PARAMETERS;
        type Signer = <Counted as Keys>::Signer;
        type Verifier = <Counted as Keys>::Verifier;
        type Key = <Counted as Keys>::Key;
        type Signature = <Counted as Keys>::Signature;

        fn generate(rng: &mut impl CryptoRng) -> (Self::Signer, Self::Key) {
            Counted::generate(rng)
        }

        fn verifier(key: Self::Key) -> Self::Verifier {
            Counted::verifier(key)
        }

        fn sign(
            signer: Self::Signer,
            namespace: &[u8],
            parts: &[&[u8]],
        ) -> Option<(Self::Signer, Self::Signature)> {
            SIGNED_ON.lock().push(thread::current().id());
            thread::sleep(Duration::from_millis(20));
            Counted::sign(signer, namespace, parts)
        }

        fn verify(
            verifier: Self::Verifier,
            namespace: &[u8],
            message: &[u8],
            signature: &Self::Signature,
        ) -> Option<Self::Verifier> {
            Counted::verify(verifier, namespace, message, signature)
        }
    }

    /// The dialer's proof is the first signature of its fresh key. A slow one must not hold the
    /// thread that runs other tasks.
    #[test]
    fn the_dialer_signs_its_proof_on_the_strategy() {
        let pool = Rayon::new(ThreadPoolBuilder::new(NZUsize!(2))).unwrap();
        tokio::Runner::default().start(|context| async move {
            let [dialer, listener] = [0, 1].map(|seed| {
                let identity = Identity::new(name(seed))
                    .with::<Blake3>(signing(seed), Authentication::<Slow>::default());
                let sake = Sake::new(identity, BOUND, BOUND, pool.clone());
                SakeSips::<Name, ChaCha20Poly1305, Slow, _>::new(sake)
            });
            let suite = |seed| {
                dialer
                    .sips::<_, Blake3>(1)
                    .suite(&signing(seed).public_key())
            };
            let (dialed, accepted) = (suite(1), suite(0));
            let (d_sink, l_stream) = mocks::Channel::init();
            let (l_sink, d_stream) = mocks::Channel::init();
            let (dialed, accepted) = join!(
                dialer.clone().dial(
                    context.child("dialer"),
                    b"sips",
                    1024,
                    listener.name(),
                    dialed,
                    None,
                    d_stream,
                    d_sink
                ),
                listener.clone().listen(
                    context.child("listener"),
                    b"sips",
                    1024,
                    |_| async move { vec![accepted].into() },
                    l_stream,
                    l_sink
                )
            );
            assert!(dialed.is_ok() && accepted.is_ok());
            let signed_on = SIGNED_ON.lock();
            assert_eq!(signed_on.len(), 1);
            assert_ne!(signed_on[0], thread::current().id());
        });
    }

    /// One listener admits a peer under a CUPS entry and a SIPS entry, and runs the dialed one.
    #[test]
    fn one_listener_serves_both_protocols() {
        deterministic::Runner::default().start(|context| async move {
            let (dialer, listener) = (node(0), node(1));
            let cups = |node: &Node| {
                node.keyed::<Name, _, Blake3>(X25519, KeyedVersion::V1, cups::Version::V1)
                    .suite(&())
            };
            let sips = |node: &Node, seed| {
                node.sips::<_, Sha3_256>(1)
                    .suite(&signing(seed).public_key())
            };
            let accepted = vec![cups(&listener), sips(&listener, 0)];
            for (dialed, expected) in [
                (cups(&dialer), &accepted[0]),
                (sips(&dialer, 1), &accepted[1]),
            ] {
                let used = exchange(
                    &context,
                    (dialer.clone(), dialed),
                    listener.clone(),
                    accepted.clone(),
                )
                .await;
                assert_eq!(&used, expected);
            }

            // A peer that knows only CUPS connects under the same entry.
            let identity =
                Identity::new(name(0)).with::<Blake3>(ed25519::PrivateKey::from_seed(0), X25519);
            let plain = SakeCups::<Name, ChaCha20Poly1305>::new(Sake::new(
                identity, BOUND, BOUND, Sequential,
            ));
            let dialed = plain
                .keyed::<Name, _, Blake3>(X25519, KeyedVersion::V1, cups::Version::V1)
                .suite(&());
            let used = exchange(&context, (plain, dialed), listener, accepted.clone()).await;
            assert_eq!(used, accepted[0]);
        });
    }
}
