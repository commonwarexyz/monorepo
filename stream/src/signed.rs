//! Run encrypted and signed records over a single [SAKE](crate::sake) handshake.
//!
//! A [Registry] serves CUPS and a [Records] implementation under one name. Each
//! peer set fixes the entry and credentials before dialing. A named entry binds
//! its scheme byte and both peer names to SAKE's two identity signatures.
//!
//! ```text
//!   entry       SAKE exchange                    records
//!   keyed       V0 or V1   KEM  -> secret        CUPS
//!   named       V2         KEM  -> secret        CUPS
//!   signed      V2         keys -> session       signed plaintext
//! ```
//!
//! [Signed] runs the same signing exchange alone at SAKE V1. Both peers then go
//! by their identity keys. The message limit is local to the record layer.
//!
//! In `commonware-p2p`, both `lookup` and `discovery` can use [Registry].
//! P2P tracks the peer sets. For discovery, the SAKE identity key selected
//! by each suite also signs address records.

use crate::{Admission, Entry as _, Receiver, SakeCups, Sender, Upgrader, cups, sake};
use commonware_codec::{CodecFixedShared, EncodeShared};
use commonware_cryptography::{
    Blake3, Cipher, Kem, PublicKey, Signer,
    handshake::sake::signing::{Keys, Session, Signing},
    transcript::Hasher,
};
use commonware_macros::boxed;
use commonware_runtime::{Clock, IoBuf, IoBufs, Sink, Stream};
use commonware_utils::NonEmptyBytes;
use rand_core::CryptoRng;
use std::{future::Future, marker::PhantomData, time::Duration};

/// The local role determines which direction each record key protects.
#[derive(Clone, Copy, Debug)]
pub enum Role {
    /// Initiated the connection.
    Dialer,
    /// Accepted the connection.
    Listener,
}

/// Ordered, signed plaintext records using the keys authenticated by SAKE.
pub trait Records: Keys + Sized {
    /// Largest plaintext message size in bytes.
    const MAX_SIZE: u32;
    /// Signs messages in the local sending direction.
    type Sender<O: Sink>: Sender;
    /// Verifies messages in the opposite direction.
    type Receiver<I: Stream>: Receiver;

    /// Bind the sending and receiving directions to separate domains of this session.
    /// Both halves must enforce the local message limit.
    ///
    /// # Panics
    ///
    /// Implementations may panic if `max_message_size` exceeds [Self::MAX_SIZE].
    fn split<I: Stream, O: Sink>(
        session: Session<Self>,
        role: Role,
        stream: I,
        sink: O,
        max_message_size: u32,
    ) -> (Self::Sender<O>, Self::Receiver<I>);
}

impl<R: Keys> From<Session<R>> for sake::Material {
    fn from(session: Session<R>) -> Self {
        Self::Signed(Box::new(session))
    }
}

impl sake::Material {
    fn signed<R: Keys>(self) -> Result<Session<R>, sake::Error> {
        let Self::Signed(keys) = self else {
            return Err(sake::Error::Unsupported);
        };
        keys.downcast::<Session<R>>()
            .map(|keys| *keys)
            .map_err(|_| sake::Error::Unsupported)
    }
}

/// Clock tolerance for a standalone [Signed] connection.
#[derive(Clone, Debug)]
pub struct Config {
    /// SAKE accepts timestamps in `[now - bound, now + bound)`.
    /// The bound must be at least 1 ms. Smaller bounds round down to zero
    /// and leave the window empty.
    pub synchrony_bound: Duration,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            synchrony_bound: Duration::from_secs(60),
        }
    }
}

/// A standalone signed stream. SAKE V1 uses each identity key as its peer name.
///
/// The registered record type cannot change by coercion.
///
/// ```compile_fail
/// use commonware_cryptography::Signer;
/// use commonware_stream::signed::Signed;
/// fn retag<S: Signer>(stream: Signed<S, fn(&())>) -> Signed<S, fn(&'static ())> {
///     stream
/// }
/// ```
pub struct Signed<S: Signer, R, H = Blake3> {
    handshake: sake::Sake<S::PublicKey>,
    entry: sake::Keyed<S::PublicKey, Signing<R>, H>,
}

impl<S: Signer, R, H> Clone for Signed<S, R, H> {
    fn clone(&self) -> Self {
        Self {
            handshake: self.handshake.clone(),
            entry: self.entry.clone(),
        }
    }
}

impl<S: Signer, R: Records, H: Hasher> Signed<S, R, H> {
    /// Register one identity and the signing keys for its records.
    ///
    /// # Panics
    ///
    /// Panics if [`Config::synchrony_bound`] is less than 1 ms.
    pub fn new(signer: S, config: Config) -> Self {
        let bound = config.synchrony_bound;
        assert!(
            bound >= Duration::from_millis(1),
            "synchrony bound must be at least 1 ms"
        );

        let mut identity = sake::Identity::new(signer.public_key());
        identity.insert::<H, _>(signer, Signing::<R>::default());
        let handshake = sake::Sake::new(identity, bound, bound);
        let entry = handshake.keyed_entry(sake::KeyedVersion::V1);
        Self { handshake, entry }
    }
}

impl<S: Signer, R: Records, H: Hasher> Upgrader for Signed<S, R, H> {
    const MAX_SIZE: u32 = R::MAX_SIZE;
    type Name = S::PublicKey;
    type Suite = ();
    type Error = sake::Error;
    type Sender<I: Stream, O: Sink> = R::Sender<O>;
    type Receiver<I: Stream, O: Sink> = R::Receiver<I>;

    fn name(&self) -> Self::Name {
        self.handshake.identity().name().clone()
    }

    fn pairs(_: &(), _: &()) -> bool {
        true
    }

    async fn dial<E, I, O>(
        self,
        context: E,
        namespace: &[u8],
        max_message_size: u32,
        peer: Self::Name,
        (): (),
        _own: Option<()>,
        mut stream: I,
        mut sink: O,
    ) -> Result<((), Self::Sender<I, O>, Self::Receiver<I, O>), Self::Error>
    where
        E: Clock + CryptoRng,
        I: Stream,
        O: Sink,
    {
        assert!(
            max_message_size <= Self::MAX_SIZE,
            "maximum message size exceeds stream limit"
        );
        let (_, material) = self
            .handshake
            .connect(
                context,
                namespace,
                peer,
                (self.entry.suite(&()), None),
                &mut stream,
                &mut sink,
            )
            .await?;
        let (tx, rx) = R::split(
            material.signed()?,
            Role::Dialer,
            stream,
            sink,
            max_message_size,
        );
        Ok(((), tx, rx))
    }

    async fn listen<E, I, O, B, F>(
        self,
        context: E,
        namespace: &[u8],
        max_message_size: u32,
        bouncer: B,
        mut stream: I,
        mut sink: O,
    ) -> Result<(Self::Name, (), (), Self::Sender<I, O>, Self::Receiver<I, O>), Self::Error>
    where
        E: Clock + CryptoRng,
        I: Stream,
        O: Sink,
        B: FnOnce(Self::Name) -> F + Send,
        F: Future<Output = Admission<()>> + Send,
    {
        assert!(
            max_message_size <= Self::MAX_SIZE,
            "maximum message size exceeds stream limit"
        );
        let admit = |peer| async move {
            if bouncer(peer).await.pairs.is_empty() {
                Admission::new(Vec::new())
            } else {
                Admission::from(vec![(self.entry.suite(&()), ())])
            }
        };
        let (peer, _, (), _, material) = self
            .handshake
            .accept(context, namespace, admit, &mut stream, &mut sink)
            .await?;
        let (tx, rx) = R::split(
            material.signed()?,
            Role::Listener,
            stream,
            sink,
            max_message_size,
        );
        Ok((peer, (), (), tx, rx))
    }
}

/// A peer's SAKE credential and the record protocol fixed by its entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Suite {
    handshake: sake::Suite,
    cups: Option<cups::Version>,
}

impl Suite {
    /// The scheme byte sent in a V2 claim, absent for keyed CUPS entries.
    pub const fn scheme(&self) -> Option<u8> {
        self.handshake.scheme()
    }

    // A suite may come from a different node's registry.
    fn matches_registry(&self, signed: u8) -> bool {
        match self.cups {
            Some(_) => self.scheme() != Some(signed),
            None => self.scheme() == Some(signed),
        }
    }

    /// Build the expected suite of a CUPS entry without a local signer.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn cups(suite: crate::SakeCupsSuite) -> Self {
        Self {
            handshake: suite.handshake().clone(),
            cups: Some(suite.version()),
        }
    }

    /// Build the expected suite of a signed entry without a local signer.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn signed<R: Records, H: Hasher>(key: impl PublicKey, scheme: u8) -> Self {
        Self {
            handshake: sake::Suite::named::<_, _, H>(key, Signing::<R>::default(), scheme),
            cups: None,
        }
    }
}

/// A typed SAKE entry with a fixed record protocol.
#[derive(Clone, Debug)]
pub struct Entry<E> {
    handshake: E,
    cups: Option<cups::Version>,
}

impl<E: crate::Entry<Suite = sake::Suite>> crate::Entry for Entry<E> {
    type Suite = Suite;
    type Key = E::Key;

    fn suite(&self, key: &E::Key) -> Suite {
        Suite {
            handshake: self.handshake.suite(key),
            cups: self.cups,
        }
    }
}

/// One SAKE identity serving CUPS and a named entry for signed records.
/// `P` and `H` are the signed entry's identity key and transcript hasher.
///
/// The signing entry must retain the types checked when the key was registered.
///
/// ```compile_fail
/// use commonware_stream::signed::Registry;
/// fn retag<N, C, P>(net: Registry<N, C, fn(&()), P>) -> Registry<N, C, fn(&'static ()), P> {
///     net
/// }
/// ```
pub struct Registry<N, C, R, P, H = Blake3> {
    handshake: sake::Sake<N>,
    signed: sake::Named<P, Signing<R>, H>,
    cipher: PhantomData<fn() -> C>,
}

impl<N: Clone, C, R, P, H> Clone for Registry<N, C, R, P, H> {
    fn clone(&self) -> Self {
        Self {
            handshake: self.handshake.clone(),
            signed: self.signed.clone(),
            cipher: PhantomData,
        }
    }
}

impl<N: EncodeShared + 'static, C, R, P, H> Registry<N, C, R, P, H> {
    /// The SAKE identity shared by all entries, including rotated keys.
    pub const fn sake_identity(&self) -> &sake::Identity<N> {
        self.handshake.identity()
    }

    /// Sign with the identity key selected by `own`. Returns `None` for an
    /// incompatible entry or a key this node does not hold.
    pub fn sign(&self, own: &Suite, namespace: NonEmptyBytes<'_>, message: &[u8]) -> Option<IoBuf> {
        if !own.matches_registry(self.signed.scheme) {
            return None;
        }
        self.sake_identity()
            .sign(&own.handshake, namespace, message)
    }

    /// Verify under the identity key that `suite` gives `name`.
    pub fn verify(
        &self,
        name: &N,
        suite: &Suite,
        namespace: NonEmptyBytes<'_>,
        message: &[u8],
        signature: &[u8],
    ) -> bool {
        suite.matches_registry(self.signed.scheme)
            && self
                .sake_identity()
                .verify(name, &suite.handshake, namespace, message, signature)
    }
}

impl<N: CodecFixedShared + Clone + 'static, C: Cipher, R: Records, P: PublicKey, H: Hasher>
    Registry<N, C, R, P, H>
{
    /// Add a signing credential to the local SAKE identity.
    /// Reserve `scheme` for signed records. All entries share the same clock policy.
    pub fn new(
        mut handshake: sake::Sake<N>,
        scheme: u8,
        signer: impl Signer<PublicKey = P>,
    ) -> Self {
        handshake
            .identity
            .insert::<H, _>(signer, Signing::<R>::default());
        let signed = handshake.named_entry(scheme);
        Self {
            handshake,
            signed,
            cipher: PhantomData,
        }
    }

    /// Add another signing key for rotation. The last one is the default for dialing.
    ///
    /// # Panics
    ///
    /// Panics if the signing key is already registered.
    pub fn with(mut self, signer: impl Signer<PublicKey = P>) -> Self {
        self.handshake
            .identity
            .insert::<H, _>(signer, Signing::<R>::default());
        self
    }

    /// Create a CUPS entry in which peer names encode the identity keys.
    ///
    /// # Panics
    ///
    /// Panics unless the local name encodes a key held for this entry.
    pub fn keyed<Q: PublicKey, K: Kem, T: Hasher>(
        &self,
        kem: K,
        version: sake::KeyedVersion,
        cups: cups::Version,
    ) -> Entry<sake::Keyed<Q, K, T>> {
        Entry {
            handshake: self.handshake.keyed(kem, version),
            cups: Some(cups),
        }
    }

    /// Create a CUPS entry with a scheme byte distinct from the signed entry.
    ///
    /// # Panics
    ///
    /// Panics if the scheme byte is reserved for signed records or the identity lacks a signer.
    pub fn named<Q: PublicKey, K: Kem, T: Hasher>(
        &self,
        kem: K,
        scheme: u8,
        cups: cups::Version,
    ) -> Entry<sake::Named<Q, K, T>> {
        assert_ne!(
            scheme, self.signed.scheme,
            "scheme byte reserved for the signed entry"
        );
        Entry {
            handshake: self.handshake.named(kem, scheme),
            cups: Some(cups),
        }
    }

    /// Create the signed entry with SAKE V2 and the registered scheme byte.
    pub fn signed(&self) -> Entry<sake::Named<P, Signing<R>, H>> {
        Entry {
            handshake: self.signed.clone(),
            cups: None,
        }
    }

    #[allow(clippy::type_complexity)]
    fn split<I: Stream, O: Sink>(
        material: sake::Material,
        cups: Option<cups::Version>,
        role: Role,
        stream: I,
        sink: O,
        limit: u32,
    ) -> Result<
        (
            Half<cups::Sender<C, O>, R::Sender<O>>,
            Half<cups::Receiver<C, I>, R::Receiver<I>>,
        ),
        sake::Error,
    > {
        if let Some(version) = cups {
            let secret = material.secret()?;
            let (l2d, d2l) = SakeCups::<N, C>::ciphers(secret, version);
            let (send, recv) = match role {
                Role::Dialer => (d2l, l2d),
                Role::Listener => (l2d, d2l),
            };
            let (tx, rx) = SakeCups::<N, C>::split(version, send, recv, stream, sink, limit);
            return Ok((Half::Cups(tx), Half::Cups(rx)));
        }

        let (tx, rx) = R::split(material.signed()?, role, stream, sink, limit);
        Ok((Half::Signed(Box::new(tx)), Half::Signed(Box::new(rx))))
    }
}

/// A record error from the selected protocol.
#[derive(Debug, thiserror::Error)]
pub enum Error<E> {
    /// A CUPS record failed.
    #[error(transparent)]
    Cups(#[from] cups::Error),
    /// A signed record failed.
    #[error(transparent)]
    Signed(E),
}

/// One direction of an authenticated connection. The selected protocol owns the record format.
pub enum Half<A, B> {
    /// A CUPS stream.
    Cups(A),
    /// A signed stream, boxed so its signing state does not enlarge every CUPS connection.
    Signed(Box<B>),
}

impl<A: Sender<Error = cups::Error>, B: Sender> Sender for Half<A, B> {
    type Error = Error<B::Error>;

    async fn send(&mut self, message: impl Into<IoBufs> + Send) -> Result<(), Self::Error> {
        match self {
            Self::Cups(tx) => tx.send(message).await.map_err(Error::Cups),
            Self::Signed(tx) => tx.send(message).await.map_err(Error::Signed),
        }
    }

    async fn send_many<I>(&mut self, messages: I) -> Result<(), Self::Error>
    where
        I: IntoIterator + Send,
        I::Item: Into<IoBufs> + Send,
        I::IntoIter: Send,
    {
        match self {
            Self::Cups(tx) => tx.send_many(messages).await.map_err(Error::Cups),
            Self::Signed(tx) => tx.send_many(messages).await.map_err(Error::Signed),
        }
    }
}

impl<A: Receiver<Error = cups::Error>, B: Receiver> Receiver for Half<A, B> {
    type Error = Error<B::Error>;

    async fn recv(&mut self) -> Result<IoBufs, Self::Error> {
        match self {
            Self::Cups(rx) => rx.recv().await.map_err(Error::Cups),
            Self::Signed(rx) => rx.recv().await.map_err(Error::Signed),
        }
    }
}

impl<N: CodecFixedShared + Clone + 'static, C: Cipher, R: Records, P: PublicKey, H: Hasher> Upgrader
    for Registry<N, C, R, P, H>
{
    const MAX_SIZE: u32 = if SakeCups::<N, C>::MAX_SIZE < R::MAX_SIZE {
        SakeCups::<N, C>::MAX_SIZE
    } else {
        R::MAX_SIZE
    };
    type Name = N;
    type Suite = Suite;
    type Error = sake::Error;
    type Sender<I: Stream, O: Sink> = Half<cups::Sender<C, O>, R::Sender<O>>;
    type Receiver<I: Stream, O: Sink> = Half<cups::Receiver<C, I>, R::Receiver<I>>;

    fn name(&self) -> N {
        self.handshake.identity().name().clone()
    }

    fn pairs(own: &Suite, peer: &Suite) -> bool {
        own.cups == peer.cups && own.handshake.pairs(&peer.handshake)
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
        // Check the record selection before SAKE writes a claim.
        assert!(
            max_message_size <= Self::MAX_SIZE,
            "maximum message size exceeds stream limit"
        );
        assert!(
            own.as_ref().is_none_or(|own| Self::pairs(own, &suite)),
            "own suite does not pair with the suite of the peer"
        );
        if !suite.matches_registry(self.signed.scheme) {
            return Err(sake::Error::Unsupported);
        }

        // The authenticated exchange determines which records can be opened.
        let Suite { handshake, cups } = suite;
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
        let (tx, rx) = Self::split(material, cups, Role::Dialer, stream, sink, max_message_size)?;
        Ok((Suite { handshake, cups }, tx, rx))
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
        let scheme = self.signed.scheme;
        let admit = move |peer| async move {
            let pairs = bouncer(peer)
                .await
                .pairs
                .into_iter()
                .filter_map(|(suite, own)| {
                    assert!(
                        own.as_ref().is_none_or(|own| Self::pairs(own, &suite)),
                        "own suite of an admitted pair does not pair with its peer suite"
                    );
                    if !suite.matches_registry(scheme) {
                        return None;
                    }
                    Some(((suite.handshake, suite.cups), own.map(|o| o.handshake)))
                })
                .collect();
            Admission::new(pairs)
        };

        // Return only the credentials and record keys of the completed handshake.
        let (peer, remote, cups, local, material) = self
            .handshake
            .accept(context, namespace, admit, &mut stream, &mut sink)
            .await?;
        let (tx, rx) = Self::split(
            material,
            cups,
            Role::Listener,
            stream,
            sink,
            max_message_size,
        )?;
        let remote = Suite {
            handshake: remote,
            cups,
        };
        let local = Suite {
            handshake: local,
            cups,
        };
        Ok((peer, remote, local, tx, rx))
    }
}
