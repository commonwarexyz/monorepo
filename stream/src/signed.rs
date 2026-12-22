//! Run encrypted and signed records over a single [SAKE](crate::sake) handshake.
//!
//! [SakeSigned] adds signed records to [SakeCups]. One listener serves entries of both
//! kinds under one name, so a node changes record protocols by tracking a new peer set.
//!
//! ```text
//!   entry                        SAKE                     records
//!   keyed,        named          KEM  -> shared secret    CUPS
//!   signed_keyed, signed_named   keys -> session          signed plaintext
//! ```
//!
//! Each entry fixes its own identity key type, exchange and transcript hasher. The keyed
//! kinds run SAKE V0 or V1 and the named kinds run V2 with a scheme byte.

use crate::{Admission, Receiver, SakeCups, Sender, Upgrader, cups, sake};
use commonware_codec::CodecFixedShared;
use commonware_cryptography::{
    Cipher, Kem, PublicKey,
    handshake::sake::signing::{Keys, Session, Signing},
    transcript::Hasher,
};
use commonware_macros::boxed;
use commonware_runtime::{Clock, IoBufs, Sink, Stream};
use rand_core::CryptoRng;
use std::{future::Future, marker::PhantomData};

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

/// How to run [SakeSigned] with one peer: its SAKE suite and the records that follow.
///
/// Only an entry of [SakeSigned] makes one, so the exchange always matches the records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Suite {
    handshake: sake::Suite,

    /// CUPS version, or `None` for signed records.
    cups: Option<cups::Version>,
}

impl Suite {
    /// Returns the SAKE V2 scheme byte, or `None` for V0 and V1.
    pub const fn scheme(&self) -> Option<u8> {
        self.handshake.scheme()
    }

    /// Builds the suite of a CUPS entry without a local signer.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn cups(suite: crate::SakeCupsSuite) -> Self {
        Self {
            handshake: suite.handshake().clone(),
            cups: Some(suite.version()),
        }
    }

    /// Builds the suite of a [SakeSigned::signed_named] entry without a local signer.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn signed<R: Records, H: Hasher>(key: impl PublicKey, scheme: u8) -> Self {
        Self {
            handshake: sake::Suite::named::<_, _, H>(key, Signing::<R>::default(), scheme),
            cups: None,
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

/// [Upgrader] that runs [SAKE](sake::Sake) between peers named by `N`, then the records the
/// peer's [Suite] selects: CUPS sealed by `C`, or `R`.
///
/// [Self::keyed] and [Self::named] create the entries of the same methods on [SakeCups] and
/// interoperate with them. As there, assign each V2 entry its own scheme byte.
///
/// Register every key on the [Identity](sake::Identity). A signing key for `R` takes
/// [Signing] in place of a KEM.
///
/// # Cipher
///
/// `C` seals CUPS records and never touches signed ones. It is part of the type because it
/// determines the sender and receiver types, so a node with only signed entries still names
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
pub struct SakeSigned<N, C, R> {
    /// Handshake shared by all entries.
    pub handshake: sake::Sake<N>,

    // `fn()` keeps the upgrader `Send` and `Sync` for any record types.
    records: PhantomData<fn() -> (C, R)>,
}

impl<N: Clone, C, R> Clone for SakeSigned<N, C, R> {
    fn clone(&self) -> Self {
        Self::new(self.handshake.clone())
    }
}

impl<N, C, R> SakeSigned<N, C, R> {
    /// Runs `handshake`, then the records of the selected entry.
    pub const fn new(handshake: sake::Sake<N>) -> Self {
        Self {
            handshake,
            records: PhantomData,
        }
    }
}

impl<N: CodecFixedShared + Clone + 'static, C: Cipher, R: Records> SakeSigned<N, C, R> {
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
            cups: Some(cups),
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
            cups: Some(cups),
        }
    }

    /// Creates an entry for signed records at SAKE V2 with `scheme`.
    ///
    /// # Panics
    ///
    /// Panics if the identity has no signer registered under `(P, Signing<R>, H)`.
    pub fn signed_named<P: PublicKey, H: Hasher>(
        &self,
        scheme: u8,
    ) -> Entry<sake::Named<P, Signing<R>, H>> {
        Entry {
            handshake: self.handshake.named_entry(scheme),
            cups: None,
        }
    }

    /// Creates an entry for signed records at SAKE V0 or V1.
    ///
    /// # Panics
    ///
    /// Panics unless the identity holds a signer for `(P, Signing<R>, H)` whose public key
    /// matches the local name's encoding.
    pub fn signed_keyed<P: PublicKey, H: Hasher>(
        &self,
        version: sake::KeyedVersion,
    ) -> Entry<sake::Keyed<P, Signing<R>, H>> {
        Entry {
            handshake: self.handshake.keyed_entry(version),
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

impl<N: CodecFixedShared + Clone + 'static, C: Cipher, R: Records> Upgrader
    for SakeSigned<N, C, R>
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
        assert!(
            max_message_size <= Self::MAX_SIZE,
            "maximum message size exceeds stream limit"
        );
        assert!(
            own.as_ref().is_none_or(|own| Self::pairs(own, &suite)),
            "own suite does not pair with the suite of the peer"
        );

        // The entry that made the suite fixed the records its exchange can open.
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
                    ((suite.handshake, suite.cups), own.map(|o| o.handshake))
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
