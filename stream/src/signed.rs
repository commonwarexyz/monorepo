//! Run SAKE/CUPS and another signed protocol on one listener.
//!
//! A [Registry] keeps the node's name as its credentials and record protocol change.
//! Each peer set supplies one [entry](crate::Entry). Two peers can keep using SAKE
//! while other links move to the new protocol.
//!
//! ```text
//!   first frame                                   handshake       records
//!   name                                       -> SAKE V0 or V1 -> CUPS
//!   name | scheme | dialer hash | listener hash -> SAKE V2       -> CUPS
//!                                              -> Protocol      -> signed records
//! ```
//!
//! For a named entry, the scheme byte selects the protocol before the signed offer
//! arrives. Both sides commit the scheme and names to the handshake and authenticate
//! the keys assigned by the peer set. The prelude alone never authenticates a peer.
//!
//! Assign a different byte to every configuration, including the record version,
//! transcript hasher and signature parameters. A key rotation keeps the same byte.

use crate::{
    Admission, Receiver, SakeCups, SakeCupsSuite, Sender, Upgrader, cups,
    prelude::{Claim, key_hash, recv_claim, send_claim},
    sake,
};
use commonware_codec::{CodecFixedShared, Encode};
use commonware_cryptography::{
    Cipher, Kem, PublicKey, handshake,
    transcript::{Hasher, Summary, Transcript},
};
use commonware_macros::boxed;
use commonware_runtime::{Clock, IoBuf, IoBufs, Sink, Stream};
use rand_core::CryptoRng;
use std::{future::Future, marker::PhantomData, sync::Arc};

/// The entry and ordered peer names that both sides of a signed handshake authenticate.
#[derive(Clone)]
pub struct Binding {
    scheme: u8,
    dialer: IoBuf,
    listener: IoBuf,
}

impl Binding {
    fn new<N: Encode>(scheme: u8, dialer: &N, listener: &N) -> Self {
        Self {
            scheme,
            dialer: dialer.encode().into(),
            listener: listener.encode().into(),
        }
    }

    /// Commit the same fields in the same order as SAKE V2, before signing either offer.
    pub fn commit(&self, transcript: &mut Transcript<impl Hasher>) {
        handshake::commit_names(
            transcript,
            self.scheme,
            self.dialer.as_ref(),
            self.listener.as_ref(),
        );
    }
}

/// A signed stream that authenticates a public key at each end of the connection.
///
/// The upgrader's name is its signing key. The registry checks admission under
/// the stable peer name and gives the upgrader the corresponding key.
pub trait Protocol: Upgrader<Name: PublicKey, Suite = ()> {
    /// Hasher for the handshake transcript and the key hashes in the prelude.
    type Hasher: Hasher;

    /// Bind this connection to the selected entry and both names. Both roles must
    /// call [Binding::commit] before signing or verifying the first offer.
    fn bind(self, binding: Binding) -> Self;
}

/// One peer's credentials for an entry in the registry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Suite<P> {
    /// The handshake and record version of a SAKE/CUPS connection.
    Cups(SakeCupsSuite),
    /// A signed protocol and the identity key the peer must hold.
    Signed {
        /// Scheme byte of this entry.
        scheme: u8,
        /// The peer's signing key.
        key: P,
    },
}

impl<P> Suite<P> {
    /// The scheme byte, absent for SAKE V0 and V1.
    pub const fn scheme(&self) -> Option<u8> {
        match self {
            Self::Cups(suite) => suite.handshake().scheme(),
            Self::Signed { scheme, .. } => Some(*scheme),
        }
    }
}

/// Keep a peer's key and the local key it may dial in the same entry.
enum Pair<P> {
    Cups(SakeCupsSuite, Option<SakeCupsSuite>),
    Signed(u8, P, Option<P>),
}

impl<P> Pair<P> {
    fn new((remote, local): (Suite<P>, Option<Suite<P>>)) -> Self {
        match (remote, local) {
            (Suite::Cups(peer), None) => Self::Cups(peer, None),
            (Suite::Cups(peer), Some(Suite::Cups(own))) => Self::Cups(peer, Some(own)),
            (Suite::Signed { scheme, key }, None) => Self::Signed(scheme, key, None),
            (
                Suite::Signed { scheme, key },
                Some(Suite::Signed {
                    scheme: other,
                    key: own,
                }),
            ) if scheme == other => Self::Signed(scheme, key, Some(own)),
            _ => panic!("own suite does not pair with the suite of the peer"),
        }
    }
}

/// An entry for a SAKE handshake followed by CUPS records.
#[derive(Clone, Debug)]
pub struct CupsEntry<E, P> {
    inner: cups::Entry<E>,
    marker: PhantomData<fn(P) -> P>,
}

impl<E: crate::Entry<Suite = sake::Suite>, P: PublicKey> crate::Entry for CupsEntry<E, P> {
    type Suite = Suite<P>;
    type Key = E::Key;

    fn suite(&self, key: &Self::Key) -> Self::Suite {
        Suite::Cups(self.inner.suite(key))
    }
}

/// An entry for a [Protocol] whose peers authenticate with keys of type `P`.
#[derive(Clone, Debug)]
pub struct SignedEntry<P> {
    scheme: u8,
    marker: PhantomData<fn(P) -> P>,
}

impl<P: PublicKey> crate::Entry for SignedEntry<P> {
    type Suite = Suite<P>;
    type Key = P;

    fn suite(&self, key: &P) -> Self::Suite {
        Suite::Signed {
            scheme: self.scheme,
            key: key.clone(),
        }
    }
}

/// One node's SAKE/CUPS configurations and signing keys for a second protocol.
///
/// Install the registry before activating the new entry. Keep the old peer sets
/// while peers still need to connect under their old keys. A peer running SAKE
/// alone sees the ordinary SAKE wire format.
///
/// # Panics
///
/// A dialer or bouncer must supply only pairs accepted by [Upgrader::pairs].
/// Both roles require a message limit at most [Upgrader::MAX_SIZE].
pub struct Registry<N, C, U> {
    cups: SakeCups<N, C>,
    scheme: u8,
    signers: Arc<Vec<(Summary, U)>>,
}

impl<N: Clone, C, U> Clone for Registry<N, C, U> {
    fn clone(&self) -> Self {
        Self {
            cups: self.cups.clone(),
            scheme: self.scheme,
            signers: self.signers.clone(),
        }
    }
}

impl<N: CodecFixedShared + Clone + 'static, C: Cipher, U: Protocol> Registry<N, C, U> {
    /// Use the name of `cups` for both protocols. Reserve `scheme` for `signed` on every node.
    pub fn new(cups: SakeCups<N, C>, scheme: u8, signed: U) -> Self {
        let hash = key_hash::<U::Hasher>(&signed.name().encode());
        Self {
            cups,
            scheme,
            signers: Arc::new(vec![(hash, signed)]),
        }
    }

    /// Add a key for the signed entry. A dial with no own suite uses the last key added.
    ///
    /// # Panics
    ///
    /// Panics if the signed entry already holds this key.
    pub fn with(mut self, signed: U) -> Self {
        let hash = key_hash::<U::Hasher>(&signed.name().encode());
        assert!(
            !self.signers.iter().any(|(held, _)| *held == hash),
            "duplicate signing key"
        );
        Arc::make_mut(&mut self.signers).push((hash, signed));
        self
    }

    /// Create a keyed SAKE entry.
    ///
    /// # Panics
    ///
    /// Panics if the signer required by [SakeCups::keyed] is missing.
    pub fn keyed<P: PublicKey, K: Kem, H: Hasher>(
        &self,
        kem: K,
        version: sake::KeyedVersion,
        cups: cups::Version,
    ) -> CupsEntry<sake::Keyed<P, K, H>, U::Name> {
        CupsEntry {
            inner: self.cups.keyed(kem, version, cups),
            marker: PhantomData,
        }
    }

    /// Create a named SAKE entry. Each entry must have its own scheme byte.
    ///
    /// # Panics
    ///
    /// Panics if `scheme` selects the signed entry or the signer required by
    /// [SakeCups::named] is missing.
    pub fn named<P: PublicKey, K: Kem, H: Hasher>(
        &self,
        kem: K,
        scheme: u8,
        cups: cups::Version,
    ) -> CupsEntry<sake::Named<P, K, H>, U::Name> {
        assert_ne!(
            scheme, self.scheme,
            "scheme byte reserved for the signed entry"
        );
        CupsEntry {
            inner: self.cups.named(kem, scheme, cups),
            marker: PhantomData,
        }
    }

    /// The signed entry. Each peer set supplies one public key per name.
    pub const fn signed(&self) -> SignedEntry<U::Name> {
        SignedEntry {
            scheme: self.scheme,
            marker: PhantomData,
        }
    }
}

/// A handshake or record error from the selected protocol.
#[derive(Debug, thiserror::Error)]
pub enum Error<E> {
    /// The opening frame, admission check or SAKE exchange failed.
    #[error(transparent)]
    Handshake(#[from] sake::Error),
    /// A CUPS record failed.
    #[error(transparent)]
    Cups(#[from] cups::Error),
    /// The other protocol failed during its handshake or a record exchange.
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

impl<N: CodecFixedShared + Clone + 'static, C: Cipher, U: Protocol> Upgrader for Registry<N, C, U> {
    const MAX_SIZE: u32 = if SakeCups::<N, C>::MAX_SIZE < U::MAX_SIZE {
        SakeCups::<N, C>::MAX_SIZE
    } else {
        U::MAX_SIZE
    };

    type Name = N;
    type Suite = Suite<U::Name>;
    type Error = Error<U::Error>;
    type Sender<I: Stream, O: Sink> = Half<cups::Sender<C, O>, U::Sender<I, O>>;
    type Receiver<I: Stream, O: Sink> = Half<cups::Receiver<C, I>, U::Receiver<I, O>>;

    fn name(&self) -> N {
        self.cups.name()
    }

    fn pairs(own: &Self::Suite, peer: &Self::Suite) -> bool {
        match (own, peer) {
            (Suite::Cups(own), Suite::Cups(peer)) => SakeCups::<N, C>::pairs(own, peer),
            (Suite::Signed { scheme: a, .. }, Suite::Signed { scheme: b, .. }) => a == b,
            _ => false,
        }
    }

    #[boxed]
    async fn dial<E, I, O>(
        self,
        context: E,
        namespace: &[u8],
        max_message_size: u32,
        peer: N,
        suite: Self::Suite,
        own: Option<Self::Suite>,
        stream: I,
        mut sink: O,
    ) -> Result<(Self::Suite, Self::Sender<I, O>, Self::Receiver<I, O>), Self::Error>
    where
        E: Clock + CryptoRng,
        I: Stream,
        O: Sink,
    {
        // The network must be able to send the same payload on either protocol.
        assert!(
            max_message_size <= Self::MAX_SIZE,
            "maximum message size exceeds stream limit"
        );

        // SAKE writes its own prelude, including on a connection to a SAKE-only listener.
        let (key, local) = match Pair::new((suite, own)) {
            Pair::Cups(remote, local) if remote.handshake().scheme() != Some(self.scheme) => {
                let (own, tx, rx) = self
                    .cups
                    .dial(
                        context,
                        namespace,
                        max_message_size,
                        peer,
                        remote,
                        local,
                        stream,
                        sink,
                    )
                    .await?;
                return Ok((Suite::Cups(own), Half::Cups(tx), Half::Cups(rx)));
            }
            Pair::Signed(scheme, key, local) if scheme == self.scheme => (key, local),
            _ => return Err(sake::Error::Unsupported.into()),
        };

        // Match an explicit key exactly. Otherwise the newest signer is the default.
        let scheme = self.scheme;
        let (hash, signer) = self
            .signers
            .iter()
            .rev()
            .find(|(_, signer)| local.as_ref().is_none_or(|key| &signer.name() == key))
            .ok_or(sake::Error::Unsupported)?;
        let own = Suite::Signed {
            scheme,
            key: signer.name(),
        };
        let name = self.cups.handshake.identity().name();
        let claim = Claim {
            scheme,
            dialer: *hash,
            listener: key_hash::<U::Hasher>(&key.encode()),
        };
        send_claim(&mut sink, name, Some(claim))
            .await
            .map_err(sake::Error::from)?;

        // The selected handshake signs both names and authenticates the dialed key.
        let bound = signer.clone().bind(Binding::new(scheme, name, &peer));
        let ((), tx, rx) = bound
            .dial(
                context,
                namespace,
                max_message_size,
                key,
                (),
                None,
                stream,
                sink,
            )
            .await
            .map_err(Error::Signed)?;
        Ok((own, Half::Signed(Box::new(tx)), Half::Signed(Box::new(rx))))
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
    ) -> Result<
        (
            N,
            Self::Suite,
            Self::Suite,
            Self::Sender<I, O>,
            Self::Receiver<I, O>,
        ),
        Self::Error,
    >
    where
        E: Clock + CryptoRng,
        I: Stream,
        O: Sink,
        B: FnOnce(N) -> F + Send,
        F: Future<Output = Admission<Self::Suite>> + Send,
    {
        // Read the common prelude once. No signed offer is read before admission.
        assert!(
            max_message_size <= Self::MAX_SIZE,
            "maximum message size exceeds stream limit"
        );
        let (peer, claim) = recv_claim::<N, _>(&mut stream).await?;
        let Admission { pairs } = bouncer(peer.clone()).await;
        let pairs = pairs.into_iter().map(Pair::new);

        // A name alone and every other scheme go through the ordinary SAKE listener.
        let claim = match claim {
            Some(claim) if claim.scheme == self.scheme => claim,
            claim => {
                let admission = SakeCups::<N, C>::admit(pairs.filter_map(|pair| match pair {
                    Pair::Cups(remote, local) => Some((remote, local)),
                    Pair::Signed(..) => None,
                }));
                let accepted = self
                    .cups
                    .handshake
                    .accept(
                        context,
                        namespace,
                        (peer, claim),
                        admission,
                        &mut stream,
                        &mut sink,
                    )
                    .await?;
                let (peer, remote, local, tx, rx) =
                    SakeCups::<N, C>::incoming(accepted, stream, sink, max_message_size);
                return Ok((
                    peer,
                    Suite::Cups(remote),
                    Suite::Cups(local),
                    Half::Cups(tx),
                    Half::Cups(rx),
                ));
            }
        };

        // Match both keys against one admitted pair, then locate the signer that was dialed.
        let keys = pairs.filter_map(|pair| match pair {
            Pair::Signed(scheme, key, own) => Some((scheme, key, own)),
            Pair::Cups(..) => None,
        });
        let (scheme, key, _) = claim.select(keys, |(scheme, key, local)| {
            let hash = |key: &U::Name| key_hash::<U::Hasher>(&key.encode());
            Some((*scheme, hash(key), local.as_ref().map(hash)))
        })?;
        let (_, signer) = self
            .signers
            .iter()
            .find(|(hash, _)| *hash == claim.listener)
            .ok_or(sake::Error::UnheldKey)?;
        let name = self.cups.handshake.identity().name();
        let bound = signer.clone().bind(Binding::new(claim.scheme, &peer, name));

        // The key authenticated by the signed offer must be the one admitted for this name.
        let admit = |claimed| {
            std::future::ready(Admission::from(if claimed == key {
                vec![()]
            } else {
                vec![]
            }))
        };
        let (_, (), (), tx, rx) = bound
            .listen(context, namespace, max_message_size, admit, stream, sink)
            .await
            .map_err(Error::Signed)?;
        let remote = Suite::Signed { scheme, key };
        let own = Suite::Signed {
            scheme,
            key: signer.name(),
        };
        Ok((
            peer,
            remote,
            own,
            Half::Signed(Box::new(tx)),
            Half::Signed(Box::new(rx)),
        ))
    }
}
