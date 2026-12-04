//! Checks that peers on different handshakes share one `lookup` network when every peer set names
//! the handshake to use with each peer.
//!
//! A peer set already carries an address per peer. Here it also carries a [Suite] per peer, so a
//! connection never negotiates anything:
//!
//! ```text
//!   name (32 bytes)            address           suite
//!   ------------------------   ---------------   ------------------------------------------
//!   A  its Ed25519 key         127.0.0.1:9000    Legacy       Ed25519 key of A, SAKE V0, CUPS V0
//!   B  its Ed25519 key         127.0.0.1:9001    Current      Ed25519 key of B, SAKE V1, CUPS V1
//!   C  its Ed25519 key         127.0.0.1:9002    PostQuantum  ML-DSA-65 key of C
//!   D  hash of its ML-DSA key  127.0.0.1:9003    PostQuantum  ML-DSA-65 key of D
//! ```
//!
//! A [Name] is 32 bytes that say nothing about how a peer authenticates. Every suite carries the
//! key the peer must hold, and a peer is always verified under that key. A peer that began on
//! Ed25519 is named by that key, so nothing it sends changes, and it keeps the name when it
//! registers an ML-DSA key. A peer that never had an Ed25519 key is named by the hash of its
//! ML-DSA key.
//!
//! The dialer uses the suite its latest peer set registers for the peer it dials. The listener
//! reads the dialer's name from the first frame, as it does today, and accepts any suite a peer
//! set it still tracks registers for that name. It finds the one the dialer used from the Syn:
//!
//! ```text
//!   dialer                                   listener
//!     | suite = latest set[listener]            |
//!     |-- name ------------------------------->| suites = tracked sets[name]
//!     |-- Syn -------------------------------->| suite = first the Syn verifies under
//!     |<------------------------------ SynAck --|
//!     |-- Ack -------------------------------->|
//! ```
//!
//! Two peers that register a new suite at different times therefore stay connected. The one that
//! is behind still dials under a suite the other accepts.
//!
//! Each peer registers a peer set once. In the staged rollout a peer on the stock upgrader
//! registers addresses alone, and a peer on [Rollout] registers an address and a [Suite] for each
//! peer.

use aws_lc_rs::{
    kem::{
        Ciphertext as AwsCiphertext, DecapsulationKey as AwsDecapsulationKey,
        EncapsulationKey as AwsEncapsulationKey, ML_KEM_768,
    },
    signature::{KeyPair as _, ML_DSA_65, ML_DSA_65_SIGNING, PqdsaKeyPair, UnparsedPublicKey},
};
use commonware_codec::{
    Buf, DecodeExt, Encode, Error as CodecError, FixedSize, Read, ReadExt, Write,
};
use commonware_cryptography::{
    ChaCha20Poly1305, Hasher, Kem, PublicKey, Secret, Sha256, Signature, Signer, Verifier, ed25519,
    handshake::sake::{
        Ack, Context, Error as HandshakeError, ListenState, Syn, SynAck, dial_end, dial_start,
        listen_end, listen_start,
    },
    transcript::Transcript,
};
use commonware_math::algebra::Random;
use commonware_p2p::{
    Address, AddressableManager as _, Receiver as _, Recipients, Sender as _,
    authenticated::lookup::{self, Config, Network, Oracle},
};
use commonware_runtime::{
    BufMut, Clock, Handle, IoBuf, IoBufs, Quota, Runner as _, Sink, Spawner as _, Stream,
    Supervisor as _, deterministic, mocks,
};
use commonware_stream::{
    Handshake, Receiver as _, SakeCups, SakeCupsSuite, Sender as StreamSender, Upgrader,
    cups::{self, Cups},
    sake::{self, Sake},
    utils::{
        Timeout,
        codec::{Error as FrameError, recv_frame, send_frame},
    },
};
use commonware_utils::{
    Array, DurationExt as _, NZU32, NZUsize, Span, SystemTimeExt as _, non_empty_vec, ordered::Map,
    sequence::FixedBytes, sync::Mutex, union_unique, vec::NonEmptyVec,
};
use rand_core::CryptoRng;
use rstest::rstest;
use std::{
    collections::HashSet,
    fmt::{self, Debug, Display},
    future::Future,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    num::NonZeroUsize,
    ops::Deref,
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
    time::Duration,
};
use thiserror::Error;

const NAMESPACE: &[u8] = b"handshake_rollout";
const MAX_MESSAGE_SIZE: u32 = 1_024;
const SYNCHRONY_BOUND: Duration = Duration::from_secs(5);
const MAX_HANDSHAKE_AGE: Duration = Duration::from_secs(10);

/// Declares a fixed-size byte string that the cryptography traits accept as a key or signature.
macro_rules! byte_string {
    ($(#[$doc:meta])* $name:ident, $size:expr) => {
        $(#[$doc])*
        #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        struct $name(FixedBytes<$size>);

        impl Write for $name {
            fn write(&self, buf: &mut impl BufMut) {
                self.0.write(buf);
            }
        }

        impl Read for $name {
            type Cfg = ();

            fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
                Ok(Self(FixedBytes::read(buf)?))
            }
        }

        impl FixedSize for $name {
            const SIZE: usize = $size;
        }

        impl AsRef<[u8]> for $name {
            fn as_ref(&self) -> &[u8] {
                self.0.as_ref()
            }
        }

        impl Deref for $name {
            type Target = [u8];

            fn deref(&self) -> &[u8] {
                &self.0
            }
        }

        impl Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                Display::fmt(&self.0, f)
            }
        }

        impl Span for $name {}

        impl Array for $name {}
    };
}

byte_string!(
    /// ML-DSA-65 public key.
    MlDsaPublicKey,
    1952
);

byte_string!(
    /// ML-DSA-65 signature.
    MlDsaSignature,
    3309
);

impl Verifier for MlDsaPublicKey {
    type Signature = MlDsaSignature;

    fn verify(&self, namespace: &[u8], msg: &[u8], sig: &MlDsaSignature) -> bool {
        UnparsedPublicKey::new(&ML_DSA_65, self.as_ref())
            .verify(&union_unique(namespace, msg), sig.as_ref())
            .is_ok()
    }
}

impl PublicKey for MlDsaPublicKey {}

impl Signature for MlDsaSignature {}

/// ML-DSA-65 signing key from aws-lc. Signatures are randomized by aws-lc.
#[derive(Clone)]
struct MlDsaPrivateKey(Arc<PqdsaKeyPair>);

impl Random for MlDsaPrivateKey {
    fn random(mut rng: impl CryptoRng) -> Self {
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed);
        let pair = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &seed)
            .expect("a 32 byte seed should produce a key");
        Self(Arc::new(pair))
    }
}

impl Signer for MlDsaPrivateKey {
    type Signature = MlDsaSignature;
    type PublicKey = MlDsaPublicKey;

    fn public_key(&self) -> MlDsaPublicKey {
        let bytes = self.0.public_key().as_ref();
        MlDsaPublicKey(FixedBytes::new(
            bytes.try_into().expect("public key should be 1952 bytes"),
        ))
    }

    fn sign(&self, namespace: &[u8], msg: &[u8]) -> MlDsaSignature {
        let mut signature = [0u8; MlDsaSignature::SIZE];
        self.0
            .sign(&union_unique(namespace, msg), &mut signature)
            .expect("signing should succeed");
        MlDsaSignature(FixedBytes::new(signature))
    }
}

/// ML-KEM-768 from aws-lc as a SAKE key exchange.
///
/// aws-lc draws the key and the encapsulation randomness from its own generator, so the supplied
/// generators go unused.
#[derive(Clone, Copy, Debug)]
struct MlKem768;

/// ML-KEM-768 decapsulation key. aws-lc cleanses it when it is freed.
struct MlKemDecapsulationKey(AwsDecapsulationKey);

impl Kem for MlKem768 {
    type DecapsulationKey = MlKemDecapsulationKey;
    type EncapsulationKey = FixedBytes<1184>;
    type Ciphertext = FixedBytes<1088>;
    type SharedSecret = [u8; 32];

    fn generate(_: impl CryptoRng) -> (MlKemDecapsulationKey, FixedBytes<1184>) {
        let dk = AwsDecapsulationKey::generate(&ML_KEM_768).expect("keygen should succeed");
        let ek = dk
            .encapsulation_key()
            .and_then(|ek| ek.key_bytes())
            .expect("encapsulation key should export");
        let ek = FixedBytes::new(
            ek.as_ref()
                .try_into()
                .expect("encapsulation key should be 1184 bytes"),
        );
        (MlKemDecapsulationKey(dk), ek)
    }

    fn encapsulate(
        _: impl CryptoRng,
        ek: &FixedBytes<1184>,
    ) -> Option<(FixedBytes<1088>, Secret<[u8; 32]>)> {
        let ek = AwsEncapsulationKey::new(&ML_KEM_768, ek.as_ref()).ok()?;
        let (ct, shared) = ek.encapsulate().ok()?;
        Some((
            FixedBytes::new(ct.as_ref().try_into().ok()?),
            Secret::new(shared.as_ref().try_into().ok()?),
        ))
    }

    fn decapsulate(dk: MlKemDecapsulationKey, ct: &FixedBytes<1088>) -> Option<Secret<[u8; 32]>> {
        let shared = dk.0.decapsulate(AwsCiphertext::from(ct.as_ref())).ok()?;
        Some(Secret::new(shared.as_ref().try_into().ok()?))
    }
}

byte_string!(
    /// Name of a peer on the network. The bytes say nothing about how the peer authenticates.
    Name,
    32
);

impl Name {
    /// Returns the name of a peer that has only an ML-DSA key.
    fn of(key: &MlDsaPublicKey) -> Self {
        let digest = Sha256::hash(&[b"ML_DSA_65_NAME", key.as_ref()]);
        Self(FixedBytes::new(
            digest
                .as_ref()
                .try_into()
                .expect("digest should be 32 bytes"),
        ))
    }
}

impl From<ed25519::PublicKey> for Name {
    fn from(key: ed25519::PublicKey) -> Self {
        Self(FixedBytes::new(
            key.as_ref().try_into().expect("key should be 32 bytes"),
        ))
    }
}

/// Handshake a peer set assigns to one peer. Every suite carries the key the peer must hold.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Suite {
    /// The peer authenticates with this Ed25519 key. X25519 with SAKE V0 and CUPS V0.
    Legacy(ed25519::PublicKey),
    /// The peer authenticates with this Ed25519 key. X25519 with SAKE V1 and CUPS V1.
    Current(ed25519::PublicKey),
    /// The peer authenticates with this ML-DSA-65 key. ML-KEM-768 with SAKE V1 and CUPS V1.
    PostQuantum(Arc<MlDsaPublicKey>),
}

impl Suite {
    fn post_quantum(key: MlDsaPublicKey) -> Self {
        Self::PostQuantum(Arc::new(key))
    }

    const fn sake(&self) -> sake::Version {
        match self {
            Self::Legacy(_) => sake::Version::V0,
            Self::Current(_) | Self::PostQuantum(_) => sake::Version::V1,
        }
    }

    /// Returns the size of the first SAKE message under this suite.
    const fn syn_size(&self) -> u32 {
        let size = match self {
            Self::Legacy(_) | Self::Current(_) => Syn::<ed25519::Signature, sake::X25519>::SIZE,
            Self::PostQuantum(_) => Syn::<MlDsaSignature, MlKem768>::SIZE,
        };
        size as u32
    }

    const fn cups(&self) -> cups::Version {
        match self {
            Self::Legacy(_) => cups::Version::V0,
            Self::Current(_) | Self::PostQuantum(_) => cups::Version::V1,
        }
    }
}

/// Completed handshakes of upgrader `U` as (local name, peer name, suite).
type Used<U = Rollout> = Arc<
    Mutex<
        Vec<(
            <U as Upgrader>::PublicKey,
            <U as Upgrader>::PublicKey,
            <U as Upgrader>::Suite,
        )>,
    >,
>;

/// Connections of upgrader `U` that closed, as (local name, peer name, suite, number of
/// handshakes completed before the close).
type Closed<U = Rollout> = Arc<
    Mutex<
        Vec<(
            <U as Upgrader>::PublicKey,
            <U as Upgrader>::PublicKey,
            <U as Upgrader>::Suite,
            usize,
        )>,
    >,
>;

/// Sending half of a connection of upgrader `U` that records when it is dropped.
struct Watched<U: Upgrader, T>
where
    U::PublicKey: Clone,
    U::Suite: Clone,
{
    inner: T,
    connection: (U::PublicKey, U::PublicKey, U::Suite),
    used: Used<U>,
    closed: Closed<U>,
}

impl<U: Upgrader, T> Drop for Watched<U, T>
where
    U::PublicKey: Clone,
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
    U::PublicKey: Clone + Send + Sync + 'static,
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

/// Upgrader that records the suite of each connection `inner` completes, and when each
/// connection closes.
#[derive(Clone)]
struct Recorded<U: Upgrader> {
    inner: U,
    used: Used<U>,
    closed: Closed<U>,
}

impl<U: Upgrader> Recorded<U>
where
    U::PublicKey: Clone,
    U::Suite: Clone,
{
    /// Records the completed handshake of a connection and watches its sending half.
    fn watch<T>(
        &self,
        connection: (U::PublicKey, U::PublicKey, U::Suite),
        inner: T,
    ) -> Watched<U, T> {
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
    U::PublicKey: Clone + Send + Sync + 'static,
    U::Suite: Clone + Send + Sync + 'static,
{
    const MAX_SIZE: u32 = U::MAX_SIZE;

    type PublicKey = U::PublicKey;
    type Suite = U::Suite;
    type Error = U::Error;
    type Sender<I: Stream, O: Sink> = Watched<U, U::Sender<I, O>>;
    type Receiver<I: Stream, O: Sink> = U::Receiver<I, O>;

    fn public_key(&self) -> U::PublicKey {
        self.inner.public_key()
    }

    async fn dial<C, I, O>(
        self,
        context: C,
        namespace: &[u8],
        max_message_size: u32,
        peer: U::PublicKey,
        suite: U::Suite,
        stream: I,
        sink: O,
    ) -> Result<(Self::Sender<I, O>, Self::Receiver<I, O>), U::Error>
    where
        C: Clock + CryptoRng,
        I: Stream,
        O: Sink,
    {
        let local = self.inner.public_key();
        let (sender, receiver) = self
            .inner
            .clone()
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
        Ok((self.watch((local, peer, suite), sender), receiver))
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
            U::PublicKey,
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
        B: FnOnce(U::PublicKey) -> F + Send,
        F: Future<Output = Option<NonEmptyVec<U::Suite>>> + Send,
    {
        let local = self.inner.public_key();
        let (peer, suite, sender, receiver) = self
            .inner
            .clone()
            .listen(context, namespace, max_message_size, bouncer, stream, sink)
            .await?;
        let sender = self.watch((local, peer.clone(), suite.clone()), sender);
        Ok((peer, suite, sender, receiver))
    }
}

#[derive(Debug, Error)]
enum Error {
    #[error("no key for the registered suite")]
    MissingKey,
    #[error("peer rejected: {0}")]
    Rejected(Name),
    #[error("handshake matches no registered suite")]
    Unrecognized,
    #[error(transparent)]
    Frame(#[from] FrameError),
    #[error("unable to decode: {0}")]
    Decode(CodecError),
    #[error("handshake error: {0}")]
    Handshake(HandshakeError),
}

impl From<CodecError> for Error {
    fn from(value: CodecError) -> Self {
        Self::Decode(value)
    }
}

impl From<HandshakeError> for Error {
    fn from(value: HandshakeError) -> Self {
        Self::Handshake(value)
    }
}

/// Sends a handshake message bounded by its fixed encoded size.
async fn send<M: Encode + FixedSize>(sink: &mut impl Sink, message: M) -> Result<(), Error> {
    let max = u32::try_from(M::SIZE).expect("handshake frame should fit in u32");
    Ok(send_frame(sink, message.encode(), max).await?)
}

/// Receives and decodes a handshake message bounded by its fixed encoded size.
async fn recv<M: DecodeExt<()> + FixedSize>(stream: &mut impl Stream) -> Result<M, Error> {
    let max = u32::try_from(M::SIZE).expect("handshake frame should fit in u32");
    Ok(M::decode(recv_frame(stream, max).await?)?)
}

/// Runs the dialer's side of SAKE after the name frame.
async fn sake_dial<S: Signer, K: Kem>(
    rng: impl CryptoRng,
    sake: Context<S, S::PublicKey, K>,
    stream: &mut impl Stream,
    sink: &mut impl Sink,
) -> Result<Transcript, Error> {
    let (state, syn) = dial_start(rng, sake);
    send(sink, syn).await?;
    let syn_ack = recv::<SynAck<S::Signature, K>>(stream).await?;
    let (ack, transcript) = dial_end(state, syn_ack)?;
    send(sink, ack).await?;
    Ok(transcript)
}

/// Starts the listener's side of SAKE if `syn` is a Syn of this suite that verifies under its
/// keys. Returns the listener state and the encoded SynAck, or `None` if the dialer used another
/// suite.
fn sake_accept<S: Signer, K: Kem>(
    rng: impl CryptoRng,
    sake: Context<S, S::PublicKey, K>,
    syn: &IoBuf,
) -> Option<(ListenState, IoBufs)> {
    if syn.len() != Syn::<S::Signature, K>::SIZE {
        return None;
    }
    let syn = Syn::<S::Signature, K>::decode(IoBufs::from(syn.clone())).ok()?;
    let (state, syn_ack) = listen_start(rng, sake, syn).ok()?;
    Some((state, syn_ack.encode().into()))
}

/// Handshake that already ran. It hands [Cups] the transcript, so the stream is framed under the
/// CUPS version of the suite the handshake used.
#[derive(Clone)]
struct Agreed {
    name: Name,
    /// The peer and the transcript, taken by the one dial or listen that follows.
    outcome: Arc<Mutex<Option<(Name, Transcript)>>>,
}

impl Agreed {
    fn take(&self) -> (Name, Transcript) {
        self.outcome
            .lock()
            .take()
            .expect("handshake should be used once")
    }
}

impl Handshake for Agreed {
    type PublicKey = Name;
    type Suite = ();
    type Error = Error;

    fn public_key(&self) -> Name {
        self.name.clone()
    }

    async fn dial<E, I, O>(
        self,
        _: E,
        _: &[u8],
        _: Name,
        (): (),
        _: &mut I,
        _: &mut O,
    ) -> Result<Transcript, Error>
    where
        E: Clock + CryptoRng,
        I: Stream,
        O: Sink,
    {
        Ok(self.take().1)
    }

    async fn listen<E, I, O, B, F, T>(
        self,
        _: E,
        _: &[u8],
        bouncer: B,
        _: &mut I,
        _: &mut O,
    ) -> Result<(Name, (), T, Transcript), Error>
    where
        E: Clock + CryptoRng,
        I: Stream,
        O: Sink,
        B: FnOnce(Name) -> F + Send,
        F: Future<Output = Option<NonEmptyVec<((), T)>>> + Send,
        T: Send,
    {
        let (peer, transcript) = self.take();
        let Some(accepted) = bouncer(peer.clone()).await else {
            return Err(Error::Rejected(peer));
        };
        let ((), value) = accepted.into_vec().swap_remove(0);
        Ok((peer, (), value, transcript))
    }
}

/// Upgrader that dials each peer under the [Suite] registered for it and accepts a peer under any
/// of the suites registered for it.
#[derive(Clone)]
struct Rollout {
    name: Name,
    /// `None` for a peer that never had an Ed25519 key.
    ed25519: Option<ed25519::PrivateKey>,
    key: Option<MlDsaPrivateKey>,
}

impl Rollout {
    /// Returns the SAKE context for a handshake that starts now.
    fn context<S, P, K: Kem>(
        clock: &impl Clock,
        namespace: &[u8],
        signer: S,
        peer: P,
        _: K,
        version: sake::Version,
    ) -> Context<S, P, K> {
        let now = clock.current().epoch().as_millis_u64();
        let ok_timestamps = now.saturating_sub(MAX_HANDSHAKE_AGE.as_millis_u64())
            ..now.saturating_add(SYNCHRONY_BOUND.as_millis_u64());
        Context::new(namespace, now, ok_timestamps, signer, peer, version)
    }

    /// Returns the namespace of an ML-DSA handshake between the named dialer and listener.
    ///
    /// SAKE commits the two ML-DSA keys. The namespace adds the two names, so a session also
    /// belongs to one pair of names when two names register the same key.
    fn named(namespace: &[u8], dialer: &Name, listener: &Name) -> Vec<u8> {
        let mut namespace = union_unique(namespace, b"_ML_DSA_65_ML_KEM_768");
        namespace.extend_from_slice(dialer);
        namespace.extend_from_slice(listener);
        namespace
    }

    /// Returns the upgrader that frames the stream of a finished handshake with `peer`.
    fn cups(
        &self,
        suite: &Suite,
        peer: Name,
        transcript: Transcript,
    ) -> Cups<Agreed, ChaCha20Poly1305> {
        let agreed = Agreed {
            name: self.name.clone(),
            outcome: Arc::new(Mutex::new(Some((peer, transcript)))),
        };
        Cups::new(agreed, suite.cups())
    }
}

impl Upgrader for Rollout {
    const MAX_SIZE: u32 = <Cups<Agreed, ChaCha20Poly1305> as Upgrader>::MAX_SIZE;

    type PublicKey = Name;
    type Suite = Suite;
    type Error = Error;
    type Sender<I: Stream, O: Sink> = cups::Sender<ChaCha20Poly1305, O>;
    type Receiver<I: Stream, O: Sink> = cups::Receiver<ChaCha20Poly1305, I>;

    fn public_key(&self) -> Name {
        self.name.clone()
    }

    async fn dial<C, I, O>(
        self,
        mut context: C,
        namespace: &[u8],
        max_message_size: u32,
        peer: Name,
        suite: Suite,
        mut stream: I,
        mut sink: O,
    ) -> Result<(Self::Sender<I, O>, Self::Receiver<I, O>), Error>
    where
        C: Clock + CryptoRng,
        I: Stream,
        O: Sink,
    {
        // Send the local name in the frame where the stock handshake sends its key.
        send(&mut sink, self.name.clone()).await?;

        // Run SAKE with the key the suite carries.
        let version = suite.sake();
        let transcript = match &suite {
            Suite::Legacy(key) | Suite::Current(key) => {
                let signer = self.ed25519.clone().ok_or(Error::MissingKey)?;
                let key = key.clone();
                let sake = Self::context(&context, namespace, signer, key, sake::X25519, version);
                sake_dial(&mut context, sake, &mut stream, &mut sink).await?
            }
            Suite::PostQuantum(key) => {
                let signer = self.key.clone().ok_or(Error::MissingKey)?;
                let key = MlDsaPublicKey::clone(key);
                let named = Self::named(namespace, &self.name, &peer);
                let sake = Self::context(&context, &named, signer, key, MlKem768, version);
                sake_dial(&mut context, sake, &mut stream, &mut sink).await?
            }
        };

        // Frame the stream under the CUPS version of the suite.
        let connection = self
            .cups(&suite, peer.clone(), transcript)
            .dial(
                context,
                namespace,
                max_message_size,
                peer,
                cups::Suite {
                    handshake: (),
                    version: None,
                },
                stream,
                sink,
            )
            .await?;
        Ok(connection)
    }

    async fn listen<C, I, O, B, F>(
        self,
        mut context: C,
        namespace: &[u8],
        max_message_size: u32,
        bouncer: B,
        mut stream: I,
        mut sink: O,
    ) -> Result<(Name, Suite, Self::Sender<I, O>, Self::Receiver<I, O>), Error>
    where
        C: Clock + CryptoRng,
        I: Stream,
        O: Sink,
        B: FnOnce(Name) -> F + Send,
        F: Future<Output = Option<NonEmptyVec<Suite>>> + Send,
    {
        // Read the dialer's name and ask the bouncer which suites it is accepted under.
        let dialer = recv::<Name>(&mut stream).await?;
        let suites = bouncer(dialer.clone())
            .await
            .map_or_else(Vec::new, Vec::from);
        let Some(largest) = suites.iter().map(Suite::syn_size).max() else {
            return Err(Error::Rejected(dialer));
        };

        // The dialer used one of them without saying which. Read its Syn and start SAKE under
        // the first suite the Syn verifies under.
        let syn = recv_frame(&mut stream, largest).await?.coalesce();
        let mut started = None;
        for suite in suites {
            let version = suite.sake();
            let reply = match &suite {
                Suite::Legacy(key) | Suite::Current(key) => {
                    let Some(signer) = self.ed25519.clone() else {
                        continue;
                    };
                    let key = key.clone();
                    let sake =
                        Self::context(&context, namespace, signer, key, sake::X25519, version);
                    sake_accept(&mut context, sake, &syn)
                }
                Suite::PostQuantum(key) => {
                    let Some(signer) = self.key.clone() else {
                        continue;
                    };
                    let key = MlDsaPublicKey::clone(key);
                    let named = Self::named(namespace, &dialer, &self.name);
                    let sake = Self::context(&context, &named, signer, key, MlKem768, version);
                    sake_accept(&mut context, sake, &syn)
                }
            };
            if let Some(reply) = reply {
                started = Some((suite, reply));
                break;
            }
        }
        let (suite, (state, syn_ack)) = started.ok_or(Error::Unrecognized)?;

        // Finish SAKE under that suite.
        send_frame(&mut sink, syn_ack, u32::MAX).await?;
        let ack = recv::<Ack>(&mut stream).await?;
        let transcript = listen_end(state, ack)?;

        // Frame the stream under the CUPS version of the suite.
        let (peer, _, sender, receiver) = self
            .cups(&suite, dialer, transcript)
            .listen(
                context,
                namespace,
                max_message_size,
                |_| async {
                    Some(non_empty_vec![cups::Suite {
                        handshake: (),
                        version: None,
                    }])
                },
                stream,
                sink,
            )
            .await?;
        Ok((peer, suite, sender, receiver))
    }
}

/// Stock upgrader over Ed25519.
type Stock = SakeCups<ed25519::PrivateKey, ChaCha20Poly1305>;

/// Returns the stock upgrader of a peer named by its Ed25519 key, configured at the given
/// versions.
fn stock(signer: ed25519::PrivateKey, sake: sake::Version, cups: cups::Version) -> Stock {
    Cups::new(
        Sake {
            name: signer.public_key(),
            signer,
            kem: sake::X25519,
            synchrony_bound: SYNCHRONY_BOUND,
            max_handshake_age: MAX_HANDSHAKE_AGE,
            version: sake,
        },
        cups,
    )
}

/// Newest suite a peer supports.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Level {
    Legacy,
    Current,
    PostQuantum,
}

/// Handle that registers peer sets with one running peer.
enum Manager {
    /// Stock upgrader. It names peers by Ed25519 key and runs its configured versions.
    Stock(OracleOf<Stock>),
    Rollout(OracleOf<Rollout>),
}

/// Running network of one peer.
struct Node {
    manager: Manager,
    tasks: Vec<Handle<()>>,
}

/// Peer of the simulated network.
struct Peer {
    /// `None` for a peer that never had an Ed25519 key.
    ed25519: Option<ed25519::PrivateKey>,
    key: MlDsaPrivateKey,
    level: Level,
    port: u16,
    node: Option<Node>,
}

impl Peer {
    fn name(&self) -> Name {
        self.ed25519.as_ref().map_or_else(
            || Name::of(&self.key.public_key()),
            |ed25519| Name::from(ed25519.public_key()),
        )
    }

    const fn address(&self) -> Address {
        Address::Symmetric(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), self.port))
    }

    /// Returns the oldest suite this peer can run. Only an Ed25519 key reaches below
    /// [Level::PostQuantum].
    const fn floor(&self) -> Level {
        match self.ed25519 {
            Some(_) => Level::Legacy,
            None => Level::PostQuantum,
        }
    }

    /// Returns the suite this peer registers for `other`: the newest one both support, or `None`
    /// if they share none.
    fn suite(&self, other: &Self) -> Option<Suite> {
        let level = self.level.min(other.level);
        if level < self.floor().max(other.floor()) {
            return None;
        }
        let ed25519 = || Some(other.ed25519.as_ref()?.public_key());
        Some(match level {
            Level::Legacy => Suite::Legacy(ed25519()?),
            Level::Current => Suite::Current(ed25519()?),
            Level::PostQuantum => Suite::post_quantum(other.key.public_key()),
        })
    }
}

/// State shared by every peer of one test.
#[derive(Clone, Default)]
struct World {
    /// Stage that every peer currently broadcasts.
    stage: Arc<AtomicU8>,
    /// Deliveries as (stage, sender, recipient).
    delivered: Arc<Mutex<HashSet<(u8, Name, Name)>>>,
    used: Used,
    closed: Closed,
    /// Number of peer sets each peer tracks, if not the default.
    tracked: Option<NonZeroUsize>,
}

/// Returns the port a peer listens on after peer set `set`.
///
/// The deterministic network never frees a bound port, so a restarted peer needs a new one.
fn port(set: u64, index: usize) -> u16 {
    9_000 + 100 * u16::try_from(set).unwrap() + u16::try_from(index).unwrap()
}

/// Handle that registers peer sets with a network on upgrader `U`.
type OracleOf<U> = Oracle<<U as Upgrader>::PublicKey, <U as Upgrader>::Suite>;

/// Starts a `lookup` network on `upgrader` that broadcasts the current stage and records every
/// delivery.
fn launch<U>(
    context: deterministic::Context,
    world: &World,
    upgrader: U,
    port: u16,
) -> (OracleOf<U>, Vec<Handle<()>>)
where
    U: Upgrader,
    U::PublicKey: Array + Into<Name>,
    U::Suite: lookup::Suite,
{
    // Start the network.
    let name: Name = upgrader.public_key().into();
    let mut config = Config::local(
        upgrader,
        NAMESPACE,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
        NZUsize!(16),
        MAX_MESSAGE_SIZE,
        NZUsize!(1_000),
    );
    config.peer_connection_cooldown = Duration::from_millis(250);
    config.allowed_handshake_rate_per_ip = Quota::per_second(NZU32!(128));
    config.allowed_handshake_rate_per_subnet = Quota::per_second(NZU32!(256));
    config.dial_frequency = Duration::from_millis(200);
    if let Some(tracked) = world.tracked {
        config.tracked_peer_sets = tracked;
    }
    let (mut network, oracle) = Network::new(context.child("network"), config);
    let (mut sender, mut receiver) = network.register(0, Quota::per_second(NZU32!(100)));
    let network = network.start();

    // Broadcast the current stage until stopped.
    let stage = world.stage.clone();
    let broadcaster = context
        .child("broadcaster")
        .spawn(move |context| async move {
            loop {
                let message = vec![stage.load(Ordering::Relaxed)];
                let _ = sender.send(Recipients::All, message, true);
                context.sleep(Duration::from_millis(100)).await;
            }
        });

    // Record the stage and sender of every message received.
    let delivered = world.delivered.clone();
    let recorder = context.child("recorder").spawn(move |_| async move {
        while let Ok((from, message)) = receiver.recv().await {
            let stage = message.as_ref()[0];
            delivered.lock().insert((stage, from.into(), name.clone()));
        }
    });
    (oracle, vec![network, broadcaster, recorder])
}

/// Starts `peer` on the upgrader its level calls for.
fn start(context: &deterministic::Context, world: &World, peer: &mut Peer, set: u64, index: usize) {
    let context = context
        .child("peer")
        .with_attribute("index", index)
        .with_attribute("set", set);
    let node = if peer.level == Level::Legacy {
        let signer = peer
            .ed25519
            .clone()
            .expect("stock peer needs an Ed25519 key");
        let (oracle, tasks) = launch(
            context,
            world,
            stock(signer, sake::Version::V0, cups::Version::V0),
            peer.port,
        );
        Node {
            manager: Manager::Stock(oracle),
            tasks,
        }
    } else {
        let upgrader = Recorded {
            inner: Rollout {
                name: peer.name(),
                ed25519: peer.ed25519.clone(),
                key: Some(peer.key.clone()),
            },
            used: world.used.clone(),
            closed: world.closed.clone(),
        };
        let (oracle, tasks) = launch(context, world, upgrader, peer.port);
        Node {
            manager: Manager::Rollout(oracle),
            tasks,
        }
    };
    peer.node = Some(node);
}

/// Registers peer set `set` with the peer at `index`. It registers the peers it shares a suite
/// with: an address alone on the stock upgrader, an address and a suite on [Rollout].
fn register(peers: &mut [Peer], index: usize, set: u64) {
    let reachable: Vec<_> = peers
        .iter()
        .filter_map(|other| Some((other, peers[index].suite(other)?)))
        .map(|(other, suite)| {
            let ed25519 = other.ed25519.as_ref().map(|key| key.public_key());
            (other.name(), ed25519, other.address(), suite)
        })
        .collect();
    let node = peers[index].node.as_mut().expect("peer should be running");
    match &mut node.manager {
        Manager::Stock(oracle) => {
            let peers: Vec<_> = reachable
                .into_iter()
                .map(|(_, ed25519, address, _)| {
                    (ed25519.expect("stock peers reach Ed25519 keys"), address)
                })
                .collect();
            let _ = oracle.track(set, Map::try_from(peers).unwrap());
        }
        Manager::Rollout(oracle) => {
            let peers: Vec<_> = reachable
                .into_iter()
                .map(|(name, _, address, suite)| (name, (address, suite)))
                .collect();
            let _ = oracle.track_suites(set, Map::try_from(peers).unwrap());
        }
    }
}

/// Registers peer set `set` with every peer.
fn track(peers: &mut [Peer], set: u64) {
    for index in 0..peers.len() {
        register(peers, index, set);
    }
}

/// Restarts the given peers at new levels, then registers peer set `set` with every peer.
fn upgrade(
    context: &deterministic::Context,
    world: &World,
    peers: &mut [Peer],
    set: u64,
    changes: &[(usize, Level)],
) {
    for &(index, level) in changes {
        let peer = &mut peers[index];
        let node = peer.node.take().expect("peer should be running");
        for task in node.tasks {
            task.abort();
        }
        peer.level = level;
        peer.port = port(set, index);
        start(context, world, peer, set, index);
    }
    track(peers, set);
}

/// Starts broadcasting `stage` and waits until every peer has received it from every peer it
/// shares a suite with. Then checks that peers that share no suite exchanged nothing.
async fn settle(context: &deterministic::Context, world: &World, peers: &[Peer], stage: u8) {
    world.stage.store(stage, Ordering::Relaxed);
    let mut expected = Vec::new();
    let mut unexpected = Vec::new();
    for from in peers {
        for to in peers {
            let delivery = (stage, from.name(), to.name());
            if from.name() == to.name() {
                continue;
            }
            if from.suite(to).is_some() {
                expected.push(delivery);
            } else {
                unexpected.push(delivery);
            }
        }
    }
    loop {
        let complete = {
            let delivered = world.delivered.lock();
            expected.iter().all(|delivery| delivered.contains(delivery))
        };
        if complete {
            break;
        }
        context.sleep(Duration::from_millis(100)).await;
    }
    let delivered = world.delivered.lock();
    assert!(
        !unexpected
            .iter()
            .any(|delivery| delivered.contains(delivery))
    );
}

/// Checks every handshake completed from log position `since` against the suite the current
/// levels call for, and that each peer in `started` completed one with every peer it shares a
/// suite with.
fn check(world: &World, peers: &[Peer], since: usize, started: &[usize]) {
    let used = world.used.lock();
    for (a_index, a) in peers.iter().enumerate() {
        // The stock upgrader records nothing.
        if a.level == Level::Legacy {
            continue;
        }
        for (b_index, b) in peers.iter().enumerate() {
            if a_index == b_index {
                continue;
            }
            let (a_name, b_name) = (a.name(), b.name());
            let fresh: Vec<_> = used[since..]
                .iter()
                .filter(|(local, peer, _)| *local == a_name && *peer == b_name)
                .map(|(_, _, suite)| suite)
                .collect();
            let Some(expected) = a.suite(b) else {
                assert!(
                    fresh.is_empty(),
                    "peer {a_index} should not connect to peer {b_index}"
                );
                continue;
            };
            if started.contains(&a_index) || started.contains(&b_index) {
                assert!(
                    !fresh.is_empty(),
                    "peer {a_index} should have connected to peer {b_index}"
                );
            }
            assert!(
                fresh.into_iter().all(|suite| *suite == expected),
                "peer {a_index} used the wrong suite with peer {b_index}"
            );
        }
    }
}

/// Checks a staged rollout on a running network. Every peer starts on the stock Ed25519 upgrader
/// at V0. Most move to V1, some then register ML-DSA keys, and a peer that never had an Ed25519
/// key joins. After each stage every pair that shares a suite exchanges messages on the newest
/// one both support.
#[test]
fn staged_rollout_keeps_peers_connected() {
    deterministic::Runner::timed(Duration::from_secs(120)).start(|context| async move {
        // Start every peer on the stock upgrader at SAKE V0 and CUPS V0.
        let world = World::default();
        let mut peers: Vec<Peer> = (0..7)
            .map(|index| Peer {
                ed25519: Some(ed25519::PrivateKey::from_seed(index as u64)),
                key: MlDsaPrivateKey::from_seed(index as u64),
                level: Level::Legacy,
                port: port(0, index),
                node: None,
            })
            .collect();
        for (index, peer) in peers.iter_mut().enumerate() {
            start(&context, &world, peer, 0, index);
        }
        track(&mut peers, 0);
        settle(&context, &world, &peers, 0).await;

        // Move peers 2 through 6 to V1. Peers 0 and 1 keep running the stock upgrader.
        let since = world.used.lock().len();
        let changes = [2, 3, 4, 5, 6].map(|index| (index, Level::Current));
        upgrade(&context, &world, &mut peers, 1, &changes);
        settle(&context, &world, &peers, 1).await;
        check(&world, &peers, since, &[2, 3, 4, 5, 6]);

        // Peers 4 through 6 register ML-DSA keys and keep their names.
        let since = world.used.lock().len();
        let changes = [4, 5, 6].map(|index| (index, Level::PostQuantum));
        upgrade(&context, &world, &mut peers, 2, &changes);
        settle(&context, &world, &peers, 2).await;
        check(&world, &peers, since, &[4, 5, 6]);

        // Peer 7 joins with an ML-DSA key and no Ed25519 key. Its name is the first that does
        // not even decode as an Ed25519 key. It reaches the peers that registered ML-DSA keys
        // and no others.
        let since = world.used.lock().len();
        let key = (7..)
            .map(MlDsaPrivateKey::from_seed)
            .find(|key| {
                let name = Name::of(&key.public_key());
                ed25519::PublicKey::decode(name.encode()).is_err()
            })
            .unwrap();
        peers.push(Peer {
            ed25519: None,
            key,
            level: Level::PostQuantum,
            port: port(3, 7),
            node: None,
        });
        start(&context, &world, &mut peers[7], 3, 7);
        track(&mut peers, 3);
        settle(&context, &world, &peers, 3).await;
        check(&world, &peers, since, &[7]);

        // Peer 3 registers an ML-DSA key and now reaches peer 7.
        let since = world.used.lock().len();
        upgrade(&context, &world, &mut peers, 4, &[(3, Level::PostQuantum)]);
        settle(&context, &world, &peers, 4).await;
        check(&world, &peers, since, &[3]);

        // Spot check the final mix by the last handshake each pair completed.
        let used = world.used.lock();
        let last = |a: usize, b: usize| {
            let (a, b) = (peers[a].name(), peers[b].name());
            used.iter()
                .rev()
                .find(|(local, peer, _)| *local == a && *peer == b)
                .map(|(_, _, suite)| suite.clone())
        };
        let post_quantum = |index: usize| Some(Suite::post_quantum(peers[index].key.public_key()));
        let ed25519 = |index: usize| peers[index].ed25519.as_ref().unwrap().public_key();
        assert!(last(2, 0) == Some(Suite::Legacy(ed25519(0))));
        assert!(last(2, 3) == Some(Suite::Current(ed25519(3))));
        assert!(last(4, 1) == Some(Suite::Legacy(ed25519(1))));
        assert!(last(4, 2) == Some(Suite::Current(ed25519(2))));
        assert!(last(4, 5) == post_quantum(5));
        assert!(last(3, 4) == post_quantum(4));
        assert!(last(7, 4) == post_quantum(4));
        assert!(last(3, 7) == post_quantum(7));
        assert!(last(7, 2).is_none());
        assert!(last(2, 7).is_none());
    });
}

/// Checks that `count` connections closed, and that each closed only after both of its peers
/// completed a handshake with the other under another suite.
fn replaced<K: PartialEq, S: PartialEq>(
    used: &Mutex<Vec<(K, K, S)>>,
    closed: &Mutex<Vec<(K, K, S, usize)>>,
    count: usize,
) {
    let used = used.lock();
    let closed = closed.lock();
    assert_eq!(closed.len(), count);
    for (local, peer, suite, completed) in closed.iter() {
        for (from, to) in [(local, peer), (peer, local)] {
            let replacement = used
                .iter()
                .position(|(l, p, s)| l == from && p == to && s != suite)
                .expect("connection closed without a replacement");
            assert!(replacement < *completed);
        }
    }
}

/// Checks two running peers that register a new suite at different times. The peer that is ahead
/// keeps the connection made under the old suite. Once both register the new suite they connect
/// under it before either closes the old connection, and evicting the peer set that registered
/// the old suite then changes nothing.
#[test]
fn peers_change_suite_without_losing_each_other() {
    deterministic::Runner::timed(Duration::from_secs(120)).start(|context| async move {
        // Start two peers that each track two peer sets.
        let world = World {
            tracked: Some(NZUsize!(2)),
            ..Default::default()
        };
        let mut peers: Vec<Peer> = (0..2)
            .map(|index| Peer {
                ed25519: Some(ed25519::PrivateKey::from_seed(index as u64)),
                key: MlDsaPrivateKey::from_seed(index as u64),
                level: Level::Current,
                port: port(0, index),
                node: None,
            })
            .collect();
        for (index, peer) in peers.iter_mut().enumerate() {
            start(&context, &world, peer, 0, index);
        }
        let current = |from: usize, to: usize| {
            let key = peers[to].ed25519.as_ref().unwrap().public_key();
            (peers[from].name(), peers[to].name(), Suite::Current(key))
        };
        let current = [current(0, 1), current(1, 0)];

        // Both register the Ed25519 suite. Peer 0 alone goes on to register ML-DSA keys, so it
        // dials under a suite peer 1 does not know. Peer 1 refuses, and the connection made
        // under the old suite stays.
        track(&mut peers, 0);
        for peer in peers.iter_mut() {
            peer.level = Level::PostQuantum;
        }
        register(&mut peers, 0, 1);
        settle(&context, &world, &peers, 0).await;
        context.sleep(Duration::from_secs(5)).await;
        assert!(
            world
                .used
                .lock()
                .iter()
                .all(|entry| current.contains(entry))
        );
        assert!(world.closed.lock().is_empty());

        // Peer 1 catches up. The peers connect under ML-DSA, and each closes the old connection
        // only afterwards.
        let since = world.used.lock().len();
        register(&mut peers, 1, 1);
        let post_quantum = |from: usize, to: usize| {
            let entry = (
                peers[from].name(),
                peers[to].name(),
                Suite::post_quantum(peers[to].key.public_key()),
            );
            world.used.lock()[since..].contains(&entry)
        };
        while !(post_quantum(0, 1) && post_quantum(1, 0) && world.closed.lock().len() == 2) {
            context.sleep(Duration::from_millis(100)).await;
        }
        replaced(&world.used, &world.closed, 2);
        settle(&context, &world, &peers, 1).await;

        // The next peer set evicts the one that registered the old suite. No connection opens
        // or closes.
        let handshakes = world.used.lock().len();
        track(&mut peers, 2);
        settle(&context, &world, &peers, 2).await;
        context.sleep(Duration::from_secs(5)).await;
        assert_eq!(world.used.lock().len(), handshakes);
        assert_eq!(world.closed.lock().len(), 2);
        check(&world, &peers, since, &[]);
    });
}

/// Starts broadcasting `stage` and waits until each of `names` has received it from every other.
async fn exchange(context: &deterministic::Context, world: &World, names: &[Name], stage: u8) {
    world.stage.store(stage, Ordering::Relaxed);
    loop {
        let complete = {
            let delivered = world.delivered.lock();
            names.iter().all(|from| {
                names
                    .iter()
                    .all(|to| from == to || delivered.contains(&(stage, from.clone(), to.clone())))
            })
        };
        if complete {
            return;
        }
        context.sleep(Duration::from_millis(100)).await;
    }
}

/// Checks that stock upgraders move part of a running network from V0 to V1. Peers 1 and 2
/// register the new versions for each other while peer 0 keeps registering addresses alone.
/// Peers 1 and 2 connect at V1 before either closes the connection made at V0, no connection
/// with peer 0 changes, and evicting the peer set that registered V0 then changes nothing.
#[test]
fn stock_peers_move_to_new_versions() {
    deterministic::Runner::timed(Duration::from_secs(120)).start(|context| async move {
        // Start three stock peers configured at V0 that each track two peer sets.
        let world = World {
            tracked: Some(NZUsize!(2)),
            ..Default::default()
        };
        let used = Used::<Stock>::default();
        let closed = Closed::<Stock>::default();
        let keys = [0, 1, 2].map(|seed| ed25519::PrivateKey::from_seed(seed).public_key());
        let names = keys.clone().map(Name::from);
        let mut nodes = Vec::new();
        for index in 0..keys.len() {
            let upgrader = Recorded {
                inner: stock(
                    ed25519::PrivateKey::from_seed(index as u64),
                    sake::Version::V0,
                    cups::Version::V0,
                ),
                used: used.clone(),
                closed: closed.clone(),
            };
            let context = context.child("peer").with_attribute("index", index);
            nodes.push(launch(context, &world, upgrader, port(0, index)));
        }
        let address = |index: usize| {
            Address::Symmetric(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                port(0, index),
            ))
        };
        let addresses: Vec<_> = (0..keys.len())
            .map(|index| (keys[index].clone(), address(index)))
            .collect();

        // Every peer registers addresses alone. Each peer then holds the key it is named by and
        // runs the configured versions.
        for (oracle, _) in nodes.iter_mut() {
            let _ = oracle.track(0, Map::try_from(addresses.clone()).unwrap());
        }
        exchange(&context, &world, &names, 0).await;

        // Peers 1 and 2 register V1 for each other. They connect at V1, and each closes the
        // connection made at V0 only afterwards.
        let since = used.lock().len();
        let v1 = |index: usize| cups::Suite {
            handshake: sake::Suite {
                key: keys[index].clone(),
                version: Some(sake::Version::V1),
            },
            version: Some(cups::Version::V1),
        };
        let upgraded: Vec<_> = (0..keys.len())
            .map(|index| {
                let suite = if index == 0 {
                    SakeCupsSuite::self_named(keys[0].clone())
                } else {
                    v1(index)
                };
                (keys[index].clone(), (address(index), suite))
            })
            .collect();
        let mut register = |set: u64| {
            for (index, (oracle, _)) in nodes.iter_mut().enumerate() {
                let _ = if index == 0 {
                    oracle.track(set, Map::try_from(addresses.clone()).unwrap())
                } else {
                    oracle.track_suites(set, Map::try_from(upgraded.clone()).unwrap())
                };
            }
        };
        register(1);
        let reconnected = |from: usize, to: usize| {
            let entry = (keys[from].clone(), keys[to].clone(), v1(to));
            used.lock()[since..].contains(&entry)
        };
        while !(reconnected(1, 2) && reconnected(2, 1) && closed.lock().len() == 2) {
            context.sleep(Duration::from_millis(100)).await;
        }
        replaced(&used, &closed, 2);
        exchange(&context, &world, &names, 1).await;

        // The next peer set evicts the first. No connection opens or closes, so no connection
        // with peer 0 ever changed.
        let handshakes = used.lock().len();
        register(2);
        exchange(&context, &world, &names, 2).await;
        context.sleep(Duration::from_secs(5)).await;
        assert_eq!(used.lock().len(), handshakes);
        assert_eq!(closed.lock().len(), 2);
        assert!(used.lock()[since..].iter().all(|(local, peer, suite)| {
            *suite == v1(keys.iter().position(|key| key == peer).unwrap())
                && *local != keys[0]
                && *peer != keys[0]
        }));
    });
}

/// Stock upgrader over Ed25519 between peers named by plain bytes.
type Keyed = SakeCups<ed25519::PrivateKey, ChaCha20Poly1305, sake::X25519, Name>;

/// A running [Keyed] peer: the key it holds, its port, and its network.
type KeyedNode = (ed25519::PublicKey, u16, (OracleOf<Keyed>, Vec<Handle<()>>));

/// Checks that stock peers named by bytes that are not their keys connect under the keys a peer
/// set registers, and that a peer changes its key and keeps its name. While the peer set that
/// registered the old key is tracked, the holder of the old key connects under the name whenever
/// the holder of the new key is not connected. Once that set is evicted it is refused:
///
/// ```text
///   tracked sets     new key holder    old key holder
///   --------------   ---------------   -----------------------
///   set 0            -                 connected
///   set 0, set 1     connected         refused
///   set 0, set 1     stopped           connected
///   set 1, set 2     stopped           refused
/// ```
#[test]
fn stock_peer_changes_key_and_keeps_name() {
    deterministic::Runner::timed(Duration::from_secs(120)).start(|context| async move {
        // Name three peers by bytes unrelated to the keys they hold.
        let world = World {
            tracked: Some(NZUsize!(2)),
            ..Default::default()
        };
        let used = Used::<Keyed>::default();
        let closed = Closed::<Keyed>::default();
        let names = [100, 101, 102].map(|seed| {
            let label = ed25519::PrivateKey::from_seed(seed).public_key();
            Name::from(label)
        });
        let start = |index: usize, seed: u64, port: u16| {
            let signer = ed25519::PrivateKey::from_seed(seed);
            let key = signer.public_key();
            let upgrader: Recorded<Keyed> = Recorded {
                inner: Cups::new(
                    Sake {
                        name: names[index].clone(),
                        signer,
                        kem: sake::X25519,
                        synchrony_bound: SYNCHRONY_BOUND,
                        max_handshake_age: MAX_HANDSHAKE_AGE,
                        version: sake::Version::V1,
                    },
                    cups::Version::V1,
                ),
                used: used.clone(),
                closed: closed.clone(),
            };
            let context = context
                .child("peer")
                .with_attribute("index", index)
                .with_attribute("port", port);
            (key, port, launch(context, &world, upgrader, port))
        };
        let mut nodes: Vec<_> = (0..names.len())
            .map(|index| start(index, index as u64, port(0, index)))
            .collect();

        // Registers with every peer the address and the key of every peer.
        let register = |nodes: &mut Vec<KeyedNode>, set: u64| {
            let peers: Vec<_> = nodes
                .iter()
                .enumerate()
                .map(|(index, (key, port, _))| {
                    let address =
                        Address::Symmetric(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), *port));
                    (
                        names[index].clone(),
                        (address, SakeCupsSuite::self_named(key.clone())),
                    )
                })
                .collect();
            for (_, _, (oracle, _)) in nodes.iter_mut() {
                let _ = oracle.track_suites(set, Map::try_from(peers.clone()).unwrap());
            }
        };

        // Every peer connects under the registered keys.
        register(&mut nodes, 0);
        exchange(&context, &world, &names, 0).await;
        let old = nodes[2].0.clone();
        assert!(used.lock().contains(&(
            names[0].clone(),
            names[2].clone(),
            SakeCupsSuite::self_named(old.clone())
        )));

        // A second node takes the name with a new key, and every peer registers it. The node that
        // holds the old key keeps running and hears of no later peer set.
        let since = used.lock().len();
        let _stale = nodes.remove(2);
        nodes.push(start(2, 50, port(1, 2)));
        let new = nodes[2].0.clone();
        register(&mut nodes, 1);
        exchange(&context, &world, &names, 1).await;

        // The others reach the name under the new key.
        assert!(used.lock()[since..].contains(&(
            names[0].clone(),
            names[2].clone(),
            SakeCupsSuite::self_named(new)
        )));

        // Stop the holder of the new key. Set 0 is still tracked, so the holder of the old key
        // connects under the name again and its messages arrive as the name's.
        let since = used.lock().len();
        for task in nodes[2].2.1.drain(..) {
            task.abort();
        }
        exchange(&context, &world, &names, 2).await;
        let accepted_old = |since: usize| {
            used.lock()[since..].iter().any(|(local, peer, suite)| {
                *local != names[2] && *peer == names[2] && suite.handshake.key == old
            })
        };
        assert!(
            accepted_old(since),
            "old key must be accepted while its peer set is tracked"
        );

        // Evict set 0. The others close the connections made under the old key and refuse the
        // key from then on, so nothing sent at a later stage arrives as the name's.
        register(&mut nodes, 2);
        context.sleep(Duration::from_secs(1)).await;
        let since = used.lock().len();
        world.stage.store(3, Ordering::Relaxed);
        context.sleep(Duration::from_secs(5)).await;
        assert!(
            !accepted_old(since),
            "old key must be refused once its peer set is evicted"
        );
        assert!(
            !world
                .delivered
                .lock()
                .iter()
                .any(|(stage, from, _)| *stage == 3 && *from == names[2]),
            "holder of the old key must not be heard once its peer set is evicted"
        );
    });
}

/// Runs one handshake where `dialer` dials under its suite and `listener` accepts any claim under
/// its suites. Each side is given as its upgrader, its suite or suites, and the name of the other
/// side. Returns whether the dial succeeded and the suite the listener authenticated, if it did.
/// When both succeed, also checks the name the listener authenticated and that a message arrives
/// in each direction.
async fn handshake<D, L>(
    context: deterministic::Context,
    (dialer, dialer_suite, listener_name): (D, D::Suite, D::PublicKey),
    (listener, listener_suites, dialer_name): (L, Vec<L::Suite>, L::PublicKey),
) -> (bool, Option<L::Suite>)
where
    D: Upgrader,
    L: Upgrader,
    L::PublicKey: Debug + PartialEq + Send + 'static,
    L::Suite: Send + 'static,
{
    // Run both sides of the handshake.
    let (dialer_sink, listener_stream) = mocks::Channel::init();
    let (listener_sink, dialer_stream) = mocks::Channel::init();
    let listener = Timeout::new(listener, Duration::from_secs(2));
    let listening = context.child("listener").spawn(move |context| async move {
        listener
            .listen(
                context,
                NAMESPACE,
                MAX_MESSAGE_SIZE,
                |_| async move { NonEmptyVec::try_from(listener_suites).ok() },
                listener_stream,
                listener_sink,
            )
            .await
    });
    let dialed = Timeout::new(dialer, Duration::from_secs(2))
        .dial(
            context.child("dialer"),
            NAMESPACE,
            MAX_MESSAGE_SIZE,
            listener_name,
            dialer_suite,
            dialer_stream,
            dialer_sink,
        )
        .await;
    let listened = listening.await.expect("listener should not panic");
    let (dialed, listened) = match (dialed, listened) {
        (Ok(dialed), Ok(listened)) => (dialed, listened),
        (dialed, listened) => return (dialed.is_ok(), listened.ok().map(|listened| listened.1)),
    };
    let (mut dialer_sender, mut dialer_receiver) = dialed;
    let (peer, suite, mut listener_sender, mut listener_receiver) = listened;
    assert_eq!(peer, dialer_name);

    // Exchange a message in each direction.
    dialer_sender.send(b"from dialer".to_vec()).await.unwrap();
    let message = listener_receiver.recv().await.unwrap().coalesce();
    assert_eq!(message.as_ref(), b"from dialer");
    listener_sender
        .send(b"from listener".to_vec())
        .await
        .unwrap();
    let message = dialer_receiver.recv().await.unwrap().coalesce();
    assert_eq!(message.as_ref(), b"from listener");
    (true, Some(suite))
}

/// Suite one peer of a two-peer handshake registers for the other.
#[derive(Clone, Copy, Debug)]
enum Registered {
    Legacy,
    Current,
    /// The ML-DSA key the other peer holds.
    PostQuantum,
    /// An ML-DSA key the other peer does not hold.
    WrongKey,
}

/// Runs one handshake between two [Rollout] peers where the dialer registered `dialer` for the
/// listener and the listener registered each of `listener` for the dialer, latest first. Both
/// peers hold ML-DSA keys, and Ed25519 keys only if `ed25519` is set. Returns whether the dial
/// succeeded and the position in `listener` of the suite the listener authenticated, if it did.
fn connect(dialer: Registered, listener: &[Registered], ed25519: bool) -> (bool, Option<usize>) {
    let listener = listener.to_vec();
    deterministic::Runner::timed(Duration::from_secs(30)).start(|context| async move {
        // Give each peer its keys and its name.
        let keys = [0, 1].map(MlDsaPrivateKey::from_seed);
        let signers = [0, 1].map(|seed| ed25519.then(|| ed25519::PrivateKey::from_seed(seed)));
        let names = [0, 1].map(|peer| {
            signers[peer].as_ref().map_or_else(
                || Name::of(&keys[peer].public_key()),
                |signer| Name::from(signer.public_key()),
            )
        });
        let rollout = |local: usize| Rollout {
            name: names[local].clone(),
            ed25519: signers[local].clone(),
            key: Some(keys[local].clone()),
        };

        // Resolve the suites each peer registered for the other, then connect them.
        let ed25519_key = |peer: usize| ed25519::PrivateKey::from_seed(peer as u64).public_key();
        let suite = |registered: Registered, peer: usize| match registered {
            Registered::Legacy => Suite::Legacy(ed25519_key(peer)),
            Registered::Current => Suite::Current(ed25519_key(peer)),
            Registered::PostQuantum => Suite::post_quantum(keys[peer].public_key()),
            Registered::WrongKey => Suite::post_quantum(MlDsaPrivateKey::from_seed(2).public_key()),
        };
        let suites: Vec<_> = listener
            .into_iter()
            .map(|registered| suite(registered, 0))
            .collect();
        let (dialed, used) = Box::pin(handshake(
            context,
            (rollout(0), suite(dialer, 1), names[1].clone()),
            (rollout(1), suites.clone(), names[0].clone()),
        ))
        .await;
        let used = used.map(|used| suites.iter().position(|suite| *suite == used).unwrap());
        (dialed, used)
    })
}

/// Checks that two peers that registered the same suite for each other connect and exchange
/// messages.
#[rstest]
#[case::legacy(Registered::Legacy)]
#[case::current(Registered::Current)]
#[case::post_quantum(Registered::PostQuantum)]
fn matching_suites_connect(#[case] suite: Registered) {
    assert_eq!(connect(suite, &[suite], true), (true, Some(0)));
}

/// Checks that a listener that registered several suites for a peer finds the one the dialer
/// used, wherever it sits in the list.
#[rstest]
#[case::latest(Registered::PostQuantum, 0)]
#[case::older(Registered::Current, 1)]
#[case::oldest(Registered::Legacy, 2)]
fn listener_finds_the_suite_the_dialer_used(#[case] dialer: Registered, #[case] position: usize) {
    let registered = [
        Registered::PostQuantum,
        Registered::Current,
        Registered::Legacy,
    ];
    assert_eq!(connect(dialer, &registered, true), (true, Some(position)));
}

/// Checks that a handshake fails on both sides when the listener registered no suite that the
/// dialer used. A peer registered with only an ML-DSA key therefore cannot be reached or
/// impersonated with its Ed25519 key alone.
#[rstest]
#[case::legacy_and_current(Registered::Legacy, Registered::Current)]
#[case::current_and_legacy(Registered::Current, Registered::Legacy)]
#[case::current_and_post_quantum(Registered::Current, Registered::PostQuantum)]
#[case::post_quantum_and_current(Registered::PostQuantum, Registered::Current)]
#[case::wrong_key_and_post_quantum(Registered::WrongKey, Registered::PostQuantum)]
#[case::post_quantum_and_wrong_key(Registered::PostQuantum, Registered::WrongKey)]
fn mismatched_suites_fail(#[case] dialer: Registered, #[case] listener: Registered) {
    assert_eq!(connect(dialer, &[listener], true), (false, None));
}

/// Checks that peers with no Ed25519 keys, named by the hashes of their ML-DSA keys, connect on
/// the ML-DSA suite and on no Ed25519 suite.
#[rstest]
#[case::post_quantum(Registered::PostQuantum, true)]
#[case::current(Registered::Current, false)]
#[case::legacy(Registered::Legacy, false)]
fn peers_without_ed25519_keys(#[case] suite: Registered, #[case] connects: bool) {
    let connected = connect(suite, &[suite], false);
    assert_eq!(connected, (connects, connects.then_some(0)));
}

/// Checks that [Rollout] and the stock upgrader connect on both Ed25519 suites, whichever side
/// dials. The stock upgrader therefore sees the bytes it sees from another stock upgrader.
#[rstest]
fn rollout_connects_to_stock(
    #[values(false, true)] current: bool,
    #[values(true, false)] rollout_dials: bool,
) {
    let connected =
        deterministic::Runner::timed(Duration::from_secs(30)).start(|context| async move {
            // Name both peers by their Ed25519 keys. Peer 0 runs [Rollout] and peer 1 the stock
            // upgrader.
            let signers = [0, 1].map(ed25519::PrivateKey::from_seed);
            let keys = signers.clone().map(|signer| signer.public_key());
            let rollout = Rollout {
                name: Name::from(keys[0].clone()),
                ed25519: Some(signers[0].clone()),
                key: None,
            };
            let (stock, suite) = if current {
                (
                    stock(signers[1].clone(), sake::Version::V1, cups::Version::V1),
                    Suite::Current(keys[1].clone()),
                )
            } else {
                (
                    stock(signers[1].clone(), sake::Version::V0, cups::Version::V0),
                    Suite::Legacy(keys[1].clone()),
                )
            };
            if rollout_dials {
                let dialer = (rollout, suite, Name::from(keys[1].clone()));
                let listener = (
                    stock,
                    vec![SakeCupsSuite::self_named(keys[0].clone())],
                    keys[0].clone(),
                );
                let (dialed, used) = Box::pin(handshake(context, dialer, listener)).await;
                dialed && used.is_some()
            } else {
                let dialer = (
                    stock,
                    SakeCupsSuite::self_named(keys[0].clone()),
                    keys[0].clone(),
                );
                let listener = (rollout, vec![suite], Name::from(keys[1].clone()));
                let (dialed, used) = Box::pin(handshake(context, dialer, listener)).await;
                dialed && used.is_some()
            }
        });
    assert!(connected);
}
