use crate::utils::codec::{Error as FrameError, recv_frame, send_frame};
use commonware_codec::{
    Copying, DecodeExt, Encode, Error as CodecError, FixedSize, Read, ReadExt as _, Write,
};
use commonware_cryptography::{
    Kem, PublicKey, Signer, Verifier,
    handshake::sake::{
        Ack, Context, Error as HandshakeError, ListenState, Names, Syn, SynAck, Version, dial_end,
        dial_start, listen_end, listen_start,
    },
    transcript::Transcript,
};
use commonware_formatting::hex;
use commonware_runtime::{Buf as _, Clock, IoBuf, IoBufMut, IoBufs, Sink, Stream};
use commonware_utils::{Array, DurationExt, SystemTimeExt};
use rand_core::CryptoRng;
use std::{
    any::{Any, TypeId, type_name},
    fmt,
    future::Future,
    marker::PhantomData,
    ops::Range,
    sync::Arc,
    time::Duration,
};
use thiserror::Error;

/// Errors that can occur during a SAKE handshake.
#[derive(Error, Debug)]
pub enum Error {
    #[error("handshake error: {0}")]
    HandshakeError(HandshakeError),
    #[error("unable to decode: {0}")]
    UnableToDecode(CodecError),
    #[error("peer rejected: {}", hex(_0))]
    PeerRejected(Vec<u8>),
    #[error(transparent)]
    Frame(#[from] FrameError),
    #[error("no configuration runs the suite")]
    Unsupported,
    #[error("no accepted suite runs the claimed scheme: {0:?}")]
    UnacceptedScheme(Option<u8>),
}

impl From<CodecError> for Error {
    fn from(value: CodecError) -> Self {
        Self::UnableToDecode(value)
    }
}

impl From<HandshakeError> for Error {
    fn from(value: HandshakeError) -> Self {
        Self::HandshakeError(value)
    }
}

/// How a peer is named under a SAKE configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Kind<P> {
    /// The peer is named by the key it holds, so the suite carries no key.
    Keyed { version: Version },

    /// The peer's name is a label for `key`, run at SAKE V2 with `scheme`.
    Named { key: P, scheme: u8 },
}

impl<P> Kind<P> {
    /// Returns the SAKE V2 scheme byte of this suite kind, or `None` for V0 and V1.
    const fn scheme(&self) -> Option<u8> {
        match self {
            Self::Keyed {
                version: Version::V0 | Version::V1,
            } => None,
            Self::Keyed {
                version: Version::V2(scheme),
            }
            | Self::Named { scheme, .. } => Some(*scheme),
        }
    }

    /// Returns the SAKE version to run with the peer.
    ///
    /// `keyed` says whether the local peer is named by its key under the configuration's public
    /// key type. A version that leaves names out runs only between two peers named by their keys.
    /// `keyed` is called only for a keyed suite at V0 or V1, the one case its answer decides.
    fn version(&self, keyed: impl FnOnce() -> bool) -> Result<Version, CodecError> {
        match self {
            Self::Keyed {
                version: version @ (Version::V0 | Version::V1),
            } => {
                if keyed() {
                    Ok(*version)
                } else {
                    Err(CodecError::Invalid(
                        "Suite",
                        "V0 and V1 require both peers to be named by their keys",
                    ))
                }
            }
            Self::Keyed { version } => Ok(*version),
            Self::Named { scheme, .. } => Ok(Version::V2(*scheme)),
        }
    }
}

/// Decodes the key a peer is named by from the encoding of its name.
///
/// Fails unless the key encodes back to the same bytes, so no two names yield one key.
fn decode_key<P: DecodeExt<()> + Encode>(name: &[u8]) -> Result<P, CodecError> {
    let key = P::decode(Copying(name))?;
    if key.encode().as_ref() != name {
        return Err(CodecError::Invalid(
            "Suite",
            "name must be the encoding of a key",
        ));
    }
    Ok(key)
}

/// Names one configuration of [Sake] by the types of its public key and its KEM.
#[derive(Clone, Copy)]
struct Id {
    types: TypeId,
    key: &'static str,
    kem: &'static str,
}

impl Id {
    fn of<P: 'static, K: 'static>() -> Self {
        Self {
            types: TypeId::of::<(P, K)>(),
            key: type_name::<P>(),
            kem: type_name::<K>(),
        }
    }
}

/// How to run SAKE with one peer.
///
/// A suite selects a configuration of [Sake] by the types of the peer's key and of the KEM, and
/// says whether the peer is named by that key or by a label:
///
/// ```text
///   Suite::keyed::<P, _>(kem, version)     the peer is named by its key of type P
///   Suite::named(key, kem, scheme)         the peer's name is a label for key
/// ```
///
/// [Version::V0] and [Version::V1] commit both keys and neither name. They bind a connection to
/// a name only when the name bytes equal the encoding of that key. [Version::V2] also commits
/// both names and the scheme byte. Two peers connect only when the suites they hold for each
/// other select the same public key type, KEM, and SAKE version (and scheme byte under V2).
///
/// ```text
///                         peer suite
///   local peer            keyed(version)                named(key, scheme)
///   -------------------   ---------------------------   --------------------
///   named by its key      version                       V2(scheme)
///   named by a label      V2(s), rejected at V0/V1      V2(scheme)
/// ```
///
/// Two suites are equal when they select the same configuration and are of the same kind with
/// the same version, or the same key and scheme.
#[derive(Clone)]
pub struct Suite {
    /// Configuration the suite selects.
    id: Id,

    /// How the peer is named.
    kind: Kind<Key>,
}

/// A public key of the configuration a suite selects, with its type erased.
#[derive(Clone)]
struct Key {
    /// The key, as the public key type of the configuration.
    typed: Arc<dyn Any + Send + Sync>,

    /// Encoding of the key. Equality compares it and `Debug` shows it.
    encoded: IoBuf,
}

impl PartialEq for Key {
    fn eq(&self, other: &Self) -> bool {
        self.encoded == other.encoded
    }
}

impl Eq for Key {}

impl Suite {
    /// Returns the suite of a peer named by its key of type `P` that runs the KEM `K` at
    /// `version`. The suite cannot run with a name that is not the encoding of such a key. The
    /// KEM value only names its type.
    pub fn keyed<P: PublicKey, K: Kem>(_kem: K, version: Version) -> Self {
        Self {
            id: Id::of::<P, K>(),
            kind: Kind::Keyed { version },
        }
    }

    /// Returns the suite of a peer whose name is a label for `key` and that runs the KEM `K`
    /// at SAKE V2 with `scheme`. The name may equal the encoding of `key`. The KEM value only
    /// names its type.
    pub fn named<P: PublicKey, K: Kem>(key: P, _kem: K, scheme: u8) -> Self {
        Self {
            id: Id::of::<P, K>(),
            kind: Kind::Named {
                key: Key {
                    encoded: IoBuf::from(key.encode()),
                    typed: Arc::new(key),
                },
                scheme,
            },
        }
    }

    /// Returns the SAKE V2 scheme byte of this suite, or `None` for V0 and V1.
    pub const fn scheme(&self) -> Option<u8> {
        self.kind.scheme()
    }

    /// Returns the key the peer named `peer` must hold under `mode`.
    fn peer_key(&self, mode: &dyn Mode, peer: &[u8]) -> Result<Arc<dyn Any + Send + Sync>, Error> {
        match &self.kind {
            Kind::Keyed { .. } => mode.decode_key(peer),
            Kind::Named { key, .. } => Ok(key.typed.clone()),
        }
    }

    /// Returns the key the peer named `peer` must hold and the version to run with it under
    /// `mode`, where the local peer is named `local`.
    fn resolve(
        &self,
        mode: &dyn Mode,
        local: &[u8],
        peer: &[u8],
    ) -> Result<(Arc<dyn Any + Send + Sync>, Version), Error> {
        Ok((
            self.peer_key(mode, peer)?,
            self.kind.version(|| mode.keyed(local))?,
        ))
    }
}

impl PartialEq for Suite {
    fn eq(&self, other: &Self) -> bool {
        self.id.types == other.id.types && self.kind == other.kind
    }
}

impl Eq for Suite {}

impl fmt::Debug for Suite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut suite = match &self.kind {
            Kind::Keyed { version } => {
                let mut suite = f.debug_struct("Keyed");
                suite.field("key", &self.id.key).field("version", version);
                suite
            }
            Kind::Named { key, scheme } => {
                let mut suite = f.debug_struct("Named");
                suite
                    .field(
                        "key",
                        &format_args!("{}({})", self.id.key, hex(key.encoded.as_ref())),
                    )
                    .field("scheme", scheme);
                suite
            }
        };
        suite.field("kem", &self.id.kem).finish()
    }
}

/// Inputs of one handshake: the application namespace, the local time in milliseconds, the peer
/// timestamps accepted around it, the SAKE version, and the names of both peers.
struct Session<'a> {
    namespace: &'a [u8],
    current_time: u64,
    ok_timestamps: Range<u64>,
    version: Version,
    names: Names<'a>,
}

/// Completes a dial from the encoded `SynAck`, returning the `Ack` to send and the transcript.
type DialEnd = Box<dyn FnOnce(IoBufs) -> Result<(Ack, Transcript), Error> + Send>;

/// One configuration with the types of its signer and KEM erased. Its methods take and return
/// encoded messages, so [Sake] can hold configurations of different types in one list.
trait Mode: Send + Sync {
    /// Returns whether `name` is the encoding of the public key of this configuration's signer.
    fn keyed(&self, name: &[u8]) -> bool;

    /// Decodes the key a peer named `name` is named by, as the public key type of this
    /// configuration.
    fn decode_key(&self, name: &[u8]) -> Result<Arc<dyn Any + Send + Sync>, Error>;

    /// Returns the public key type of this configuration.
    fn key_type(&self) -> TypeId;

    /// Encoded size of the `Syn` of this configuration.
    fn syn_size(&self) -> usize;

    /// Encoded size of the `SynAck` of this configuration.
    fn syn_ack_size(&self) -> usize;

    /// Starts a dial to the holder of `key`, returning the encoded `Syn` and the [DialEnd] that
    /// completes the dial.
    ///
    /// # Panics
    ///
    /// Panics if `key` is not of the public key type of this configuration.
    fn dial(
        &self,
        rng: &mut dyn CryptoRng,
        session: Session<'_>,
        key: &(dyn Any + Send + Sync),
    ) -> (IoBuf, DialEnd);

    /// Checks the encoded `syn` against the holder of `key`, returning the listener state and
    /// the encoded `SynAck`.
    ///
    /// # Panics
    ///
    /// Panics if `key` is not of the public key type of this configuration.
    fn listen(
        &self,
        rng: &mut dyn CryptoRng,
        session: Session<'_>,
        key: &(dyn Any + Send + Sync),
        syn: IoBuf,
    ) -> Result<(ListenState, IoBuf), Error>;

    /// Encoded size of a signature of this configuration.
    fn signature_size(&self) -> usize;

    /// Signs `message` in `namespace` with the signer of this configuration, returning the
    /// encoded signature.
    fn sign(&self, namespace: &[u8], message: &[u8]) -> IoBuf;

    /// Returns whether `signature` is the encoding of a signature of this configuration that
    /// verifies `message` in `namespace` under `key`.
    ///
    /// # Panics
    ///
    /// Panics if `key` is not of the public key type of this configuration.
    fn verify(
        &self,
        key: &(dyn Any + Send + Sync),
        namespace: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> bool;
}

/// A signer and the KEM `K` it runs SAKE with.
struct Pair<S, K> {
    signer: S,
    kem: PhantomData<fn() -> K>,
}

impl<S: Signer, K: Kem> Pair<S, K> {
    /// Returns the SAKE context for `session` with the holder of `key`.
    fn context(
        &self,
        session: Session<'_>,
        key: &(dyn Any + Send + Sync),
    ) -> Context<S, S::PublicKey, K> {
        let key = key
            .downcast_ref::<S::PublicKey>()
            .expect("key must be of the public key type of its configuration");
        Context::new(
            session.namespace,
            session.current_time,
            session.ok_timestamps,
            self.signer.clone(),
            key.clone(),
            session.version,
        )
    }
}

impl<S: Signer, K: Kem> Mode for Pair<S, K> {
    fn keyed(&self, name: &[u8]) -> bool {
        self.signer.public_key().encode().as_ref() == name
    }

    fn decode_key(&self, name: &[u8]) -> Result<Arc<dyn Any + Send + Sync>, Error> {
        Ok(Arc::new(decode_key::<S::PublicKey>(name)?))
    }

    fn key_type(&self) -> TypeId {
        TypeId::of::<S::PublicKey>()
    }

    fn syn_size(&self) -> usize {
        Syn::<S::Signature, K>::SIZE
    }

    fn syn_ack_size(&self) -> usize {
        SynAck::<S::Signature, K>::SIZE
    }

    fn dial(
        &self,
        rng: &mut dyn CryptoRng,
        session: Session<'_>,
        key: &(dyn Any + Send + Sync),
    ) -> (IoBuf, DialEnd) {
        let names = session.names;
        let (state, syn) = dial_start(rng, self.context(session, key), names);
        let end = move |syn_ack: IoBufs| {
            let syn_ack = SynAck::<S::Signature, K>::decode(syn_ack)?;
            Ok(dial_end(state, syn_ack)?)
        };
        (IoBuf::from(syn.encode()), Box::new(end))
    }

    fn listen(
        &self,
        rng: &mut dyn CryptoRng,
        session: Session<'_>,
        key: &(dyn Any + Send + Sync),
        syn: IoBuf,
    ) -> Result<(ListenState, IoBuf), Error> {
        let syn = Syn::<S::Signature, K>::decode(syn)?;
        let names = session.names;
        let (state, syn_ack) = listen_start(rng, self.context(session, key), names, syn)?;
        Ok((state, IoBuf::from(syn_ack.encode())))
    }

    fn signature_size(&self) -> usize {
        S::Signature::SIZE
    }

    fn sign(&self, namespace: &[u8], message: &[u8]) -> IoBuf {
        IoBuf::from(self.signer.sign(namespace, message).encode())
    }

    fn verify(
        &self,
        key: &(dyn Any + Send + Sync),
        namespace: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> bool {
        let key = key
            .downcast_ref::<S::PublicKey>()
            .expect("key must be of the public key type of its configuration");
        S::Signature::decode(Copying(signature))
            .is_ok_and(|signature| key.verify(namespace, message, &signature))
    }
}

/// Implements [crate::Handshake] with SAKE, running one or more configurations under one local
/// name.
///
/// Each configuration is a signer and a KEM added with [Sake::with] (at most one signer per
/// public key type and KEM). A peer's [Suite] selects the configuration to run with that peer,
/// so a node can hold configurations for multiple peer sets during a transition:
///
/// ```text
///   Sake                                 peer sets (one configuration per set)
///     (Ed25519,   X25519)   <--------    set 0: named by Ed25519 key,       X25519
///     (Ed25519,   ML-KEM)   <--------    set 1: named by Ed25519 key,       ML-KEM
///     (ML-DSA-65, ML-KEM)   <--------    set 2: label for ML-DSA-65 key,    ML-KEM
/// ```
///
/// The local peer claims one name under every configuration. A handshake treats it as named by
/// its key under a configuration whose signer's encoded public key equals its name bytes, and
/// requires [Version::V2] under every other. Legacy V0/V1 record signing and verification
/// ([Sake::sign], [Sake::verify]) also require the configuration's public key type to be `N`.
///
/// The dialer names its scheme byte under [Version::V2] and nothing under V0 and V1. Under V2,
/// active suites for a peer must use distinct scheme bytes: the listener selects the accepted
/// suite matching the claimed byte and verifies the `Syn` under it once without probing. Under
/// legacy V0 and V1 (no scheme byte on the wire), the listener checks accepted legacy suites
/// whose `Syn` size matches in order.
///
/// A dial fails with [Error::Unsupported] before sending anything when its suite selects no
/// configuration. A listener fails with [Error::Unsupported] before reading the `Syn` if any
/// accepted suite selects no configuration. When no accepted suite matches the claimed scheme,
/// the listener fails before reading the `Syn` with [Error::UnacceptedScheme] (or for legacy
/// V0/V1, the first suite resolution error if any). A `Syn` longer than the expected `Syn` size
/// fails with [Error::Frame], and one of any other unmatched size with [Error::UnableToDecode].
///
/// # Examples
///
/// ```
/// use commonware_cryptography::{Signer as _, ed25519};
/// use commonware_stream::sake::{self, Sake};
/// use std::time::Duration;
///
/// let signer = ed25519::PrivateKey::from_seed(0);
/// let handshake = Sake::new(
///     signer.public_key(),
///     Duration::from_secs(5),
///     Duration::from_secs(10),
/// )
/// .with(signer, sake::X25519);
/// ```
#[derive(Clone)]
pub struct Sake<N> {
    name: N,
    synchrony_bound: Duration,
    max_handshake_age: Duration,
    modes: Vec<(TypeId, Arc<dyn Mode>)>,
}

impl<N> Sake<N> {
    /// Returns a handshake with no configurations, in which the local peer claims `name`.
    ///
    /// `synchrony_bound` is the maximum time drift allowed for future timestamps, and
    /// `max_handshake_age` the maximum age of handshake messages before rejection.
    pub const fn new(name: N, synchrony_bound: Duration, max_handshake_age: Duration) -> Self {
        Self {
            name,
            synchrony_bound,
            max_handshake_age,
            modes: Vec::new(),
        }
    }

    /// Adds the configuration that authenticates the local peer with `signer` and exchanges keys
    /// with the KEM `K`. The KEM value only names its type.
    ///
    /// A handshake holds at most one signer per public key type and KEM, so a node cannot hold two
    /// signing keys of one algorithm at once. A node that changes such a key restarts with the new
    /// signer, while its peers keep both of its suites registered until the older peer set is
    /// evicted.
    ///
    /// # Panics
    ///
    /// Panics if a configuration with the same public key and KEM types was already added.
    pub fn with<S: Signer, K: Kem>(mut self, signer: S, _kem: K) -> Self {
        let id = Id::of::<S::PublicKey, K>();
        assert!(
            self.mode(&id).is_none(),
            "configuration for {} with {} must be added at most once",
            id.key,
            id.kem
        );
        self.modes.push((
            id.types,
            Arc::new(Pair::<S, K> {
                signer,
                kem: PhantomData,
            }),
        ));
        self
    }

    /// Returns the configuration `id` names, if it was added.
    fn mode(&self, id: &Id) -> Option<&Arc<dyn Mode>> {
        self.modes
            .iter()
            .find(|(types, _)| *types == id.types)
            .map(|(_, mode)| mode)
    }

    /// Returns the width of the largest encoded signature of any added configuration.
    pub fn max_signature_size(&self) -> usize {
        self.modes
            .iter()
            .map(|(_, mode)| mode.signature_size())
            .max()
            .unwrap_or(0)
    }
}

impl<N: Array> Sake<N> {
    /// Signs `message` in `namespace` with the signer of the configuration `suite` selects,
    /// returning the encoded signature bytes.
    ///
    /// Returns `None` if no configuration was added for `suite`, or if `suite` is a legacy
    /// V0/V1 keyed suite and the local peer is not named by that signer's key of type `N`.
    pub fn sign(&self, suite: &Suite, namespace: &[u8], message: &[u8]) -> Option<IoBuf> {
        let mode = self.mode(&suite.id)?;
        if suite.scheme().is_none()
            && (mode.key_type() != TypeId::of::<N>() || !mode.keyed(&self.name.encode()))
        {
            return None;
        }
        Some(mode.sign(namespace, message))
    }

    /// Returns whether `signature` verifies `message` in `namespace` under the key `suite` gives
    /// the peer named `name`.
    ///
    /// The signature is checked under the configuration the suite selects and no other. Returns
    /// `false` if no configuration was added for the suite, if `signature` is not a valid
    /// encoding for its scheme, or if the suite is keyed and `name` is not the encoding of a key
    /// of its type (or does not match `N` at V0/V1).
    pub fn verify(
        &self,
        name: &N,
        suite: &Suite,
        namespace: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> bool {
        let Some(mode) = self.mode(&suite.id) else {
            return false;
        };
        if suite.scheme().is_none() && mode.key_type() != TypeId::of::<N>() {
            return false;
        }
        suite
            .peer_key(mode.as_ref(), &name.encode())
            .is_ok_and(|key| mode.verify(key.as_ref(), namespace, message, signature))
    }

    /// Returns a configuration whose public key type is `N`, if one was added.
    fn keyed_mode(&self) -> Option<&dyn Mode> {
        let name_type = TypeId::of::<N>();
        self.modes
            .iter()
            .find(|(_, mode)| mode.key_type() == name_type)
            .map(|(_, mode)| mode.as_ref())
    }

    /// Returns the width of a signature made by a key of type `N`, or `None` if no added
    /// configuration uses `N` as its public key type.
    pub fn keyed_signature_size(&self) -> Option<usize> {
        self.keyed_mode().map(Mode::signature_size)
    }

    /// Returns whether `signature` verifies `message` in `namespace` under the key `name`
    /// itself is, using an added configuration whose public key type is `N`.
    ///
    /// Returns `false` if no added configuration uses `N` as its public key type, if `signature`
    /// is not a valid encoding for its scheme, or if it does not verify.
    pub fn verify_keyed(
        &self,
        name: &N,
        namespace: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> bool {
        let Some(mode) = self.keyed_mode() else {
            return false;
        };
        mode.verify(name, namespace, message, signature)
    }
}

/// Returns the local time in milliseconds and the half-open range of peer timestamps accepted
/// around it, `[now - max_handshake_age, now + synchrony_bound)` saturated at the u64 bounds.
fn window(
    clock: &impl Clock,
    synchrony_bound: Duration,
    max_handshake_age: Duration,
) -> (u64, Range<u64>) {
    let current_time = clock.current().epoch().as_millis_u64();
    let ok_timestamps = current_time.saturating_sub(max_handshake_age.as_millis_u64())
        ..current_time.saturating_add(synchrony_bound.as_millis_u64());
    (current_time, ok_timestamps)
}

/// Sends a handshake message bounded by its fixed encoded size.
fn send_handshake_frame<M, T>(
    sink: &mut T,
    message: M,
) -> impl Future<Output = Result<(), FrameError>> + Send
where
    M: Encode + FixedSize,
    T: Sink,
{
    let max_size = u32::try_from(M::SIZE).expect("handshake frame should fit in u32");
    send_frame(sink, message.encode(), max_size)
}

/// Receives and decodes a handshake message bounded by its fixed encoded size.
async fn recv_handshake_frame<M, T>(stream: &mut T) -> Result<M, Error>
where
    M: DecodeExt<()> + FixedSize,
    T: Stream,
{
    let frame = recv_frame(
        stream,
        u32::try_from(M::SIZE).expect("handshake frame should fit in u32"),
    )
    .await?;
    Ok(M::decode(frame)?)
}

/// Sends the cleartext prelude of a dial: the local name, followed by the scheme byte when
/// `scheme` is `Some`.
fn send_claim<N, T>(
    sink: &mut T,
    name: N,
    scheme: Option<u8>,
) -> impl Future<Output = Result<(), FrameError>> + Send
where
    N: Write + FixedSize,
    T: Sink,
{
    let size = N::SIZE
        .checked_add(usize::from(scheme.is_some()))
        .expect("handshake frame should fit in usize");
    let max_size = u32::try_from(size).expect("handshake frame should fit in u32");
    let mut claim = IoBufMut::with_capacity(size);
    name.write(&mut claim);
    if let Some(scheme) = scheme {
        scheme.write(&mut claim);
    }
    send_frame(sink, claim.freeze(), max_size)
}

/// Returns the largest prelude a listener reads from a peer named by `N`: a name and a scheme
/// byte, saturated at the u32 bound.
///
/// # Panics
///
/// Panics if a name does not fit in a u32 frame.
const fn claim_bound<N: FixedSize>() -> u32 {
    assert!(
        N::SIZE <= u32::MAX as usize,
        "handshake frame should fit in u32"
    );
    (N::SIZE as u32).saturating_add(1)
}

/// Receives the prelude [send_claim] sends, as the claimed name and scheme byte. The frame length
/// says whether a scheme byte follows the name:
///
/// ```text
///   length        frame
///   N::SIZE       name
///   N::SIZE + 1   name | scheme
/// ```
///
/// A shorter frame fails to decode. A longer frame exceeds the frame bound, so nothing past its
/// length prefix is read.
async fn recv_claim<N, T>(stream: &mut T) -> Result<(N, Option<u8>), Error>
where
    N: Read<Cfg = ()> + FixedSize,
    T: Stream,
{
    let mut frame = recv_frame(stream, claim_bound::<N>()).await?;
    if !matches!(frame.remaining().checked_sub(N::SIZE), Some(0 | 1)) {
        return Err(Error::UnableToDecode(CodecError::Invalid(
            "Claim",
            "length must be a name and at most one scheme byte",
        )));
    }
    let name = N::read(&mut frame)?;
    let scheme = if frame.has_remaining() {
        Some(u8::read(&mut frame)?)
    } else {
        None
    };
    Ok((name, scheme))
}

/// Returns the frame bound of a handshake message of `size` bytes.
fn frame_size(size: usize) -> u32 {
    u32::try_from(size).expect("handshake frame size must fit in u32")
}

impl<N: Array> crate::Handshake for Sake<N> {
    type Name = N;
    type Suite = Suite;
    type Error = Error;

    fn name(&self) -> Self::Name {
        self.name.clone()
    }

    async fn dial<E, I, O>(
        self,
        mut context: E,
        namespace: &[u8],
        peer: N,
        suite: Self::Suite,
        stream: &mut I,
        sink: &mut O,
    ) -> Result<Transcript, Self::Error>
    where
        E: Clock + CryptoRng,
        I: Stream,
        O: Sink,
    {
        // SAKE V2 commits the name the peer is dialed under and the local name, each as its
        // encoding.
        let (dialer, listener) = (self.name.encode(), peer.encode());

        // Select the configuration and resolve the key the peer must hold and the version before
        // writing, so a suite that cannot run sends nothing.
        let mode = self.mode(&suite.id).ok_or(Error::Unsupported)?.clone();
        let (key, version) = suite.resolve(mode.as_ref(), &dialer, &listener)?;

        // Send the local name, followed under V2 by the scheme byte, as a cleartext prelude. Then
        // send the Syn of the configuration.
        send_claim(sink, self.name, suite.scheme()).await?;
        let (current_time, ok_timestamps) =
            window(&context, self.synchrony_bound, self.max_handshake_age);
        let session = Session {
            namespace,
            current_time,
            ok_timestamps,
            version,
            names: Names::new(&dialer, &listener),
        };
        let (syn, end) = mode.dial(&mut context, session, key.as_ref());
        send_frame(sink, syn, frame_size(mode.syn_size())).await?;

        // Check the SynAck and answer with the Ack.
        let syn_ack = recv_frame(stream, frame_size(mode.syn_ack_size())).await?;
        let (ack, transcript) = end(syn_ack)?;
        send_handshake_frame(sink, ack).await?;
        Ok(transcript)
    }

    async fn listen<E, I, O, B, F, T>(
        self,
        mut context: E,
        namespace: &[u8],
        bouncer: B,
        stream: &mut I,
        sink: &mut O,
    ) -> Result<(N, Self::Suite, T, Transcript), Self::Error>
    where
        E: Clock + CryptoRng,
        I: Stream,
        O: Sink,
        B: FnOnce(N) -> F + Send,
        F: Future<Output = Vec<(Self::Suite, T)>> + Send,
        T: Send,
    {
        // Consult the bouncer on the unauthenticated claim before any handshake work. Only a
        // successful `listen_end` authenticates it.
        let (peer, claimed) = recv_claim::<N, _>(stream).await?;
        let suites = bouncer(peer.clone()).await;
        if suites.is_empty() {
            return Err(Error::PeerRejected(peer.encode().to_vec()));
        }

        // Every accepted suite must have a local configuration.
        let mut accepted = Vec::with_capacity(suites.len());
        for (suite, value) in suites {
            let mode = self.mode(&suite.id).ok_or(Error::Unsupported)?.clone();
            accepted.push((mode, suite, value));
        }

        let (dialer, listener) = (peer.encode(), self.name.encode());
        let (suite, value, (state, syn_ack)) = if let Some(claimed_scheme) = claimed {
            // SAKE V2 carries the scheme byte in the prelude. Select the matching suite directly
            // without probing, read the exact Syn size, and verify once.
            let Some((mode, suite, value)) = accepted
                .into_iter()
                .find(|(_, suite, _)| suite.scheme() == Some(claimed_scheme))
            else {
                return Err(Error::UnacceptedScheme(Some(claimed_scheme)));
            };
            let (key, version) = suite.resolve(mode.as_ref(), &listener, &dialer)?;
            let syn = recv_frame(stream, frame_size(mode.syn_size()))
                .await?
                .coalesce();

            // Read the clock only after the Syn arrives, so the acceptance window and the
            // SynAck timestamp reflect when the Syn is checked.
            let (current_time, ok_timestamps) =
                window(&context, self.synchrony_bound, self.max_handshake_age);
            let session = Session {
                namespace,
                current_time,
                ok_timestamps,
                version,
                names: Names::new(&listener, &dialer),
            };
            let start = mode.listen(&mut context, session, key.as_ref(), syn)?;
            (suite, value, start)
        } else {
            // Legacy V0 and V1 carry no scheme byte in the prelude. Filter to legacy suites before
            // resolving, then check matching Syn sizes in preference order.
            let mut matching = Vec::new();
            let mut unresolved = None;
            for (mode, suite, value) in accepted {
                if suite.scheme().is_some() {
                    continue;
                }
                match suite.resolve(mode.as_ref(), &listener, &dialer) {
                    Ok((key, version)) => matching.push((mode, suite, value, key, version)),
                    Err(err) => {
                        unresolved.get_or_insert(err);
                    }
                }
            }
            let Some(max_size) = matching.iter().map(|(mode, ..)| mode.syn_size()).max() else {
                return Err(unresolved.unwrap_or(Error::UnacceptedScheme(None)));
            };
            let syn = recv_frame(stream, frame_size(max_size)).await?.coalesce();

            // Read the clock only after the Syn arrives, so the acceptance window and the
            // SynAck timestamp reflect when the Syn is checked.
            let (current_time, ok_timestamps) =
                window(&context, self.synchrony_bound, self.max_handshake_age);

            let mut tried: Vec<(TypeId, Version)> = Vec::new();
            let mut started = None;
            let mut rejected = None;
            for (mode, suite, value, key, version) in matching {
                if syn.len() != mode.syn_size() {
                    continue;
                }
                let attempt = (suite.id.types, version);
                if tried.contains(&attempt) {
                    continue;
                }
                let session = Session {
                    namespace,
                    current_time,
                    ok_timestamps: ok_timestamps.clone(),
                    version,
                    names: Names::new(&listener, &dialer),
                };
                tried.push(attempt);
                match mode.listen(&mut context, session, key.as_ref(), syn.clone()) {
                    Ok(start) => {
                        started = Some((suite, value, start));
                        break;
                    }
                    Err(err) => {
                        rejected.get_or_insert(err);
                    }
                }
            }
            let Some(started) = started else {
                return Err(
                    rejected.unwrap_or(Error::UnableToDecode(CodecError::Invalid(
                        "Syn",
                        "size must match an accepted configuration",
                    ))),
                );
            };
            started
        };
        let size = frame_size(syn_ack.len());
        send_frame(sink, syn_ack, size).await?;

        let ack = recv_handshake_frame::<Ack, _>(stream).await?;

        let transcript = listen_end(state, ack)?;
        Ok((peer, suite, value, transcript))
    }
}

#[cfg(test)]
#[path = "tests.rs"]
mod multi_tests;
#[cfg(test)]
mod test {
    use super::*;
    use crate::{
        Handshake as _, SakeCupsSuite, Upgrader as _,
        cups::{self, Cups},
        sake::{
            self,
            test_utils::{handshake, relayed, upgrade},
        },
        utils::{Timeout, TimeoutError},
    };
    use commonware_codec::{Buf, Read, Write, varint::UInt};
    use commonware_cryptography::{
        ChaCha20Poly1305, Hasher as _, Sha256, Signer,
        ed25519::{PrivateKey, PublicKey},
        handshake::sake::{Context, Names, X25519, dial_start, listen_start},
        sha256::Digest,
    };
    use commonware_runtime::{
        BufMut, Error as RuntimeError, IoBuf, IoBufMut, IoBufs, Runner as _, Spawner as _,
        Supervisor as _, deterministic, mocks,
    };
    use commonware_utils::sync::Mutex;
    use futures::FutureExt as _;
    use rstest::rstest;
    use sake::Version::{V0, V1, V2};
    use std::{
        ops::Range,
        panic::AssertUnwindSafe,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };

    const NAMESPACE: &[u8] = b"fuzz_transport";
    const MAX_MESSAGE_SIZE: u32 = 64 * 1024;

    type TestCups = Cups<(), ChaCha20Poly1305>;
    type TestUpgrade = Cups<Sake<PublicKey>, ChaCha20Poly1305>;

    /// Checks that a closed peer fails the first handshake frame with a send error.
    #[test]
    fn test_frame_errors_surface_as_handshake_errors() {
        deterministic::Runner::default().start(|context| async move {
            let (sink, peer_stream) = mocks::Channel::init();
            let (_peer_sink, stream) = mocks::Channel::init();
            drop(peer_stream);
            let result = upgrader(PrivateKey::from_seed(0))
                .dial(
                    context.child("dialer"),
                    NAMESPACE,
                    MAX_MESSAGE_SIZE,
                    PrivateKey::from_seed(1).public_key(),
                    SakeCupsSuite::keyed::<PublicKey, _>(X25519, V1, cups::Version::V1),
                    stream,
                    sink,
                )
                .await;
            assert!(matches!(
                result,
                Err(Error::Frame(FrameError::SendFailed(_)))
            ));
        });
    }

    /// Checks that the upgrader limit equals the record limit, and that dial and listen panic
    /// only when `max_message_size` exceeds it.
    #[test]
    fn test_max_message_size_bounds() {
        const MAX_SIZE: u32 = <TestUpgrade as crate::Upgrader>::MAX_SIZE;
        assert_eq!(MAX_SIZE, TestCups::MAX_SIZE);
        deterministic::Runner::default().start(|context| async move {
            for max_message_size in [0, MAX_SIZE, MAX_SIZE + 1] {
                for dialer in [true, false] {
                    let (sink, _) = mocks::Channel::init();
                    let (_, stream) = mocks::Channel::init();
                    let handshake = upgrader(PrivateKey::from_seed(0));
                    let attempt = async {
                        if dialer {
                            handshake
                                .dial(
                                    context.child("dialer"),
                                    NAMESPACE,
                                    max_message_size,
                                    PrivateKey::from_seed(1).public_key(),
                                    SakeCupsSuite::keyed::<PublicKey, _>(
                                        X25519,
                                        V1,
                                        cups::Version::V1,
                                    ),
                                    stream,
                                    sink,
                                )
                                .await
                                .map(|_| ())
                        } else {
                            handshake
                                .listen(
                                    context.child("listener"),
                                    NAMESPACE,
                                    max_message_size,
                                    |_: PublicKey| async move {
                                        vec![SakeCupsSuite::keyed::<PublicKey, _>(
                                            X25519,
                                            V1,
                                            cups::Version::V1,
                                        )]
                                    },
                                    stream,
                                    sink,
                                )
                                .await
                                .map(|_| ())
                        }
                    };
                    let result = AssertUnwindSafe(attempt).catch_unwind().await;

                    // Within the limit, the attempt reaches the dropped channel ends and fails
                    // without panicking.
                    if max_message_size <= MAX_SIZE {
                        assert!(result.unwrap().is_err());
                    } else {
                        assert_eq!(
                            result.err().unwrap().downcast_ref::<&str>(),
                            Some(&"maximum message size exceeds stream limit")
                        );
                    }
                }
            }
        });
    }

    /// Returns the X25519 handshake of `signer` under `name`.
    fn sake_handshake<N>(name: N, signer: PrivateKey) -> Sake<N> {
        Sake::new(name, Duration::from_secs(1), Duration::from_secs(1)).with(signer, X25519)
    }

    /// Returns an upgrader for `signer`.
    fn upgrader(signer: PrivateKey) -> TestUpgrade {
        Cups::new(sake_handshake(signer.public_key(), signer))
    }

    /// Returns the suite of a peer named by its key at the given SAKE and CUPS versions.
    fn suite(sake: sake::Version, cups: cups::Version) -> SakeCupsSuite {
        SakeCupsSuite::keyed::<PublicKey, _>(X25519, sake, cups)
    }

    /// Returns a frame length prefix that declares one byte more than the encoding of `message`.
    fn oversized_handshake_prefix(message: &impl Encode) -> IoBuf {
        let size = u32::try_from(message.encode().len()).expect("message length should fit in u32");
        IoBuf::from(UInt(size + 1).encode())
    }

    /// Wraps a sink to count `send` calls and record each call's chunk count.
    struct CountingSink<S> {
        inner: S,
        sends: Arc<AtomicUsize>,
        chunk_counts: Arc<Mutex<Vec<usize>>>,
    }

    impl<S> CountingSink<S> {
        fn new(inner: S, sends: Arc<AtomicUsize>, chunk_counts: Arc<Mutex<Vec<usize>>>) -> Self {
            Self {
                inner,
                sends,
                chunk_counts,
            }
        }
    }

    impl<S: commonware_runtime::Sink> commonware_runtime::Sink for CountingSink<S> {
        async fn send(&mut self, bufs: impl Into<IoBufs> + Send) -> Result<(), RuntimeError> {
            let bufs = bufs.into();
            self.sends.fetch_add(1, Ordering::Relaxed);
            self.chunk_counts.lock().push(bufs.chunk_count());
            self.inner.send(bufs).await
        }
    }

    /// Wraps a stream so each read returns a fresh, uniquely owned buffer, as the production
    /// network backends do.
    ///
    /// Records the allocation handed out by the most recent read so tests can assert that
    /// decryption happened in place.
    struct OwnedStream<S> {
        inner: S,
        last_alloc: Arc<Mutex<Range<usize>>>,
    }

    impl<S: commonware_runtime::Stream> commonware_runtime::Stream for OwnedStream<S> {
        async fn recv(&mut self, len: usize) -> Result<IoBufs, RuntimeError> {
            let mut bufs = self.inner.recv(len).await?;
            let mut buf = IoBufMut::with_capacity(len);
            buf.put(&mut bufs);
            let buf = buf.freeze();
            let start = buf.as_ref().as_ptr() as usize;
            *self.last_alloc.lock() = start..start + buf.len();
            Ok(buf.into())
        }

        fn peek(&self, max_len: usize) -> &[u8] {
            self.inner.peek(max_len)
        }
    }

    /// Checks that a dialer and listener at the same CUPS version establish streams that reject
    /// payloads above `max_message_size` and exchange messages in both directions.
    #[test]
    fn test_can_setup_and_send_messages() -> Result<(), Box<dyn std::error::Error>> {
        for cups in [cups::Version::V0, cups::Version::V1] {
            for max_message_size in [0, 1, 100, MAX_MESSAGE_SIZE] {
                let executor = deterministic::Runner::timed(Duration::from_secs(5));
                executor.start(move |context| async move {
                    // Handshake frames are bounded by their fixed sizes, so the handshake succeeds
                    // even when `max_message_size` is 0.
                    let dialer_signer = PrivateKey::from_seed(42);
                    let listener_signer = PrivateKey::from_seed(24);

                    let (dialer_sink, listener_stream) = mocks::Channel::init();
                    let (listener_sink, dialer_stream) = mocks::Channel::init();

                    let dialer_handshake = upgrader(dialer_signer.clone());
                    let listener_handshake = upgrader(listener_signer.clone());

                    // Run both sides of the handshake.
                    let listener_handle =
                        context.child("listener").spawn(move |context| async move {
                            Timeout::new(listener_handshake, Duration::from_secs(1))
                                .listen(
                                    context,
                                    NAMESPACE,
                                    max_message_size,
                                    |_: PublicKey| async move { vec![suite(V1, cups)] },
                                    listener_stream,
                                    listener_sink,
                                )
                                .await
                        });

                    let (mut dialer_sender, mut dialer_receiver) =
                        Timeout::new(dialer_handshake, Duration::from_secs(1))
                            .dial(
                                context,
                                NAMESPACE,
                                max_message_size,
                                listener_signer.public_key(),
                                suite(V1, cups),
                                dialer_stream,
                                dialer_sink,
                            )
                            .await?;

                    let (listener_peer, _, mut listener_sender, mut listener_receiver) =
                        listener_handle.await.unwrap()?;
                    assert_eq!(listener_peer, dialer_signer.public_key());

                    // The established streams accept only payloads within the configured limit.
                    let oversized = IoBuf::from(vec![0u8; max_message_size as usize + 1]);
                    assert!(matches!(
                        dialer_sender.send(oversized.clone()).await,
                        Err(cups::Error::SendTooLarge(_))
                    ));
                    assert!(matches!(
                        listener_sender.send(oversized).await,
                        Err(cups::Error::SendTooLarge(_))
                    ));

                    // Exchange each message within the limit in both directions.
                    let messages: [&[u8]; 4] = [b"", b"A", b"B", b"C"];
                    for msg in messages
                        .iter()
                        .filter(|msg| msg.len() <= max_message_size as usize)
                    {
                        dialer_sender.send(&msg[..]).await?;
                        let syn_ack = listener_receiver.recv().await?;
                        assert_eq!(syn_ack.coalesce(), *msg);
                        listener_sender.send(&msg[..]).await?;
                        let ack = dialer_receiver.recv().await?;
                        assert_eq!(ack.coalesce(), *msg);
                    }
                    Ok::<_, Box<dyn std::error::Error>>(())
                })?;
            }
        }
        Ok(())
    }

    /// Connects peers with the given SAKE and CUPS versions. Checks bidirectional delivery for
    /// matching CUPS versions and V1 rejection of V0 records after a successful handshake.
    fn connect_with(
        dialer: (sake::Version, cups::Version),
        listener: (sake::Version, cups::Version),
    ) -> Result<(), Error> {
        let executor = deterministic::Runner::timed(Duration::from_secs(5));
        executor.start(move |context| async move {
            let dialed = suite(dialer.0, dialer.1);
            let accepted = suite(listener.0, listener.1);
            let records = (dialer.1, listener.1);

            let dialer_signer = PrivateKey::from_seed(42);
            let listener_signer = PrivateKey::from_seed(24);
            let (dialer_sink, listener_stream) = mocks::Channel::init();
            let (listener_sink, dialer_stream) = mocks::Channel::init();
            let dialer_handshake = upgrader(dialer_signer.clone());
            let listener_handshake = upgrader(listener_signer.clone());

            // Run both sides of the handshake.
            let listener_handle = context.child("listener").spawn(move |context| async move {
                listener_handshake
                    .listen(
                        context,
                        NAMESPACE,
                        MAX_MESSAGE_SIZE,
                        |_: PublicKey| async move { vec![accepted] },
                        listener_stream,
                        listener_sink,
                    )
                    .await
            });
            let listener_public_key = listener_signer.public_key();
            let dialer_handle = context.child("dialer").spawn(move |context| async move {
                dialer_handshake
                    .dial(
                        context,
                        NAMESPACE,
                        MAX_MESSAGE_SIZE,
                        listener_public_key.clone(),
                        dialed,
                        dialer_stream,
                        dialer_sink,
                    )
                    .await
            });

            // The listener verifies the first signed message, so its error is the informative one.
            let (peer, _, mut listener_sender, mut listener_receiver) =
                listener_handle.await.unwrap()?;
            assert_eq!(peer, dialer_signer.public_key());
            let (mut dialer_sender, mut dialer_receiver) = dialer_handle.await.unwrap()?;

            // Check delivery for matching record formats and rejection for mismatched formats.
            if records.0 == records.1 {
                // Verify that each sender's key matches the peer's receive key.
                dialer_sender.send(&b"hello"[..]).await.unwrap();
                assert_eq!(listener_receiver.recv().await.unwrap().coalesce(), b"hello");
                listener_sender.send(&b"world"[..]).await.unwrap();
                assert_eq!(dialer_receiver.recv().await.unwrap().coalesce(), b"world");
            } else {
                // Send enough V0 bytes to reach V1 header authentication.
                let (sender, receiver) = if records.0 == cups::Version::V0 {
                    (&mut dialer_sender, &mut listener_receiver)
                } else {
                    (&mut listener_sender, &mut dialer_receiver)
                };
                sender.send(&b"hello"[..]).await.unwrap();
                assert!(matches!(
                    receiver.recv().await,
                    Err(cups::Error::OpenFailed)
                ));
            }
            Ok(())
        })
    }

    /// Checks that mismatched SAKE versions fail, with `UnacceptedScheme` when the listener runs
    /// another scheme than the dialer claims and with `InvalidSignature` otherwise, while matching
    /// versions establish streams that accept matching CUPS records and reject V0 records at V1
    /// receivers.
    #[test]
    fn test_versions() {
        // Each SAKE version with a record version, and the scheme byte its dialer claims.
        let versions = [
            ((sake::Version::V0, cups::Version::V0), None),
            ((sake::Version::V0, cups::Version::V1), None),
            ((sake::Version::V1, cups::Version::V0), None),
            ((sake::Version::V1, cups::Version::V1), None),
            ((sake::Version::V2(0), cups::Version::V0), Some(0)),
            ((sake::Version::V2(0), cups::Version::V1), Some(0)),
            ((sake::Version::V2(1), cups::Version::V1), Some(1)),
        ];
        for (dialer, claimed) in versions {
            for (listener, accepted) in versions {
                let result = connect_with(dialer, listener);

                // The claim the listener refused, if it refused one.
                let refused = match &result {
                    Err(Error::UnacceptedScheme(claim)) => Some(*claim),
                    _ => None,
                };

                // Equal versions connect. A claim the listener does not run is refused by
                // name, and a version it runs under the same claim fails its signature.
                if dialer.0 == listener.0 {
                    result.unwrap();
                } else if claimed != accepted {
                    assert_eq!(
                        refused,
                        Some(claimed),
                        "{dialer:?} -> {listener:?}: {result:?}"
                    );
                } else {
                    assert!(
                        matches!(
                            result,
                            Err(Error::HandshakeError(HandshakeError::InvalidSignature))
                        ),
                        "{dialer:?} -> {listener:?}: {result:?}"
                    );
                }
            }
        }
    }

    /// Checks that a listener that accepts several suites from a peer runs the one the dialer
    /// used and returns it.
    #[test]
    fn test_listener_runs_the_upgraded_suite_the_dialer_used() {
        type Versions = (sake::Version, cups::Version);
        const OLD: Versions = (sake::Version::V0, cups::Version::V0);
        const NEW: Versions = (sake::Version::V1, cups::Version::V1);
        const KEYED_V2: Versions = (sake::Version::V2(0), cups::Version::V1);
        let cases: [(Versions, &[Versions]); 7] = [
            (NEW, &[NEW, OLD]),
            (OLD, &[NEW, OLD]),
            (OLD, &[OLD, NEW]),
            (KEYED_V2, &[KEYED_V2, NEW]),
            (KEYED_V2, &[NEW, KEYED_V2]),
            (NEW, &[KEYED_V2, NEW]),
            (NEW, &[NEW, KEYED_V2]),
        ];

        for (dialed, accepted) in cases {
            let dialer = PrivateKey::from_seed(42);
            let listener = PrivateKey::from_seed(24);
            let accepted: Vec<_> = accepted
                .iter()
                .map(|(sake, cups)| suite(*sake, *cups))
                .collect();
            let dialed = suite(dialed.0, dialed.1);
            let (peer, used, delivered) = upgrade(
                upgrader(dialer.clone()),
                listener.public_key(),
                dialed.clone(),
                upgrader(listener),
                accepted.clone(),
            );
            assert_eq!(peer, dialer.public_key());
            assert_eq!(used, dialed, "{dialed:?} of {accepted:?}");

            // Records pass in both directions only if both sides frame them alike.
            delivered.unwrap();
        }
    }

    /// Checks that SAKE V1 does not bind the record version. A listener that accepts the dialer at
    /// CUPS V1 and then at CUPS V0 returns the first suite to a dialer that ran CUPS V0, and the
    /// first record fails with `OpenFailed`.
    #[test]
    fn test_v1_does_not_bind_the_record_version() {
        let dialer = PrivateKey::from_seed(42);
        let listener = PrivateKey::from_seed(24);
        let keyed = |version| suite(V1, version);
        let (_, used, delivered) = upgrade(
            upgrader(dialer),
            listener.public_key(),
            keyed(cups::Version::V0),
            upgrader(listener),
            vec![keyed(cups::Version::V1), keyed(cups::Version::V0)],
        );
        assert_eq!(used, keyed(cups::Version::V1));
        assert!(matches!(delivered, Err(cups::Error::OpenFailed)));
    }

    /// Checks that a relay cannot move a dialer between V1 and V2 by removing or adding the scheme
    /// byte of the prelude. Both peers are named by their keys, and the listener accepts the
    /// dialer at V2 with scheme 7 and at V1, so each rewritten claim reaches a suite. The `Syn`
    /// the dialer signed under the other version fails there.
    #[rstest]
    #[case::removed(V2(7), false)]
    #[case::added(V1, true)]
    fn test_a_relay_cannot_change_the_version(#[case] dialed: sake::Version, #[case] add: bool) {
        let dialer = PrivateKey::from_seed(42);
        let listener = PrivateKey::from_seed(24);
        let keyed = |version| Suite::keyed::<PublicKey, _>(X25519, version);
        let (dialing, listened) = relayed(
            sake_handshake(dialer.public_key(), dialer),
            listener.public_key(),
            keyed(dialed),
            sake_handshake(listener.public_key(), listener),
            vec![keyed(V2(7)), keyed(V1)],
            move |prelude| {
                if add {
                    assert_eq!(prelude.len(), PublicKey::SIZE);
                    prelude.push(7);
                } else {
                    assert_eq!(prelude.pop(), Some(7));
                }
            },
        );
        assert!(dialing.is_err());
        assert!(matches!(
            listened,
            Err(Error::HandshakeError(HandshakeError::InvalidSignature))
        ));
    }

    /// Checks that the prelude bound is a name and a scheme byte, saturated at the u32 bound, so
    /// a name of u32::MAX bytes keeps the bound it has under V0 and V1.
    #[test]
    fn test_claim_bound() {
        struct Huge;

        impl FixedSize for Huge {
            const SIZE: usize = u32::MAX as usize;
        }

        assert_eq!(
            claim_bound::<PublicKey>(),
            u32::try_from(PublicKey::SIZE + 1).unwrap()
        );
        assert_eq!(claim_bound::<Huge>(), u32::MAX);
    }

    /// Checks that a prelude decodes as a name alone or a name and a scheme byte, and that one of
    /// any other length fails without a panic.
    #[test]
    fn test_recv_claim_checks_the_length() {
        // One byte more than the frame bound.
        const LONG: usize = PublicKey::SIZE + 2;

        deterministic::Runner::default().start(|_| async move {
            let key = PrivateKey::from_seed(0).public_key();
            for len in 0..=LONG {
                // Send a name cut or padded to `len` bytes.
                let (mut sink, mut stream) = mocks::Channel::init();
                let mut prelude = key.encode().to_vec();
                prelude.resize(len, 9);
                send_frame(&mut sink, prelude, u32::MAX).await.unwrap();

                // Only a name, or a name and one more byte, decodes.
                let result = recv_claim::<PublicKey, _>(&mut stream).await;
                match len.checked_sub(PublicKey::SIZE) {
                    Some(0) => assert_eq!(result.unwrap(), (key.clone(), None)),
                    Some(1) => assert_eq!(result.unwrap(), (key.clone(), Some(9))),
                    Some(_) => assert!(matches!(
                        result,
                        Err(Error::Frame(FrameError::RecvTooLarge(LONG)))
                    )),
                    None => assert!(matches!(result, Err(Error::UnableToDecode(_)))),
                }
            }
        });
    }

    /// Checks that a peer is authenticated under the key its suite carries and never under its
    /// name. Both peers are named by plain bytes. The handshake succeeds when each side registers
    /// the key the other holds, and fails when the listener registers another key for the
    /// dialer's name.
    #[test]
    fn test_peer_is_verified_under_its_suite_key() {
        for registered in [true, false] {
            verify_under_suite_key(registered);
        }
    }

    /// Runs one handshake between peers named by plain bytes, where the listener registers the
    /// dialer's key for the dialer's name only if `registered`.
    fn verify_under_suite_key(registered: bool) {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            // Name both peers by digests that are not keys.
            let named = |seed: u64| {
                let signer = PrivateKey::from_seed(seed);
                let name = Sha256::hash(&[&seed.to_be_bytes()]);
                let upgrader: Cups<_, ChaCha20Poly1305> =
                    Cups::new(sake_handshake(name, signer.clone()));
                (name, signer.public_key(), upgrader)
            };
            let (dialer_name, dialer_key, dialer) = named(42);
            let (listener_name, listener_key, listener) = named(24);
            let (dialer_sink, listener_stream) = mocks::Channel::init();
            let (listener_sink, dialer_stream) = mocks::Channel::init();

            // The listener registers a key for the name the dialer claims.
            let accepted = if registered {
                dialer_key
            } else {
                PrivateKey::from_seed(7).public_key()
            };
            let listening = context.child("listener").spawn(move |context| async move {
                listener
                    .listen(
                        context,
                        NAMESPACE,
                        MAX_MESSAGE_SIZE,
                        |name| async move {
                            assert_eq!(name, dialer_name);
                            vec![SakeCupsSuite::named(accepted, X25519, 0, cups::Version::V1)]
                        },
                        listener_stream,
                        listener_sink,
                    )
                    .await
            });
            let dialed = dialer
                .dial(
                    context.child("dialer"),
                    NAMESPACE,
                    MAX_MESSAGE_SIZE,
                    listener_name,
                    SakeCupsSuite::named(listener_key, X25519, 0, cups::Version::V1),
                    dialer_stream,
                    dialer_sink,
                )
                .await;
            let listened = listening.await.unwrap();
            if !registered {
                assert!(dialed.is_err());
                assert!(matches!(
                    listened,
                    Err(Error::HandshakeError(HandshakeError::InvalidSignature))
                ));
                return;
            }

            // The listener returns the name the dialer claimed, and records pass.
            let (mut dialer_sender, _) = dialed.unwrap();
            let (peer, _, _, mut listener_receiver) = listened.unwrap();
            assert_eq!(peer, dialer_name);
            dialer_sender.send(&b"hello"[..]).await.unwrap();
            assert_eq!(listener_receiver.recv().await.unwrap().coalesce(), b"hello");
        });
    }

    /// Returns the name that is the encoding of the key of `signer`.
    fn key_name(signer: &PrivateKey) -> Digest {
        Digest::decode(signer.public_key().encode()).unwrap()
    }

    /// Returns a name that is not the encoding of a key.
    fn label() -> Digest {
        (0u64..)
            .map(|seed| Sha256::hash(&[&seed.to_be_bytes()]))
            .find(|name| decode_key::<PublicKey>(name.as_ref()).is_err())
            .unwrap()
    }

    /// Checks the version each pairing of names runs. A version that leaves names out runs only
    /// between two peers named by their keys, and a label runs V2 whatever is registered. Checks
    /// that the version asks whether the local peer is named by its key only when the answer
    /// decides.
    #[rstest]
    #[case(true, Kind::Keyed { version: V0 }, Some(V0), 1)]
    #[case(true, Kind::Keyed { version: V1 }, Some(V1), 1)]
    #[case(true, Kind::Keyed { version: V2(3) }, Some(V2(3)), 0)]
    #[case(true, Kind::Named { key: PrivateKey::from_seed(0).public_key(), scheme: 5 }, Some(V2(5)), 0)]
    #[case(false, Kind::Keyed { version: V0 }, None, 1)]
    #[case(false, Kind::Keyed { version: V1 }, None, 1)]
    #[case(false, Kind::Keyed { version: V2(4) }, Some(V2(4)), 0)]
    #[case(false, Kind::Named { key: PrivateKey::from_seed(0).public_key(), scheme: 5 }, Some(V2(5)), 0)]
    fn test_version(
        #[case] keyed: bool,
        #[case] suite: Kind<PublicKey>,
        #[case] expected: Option<sake::Version>,
        #[case] asked: usize,
    ) {
        let mut calls = 0;
        let version = suite
            .version(|| {
                calls += 1;
                keyed
            })
            .ok();
        assert_eq!(version, expected);
        assert_eq!(calls, asked);
    }

    /// Checks that a name yields a key only if the key encodes back to the name. `Lenient`
    /// ignores the top bit of its one byte, so two names decode to each value.
    #[test]
    fn test_decode_key_rejects_a_second_encoding() {
        #[derive(Debug, PartialEq)]
        struct Lenient(u8);

        impl Write for Lenient {
            fn write(&self, buf: &mut impl BufMut) {
                self.0.write(buf);
            }
        }

        impl Read for Lenient {
            type Cfg = ();

            fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
                Ok(Self(u8::read(buf)? & 0x7f))
            }
        }

        impl FixedSize for Lenient {
            const SIZE: usize = 1;
        }

        assert_eq!(decode_key::<Lenient>(&[0x01]).unwrap(), Lenient(0x01));
        assert!(matches!(
            decode_key::<Lenient>(&[0x81]),
            Err(CodecError::Invalid("Suite", _))
        ));
    }

    /// Checks that a keyed suite takes the key from the name and fails on a name that is not a
    /// key, while a named suite takes the key it carries under any name.
    #[test]
    fn test_suite_key() {
        let key = PrivateKey::from_seed(1).public_key();
        let other = PrivateKey::from_seed(2).public_key();
        let keyed = Kind::<PublicKey>::Keyed { version: V1 };
        assert_eq!(decode_key::<PublicKey>(&key.encode()).unwrap(), key);
        assert_eq!(keyed.version(|| true).unwrap(), V1);
        assert!(decode_key::<PublicKey>(label().as_ref()).is_err());
        let labeled = Kind::Named {
            key: other,
            scheme: 0,
        };
        assert_eq!(labeled.version(|| true).unwrap(), V2(0));
        assert_eq!(labeled.version(|| false).unwrap(), V2(0));
    }

    /// Checks that two peers named by their keys connect under V0, and that any pair with a
    /// peer named by a label (or non-key name type) connects under an explicit V2 scheme and
    /// rejects V0/V1.
    #[rstest]
    #[case(false, false)]
    #[case(true, false)]
    #[case(false, true)]
    #[case(true, true)]
    fn test_names_bound_the_version(#[case] dialer_labeled: bool, #[case] listener_labeled: bool) {
        if !dialer_labeled && !listener_labeled {
            let dialer = PrivateKey::from_seed(42);
            let listener = PrivateKey::from_seed(24);
            let keyed = Suite::keyed::<PublicKey, _>(X25519, V0);
            let (dialed, listened) = handshake(
                sake_handshake(dialer.public_key(), dialer.clone()),
                listener.public_key(),
                keyed.clone(),
                sake_handshake(listener.public_key(), listener),
                vec![keyed.clone()],
            );
            let (name, suite, transcript) = listened.unwrap();
            assert_eq!(name, dialer.public_key());
            assert_eq!(suite, keyed);
            assert_eq!(dialed.unwrap().summarize(), transcript.summarize());

            // A non-key name type (Digest) carrying key bytes still completes transport V0
            // (for lookup rollouts), while legacy record sign/verify reject the mismatched type.
            let dialer = PrivateKey::from_seed(42);
            let listener = PrivateKey::from_seed(24);
            let dialer_sake = sake_handshake(key_name(&dialer), dialer.clone());
            assert!(dialer_sake.sign(&keyed, NAMESPACE, b"msg").is_none());
            let (dialed, listened) = handshake(
                dialer_sake,
                key_name(&listener),
                keyed.clone(),
                sake_handshake(key_name(&listener), listener),
                vec![keyed.clone()],
            );
            let (name, suite, transcript) = listened.unwrap();
            assert_eq!(name, key_name(&dialer));
            assert_eq!(suite, keyed);
            assert_eq!(dialed.unwrap().summarize(), transcript.summarize());
            return;
        }

        let peer = |seed: u64, labeled: bool| {
            let signer = PrivateKey::from_seed(seed);
            let name = if labeled {
                Sha256::hash(&[&seed.to_be_bytes()])
            } else {
                key_name(&signer)
            };
            let suite = if labeled {
                Suite::named(signer.public_key(), X25519, 7)
            } else {
                Suite::keyed::<PublicKey, _>(X25519, V2(7))
            };
            (name, sake_handshake(name, signer), suite)
        };
        let (dialer_name, dialer, accepted) = peer(42, dialer_labeled);
        let (listener_name, listener, dialed) = peer(24, listener_labeled);

        // The listener returns the dialer's name and suite, and both sides hold one transcript.
        let (dialed, listened) = handshake(
            dialer,
            listener_name,
            dialed,
            listener,
            vec![accepted.clone()],
        );
        let (name, suite, transcript) = listened.unwrap();
        assert_eq!(name, dialer_name);
        assert_eq!(suite, accepted);
        assert_eq!(dialed.unwrap().summarize(), transcript.summarize());

        // A peer named by a label rejects a keyed suite at V0.
        if dialer_labeled && !listener_labeled {
            let (_, dialer, _) = peer(42, true);
            let (listener_name, listener, _) = peer(24, false);
            let (dialed, _) = handshake(
                dialer,
                listener_name,
                Suite::keyed::<PublicKey, _>(X25519, V0),
                listener,
                vec![accepted],
            );
            assert!(matches!(dialed, Err(Error::UnableToDecode(_))));
        }
    }

    /// Checks that peers named by their keys must still register the same version.
    #[test]
    fn test_keyed_peers_must_agree_on_a_version() {
        let dialer = PrivateKey::from_seed(42);
        let listener = PrivateKey::from_seed(24);
        let (dialed, listened) = handshake(
            sake_handshake(dialer.public_key(), dialer),
            listener.public_key(),
            Suite::keyed::<PublicKey, _>(X25519, V0),
            sake_handshake(listener.public_key(), listener),
            vec![Suite::keyed::<PublicKey, _>(X25519, V1)],
        );
        assert!(dialed.is_err());
        assert!(matches!(
            listened,
            Err(Error::HandshakeError(HandshakeError::InvalidSignature))
        ));
    }

    /// Checks that a listener rejects a keyed suite for a dialer whose name is not a key, and
    /// selects a V2 suite that carries the key when the dialer claims its scheme.
    #[rstest]
    #[case(false)]
    #[case(true)]
    fn test_listener_rejects_a_keyed_suite_for_a_label(#[case] registered: bool) {
        let dialer = PrivateKey::from_seed(42);
        let listener = PrivateKey::from_seed(24);
        let labeled = Suite::named(dialer.public_key(), X25519, 0);
        let accepted = if registered {
            vec![Suite::keyed::<PublicKey, _>(X25519, V0), labeled.clone()]
        } else {
            vec![Suite::keyed::<PublicKey, _>(X25519, V2(0))]
        };
        let (dialed, listened) = handshake(
            sake_handshake(label(), dialer),
            key_name(&listener),
            Suite::keyed::<PublicKey, _>(X25519, V2(0)),
            sake_handshake(key_name(&listener), listener),
            accepted,
        );
        if registered {
            dialed.unwrap();
            assert_eq!(listened.unwrap().1, labeled);
        } else {
            assert!(dialed.is_err());
            assert!(matches!(listened, Err(Error::UnableToDecode(_))));
        }
    }

    /// Checks that a dial under a keyed suite to a name that is not a key fails before it sends
    /// anything.
    #[test]
    fn test_dial_rejects_a_keyed_suite_for_a_label() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let (mut dialer_sink, mut listener_stream) = mocks::Channel::init();
            let (_listener_sink, mut dialer_stream) = mocks::Channel::init();
            let signer = PrivateKey::from_seed(42);
            let dialed = sake_handshake(key_name(&signer), signer)
                .dial(
                    context,
                    NAMESPACE,
                    label(),
                    Suite::keyed::<PublicKey, _>(X25519, V2(0)),
                    &mut dialer_stream,
                    &mut dialer_sink,
                )
                .await;
            assert!(matches!(dialed, Err(Error::UnableToDecode(_))));

            // The dial wrote nothing, so once its sink closes the listener reads nothing.
            drop(dialer_sink);
            assert!(listener_stream.recv(1).await.is_err());
        });
    }

    /// Checks that the listener decrypts each record in place, inside the buffer its stream read
    /// returned.
    #[test]
    fn test_recv_decrypts_unique_frame_in_place() -> Result<(), Box<dyn std::error::Error>> {
        for cups in [cups::Version::V0, cups::Version::V1] {
            let executor = deterministic::Runner::default();
            executor.start(|context| async move {
                let dialer_signer = PrivateKey::from_seed(42);
                let listener_signer = PrivateKey::from_seed(24);

                let (dialer_sink, listener_stream) = mocks::Channel::init();
                let (listener_sink, dialer_stream) = mocks::Channel::init();

                let last_alloc = Arc::new(Mutex::new(0..0));
                let listener_stream = OwnedStream {
                    inner: listener_stream,
                    last_alloc: last_alloc.clone(),
                };

                let dialer_handshake = upgrader(dialer_signer);
                let listener_handshake = upgrader(listener_signer.clone());

                let listener_handle = context.child("listener").spawn(move |context| async move {
                    Timeout::new(listener_handshake, Duration::from_secs(1))
                        .listen(
                            context,
                            NAMESPACE,
                            MAX_MESSAGE_SIZE,
                            |_: PublicKey| async move { vec![suite(V1, cups)] },
                            listener_stream,
                            listener_sink,
                        )
                        .await
                });

                let (mut dialer_sender, _dialer_receiver) =
                    Timeout::new(dialer_handshake, Duration::from_secs(1))
                        .dial(
                            context,
                            NAMESPACE,
                            MAX_MESSAGE_SIZE,
                            listener_signer.public_key(),
                            suite(V1, cups),
                            dialer_stream,
                            dialer_sink,
                        )
                        .await?;

                let (_, _, _, mut listener_receiver) = listener_handle.await.unwrap()?;

                // Buffer both records so V0 also exercises in-place decryption of a frame sliced
                // past its length prefix.
                dialer_sender.send(&b"hello"[..]).await?;
                dialer_sender.send(&b"world"[..]).await?;

                for expected in [&b"hello"[..], &b"world"[..]] {
                    let received = listener_receiver.recv().await?;
                    let plaintext = received.as_single().expect("single buffer expected");
                    let ptr = plaintext.as_ref().as_ptr() as usize;
                    assert!(
                        last_alloc.lock().contains(&ptr),
                        "plaintext should reuse the received frame buffer"
                    );
                    assert_eq!(plaintext.as_ref(), expected);
                }
                Ok::<_, Box<dyn std::error::Error>>(())
            })?;
        }
        Ok(())
    }

    /// Checks that `send_many` sends a nonempty batch as one chunk in one sink call, and makes no
    /// sink call for an empty batch.
    #[test]
    fn test_send_many_sends_batch_in_one_chunk() -> Result<(), Box<dyn std::error::Error>> {
        for cups in [cups::Version::V0, cups::Version::V1] {
            let executor = deterministic::Runner::default();
            executor.start(|context| async move {
                let dialer_signer = PrivateKey::from_seed(42);
                let listener_signer = PrivateKey::from_seed(24);

                // Size the dialer-to-listener channel to hold the largest batch, so `send_many`
                // returns before the listener reads.
                let (dialer_sink, listener_stream) = mocks::Channel::init_with_buffer_size(1 << 20);
                let (listener_sink, dialer_stream) = mocks::Channel::init();
                let sends = Arc::new(AtomicUsize::new(0));
                let chunk_counts = Arc::new(Mutex::new(Vec::new()));

                let dialer_handshake = upgrader(dialer_signer.clone());
                let listener_handshake = upgrader(listener_signer.clone());

                let listener_handle = context.child("listener").spawn(move |context| async move {
                    Timeout::new(listener_handshake, Duration::from_secs(1))
                        .listen(
                            context,
                            NAMESPACE,
                            MAX_MESSAGE_SIZE,
                            |_: PublicKey| async move { vec![suite(V1, cups)] },
                            listener_stream,
                            listener_sink,
                        )
                        .await
                });

                let (mut dialer_sender, _dialer_receiver) =
                    Timeout::new(dialer_handshake, Duration::from_secs(1))
                        .dial(
                            context,
                            NAMESPACE,
                            MAX_MESSAGE_SIZE,
                            listener_signer.public_key(),
                            suite(V1, cups),
                            dialer_stream,
                            CountingSink::new(dialer_sink, sends.clone(), chunk_counts.clone()),
                        )
                        .await?;

                let (_listener_peer, _, _listener_sender, mut listener_receiver) =
                    listener_handle.await.unwrap()?;

                // Send batches of zero through nine 60,000-byte messages, so the largest batches
                // are several times the message limit.
                const PAYLOAD_LEN: usize = 60_000;
                for count in 0..=9usize {
                    sends.store(0, Ordering::Relaxed);
                    chunk_counts.lock().clear();
                    dialer_sender
                        .send_many(
                            (0..count).map(|index| IoBuf::from(vec![index as u8; PAYLOAD_LEN])),
                        )
                        .await?;

                    if count == 0 {
                        assert_eq!(sends.load(Ordering::Relaxed), 0);
                        assert!(chunk_counts.lock().is_empty());
                    } else {
                        assert_eq!(sends.load(Ordering::Relaxed), 1);
                        assert_eq!(*chunk_counts.lock(), vec![1]);
                    }
                    for index in 0..count {
                        let expected = vec![index as u8; PAYLOAD_LEN];
                        assert_eq!(
                            listener_receiver.recv().await?.coalesce(),
                            expected.as_slice()
                        );
                    }
                }
                Ok::<_, Box<dyn std::error::Error>>(())
            })?;
        }
        Ok(())
    }

    /// Checks that `send_many` rejects a batch with an oversized message before sending or sealing
    /// any of it, leaving the sender usable.
    #[test]
    fn test_send_many_too_large_preserves_sender_state() -> Result<(), Box<dyn std::error::Error>> {
        for cups in [cups::Version::V0, cups::Version::V1] {
            let executor = deterministic::Runner::default();
            executor.start(|context| async move {
                let dialer_signer = PrivateKey::from_seed(42);
                let listener_signer = PrivateKey::from_seed(24);

                let (dialer_sink, listener_stream) = mocks::Channel::init();
                let (listener_sink, dialer_stream) = mocks::Channel::init();
                let sends = Arc::new(AtomicUsize::new(0));
                let chunk_counts = Arc::new(Mutex::new(Vec::new()));

                let dialer_handshake = upgrader(dialer_signer.clone());
                let listener_handshake = upgrader(listener_signer.clone());

                let listener_handle = context.child("listener").spawn(move |context| async move {
                    Timeout::new(listener_handshake, Duration::from_secs(1))
                        .listen(
                            context,
                            NAMESPACE,
                            MAX_MESSAGE_SIZE,
                            |_: PublicKey| async move { vec![suite(V1, cups)] },
                            listener_stream,
                            listener_sink,
                        )
                        .await
                });

                let (mut dialer_sender, _dialer_receiver) =
                    Timeout::new(dialer_handshake, Duration::from_secs(1))
                        .dial(
                            context,
                            NAMESPACE,
                            MAX_MESSAGE_SIZE,
                            listener_signer.public_key(),
                            suite(V1, cups),
                            dialer_stream,
                            CountingSink::new(dialer_sink, sends.clone(), chunk_counts.clone()),
                        )
                        .await?;

                let (_listener_peer, _, _listener_sender, mut listener_receiver) =
                    listener_handle.await.unwrap()?;

                // Discard the counts from the handshake frames.
                sends.store(0, Ordering::Relaxed);
                chunk_counts.lock().clear();

                // Reject a batch whose second message exceeds the limit.
                let valid = vec![7u8; 32];
                let oversized = vec![9u8; MAX_MESSAGE_SIZE as usize + 1];
                assert!(matches!(
                    dialer_sender
                        .send_many(vec![
                            IoBufs::from(IoBuf::from(valid)),
                            IoBufs::from(IoBuf::from(oversized)),
                        ])
                        .await,
                    Err(cups::Error::SendTooLarge(_))
                ));

                assert_eq!(sends.load(Ordering::Relaxed), 0);
                assert!(chunk_counts.lock().is_empty());

                // The next record opens, so the rejected batch sealed nothing.
                let recovered = b"recovered";
                dialer_sender.send(&recovered[..]).await?;
                assert_eq!(sends.load(Ordering::Relaxed), 1);
                assert_eq!(listener_receiver.recv().await?.coalesce(), recovered);
                Ok::<_, Box<dyn std::error::Error>>(())
            })?;
        }
        Ok(())
    }

    /// Checks that the listener bounds the unauthenticated name frame by N::SIZE + 1, a name and a
    /// scheme byte, instead of `max_message_size`.
    #[test]
    fn test_listen_rejects_oversized_fixed_size_name_frame() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let dialer_signer = PrivateKey::from_seed(42);
            let listener_signer = PrivateKey::from_seed(24);
            let peer = dialer_signer.public_key();

            let (mut dialer_sink, listener_stream) = mocks::Channel::init();
            let (listener_sink, _dialer_stream) = mocks::Channel::init();

            // Even with a large application limit, the listener should bound the
            // unauthenticated name frame to N::SIZE + 1.
            let listener_handshake = upgrader(listener_signer);
            let max_message_size = 1024 * 1024;

            // Advertise a frame of N::SIZE + 2 bytes, one more than the bound, and send no payload.
            // Comparing against `max_message_size` alone would accept it.
            let size = u32::try_from(peer.encode().len() + 2).unwrap();
            dialer_sink
                .send(IoBuf::from(UInt(size).encode()))
                .await
                .unwrap();

            let result = Timeout::new(listener_handshake, Duration::from_secs(1))
                .listen(
                    context,
                    NAMESPACE,
                    max_message_size,
                    |_: PublicKey| async move { vec![suite(V1, cups::Version::V1)] },
                    listener_stream,
                    listener_sink,
                )
                .await;

            // The listener should reject immediately on the fixed-size bound
            // instead of waiting for more bytes or allocating for the larger
            // application limit.
            assert!(matches!(
                result,
                Err(TimeoutError::Upgrade(Error::Frame(FrameError::RecvTooLarge(n))))
                    if n == peer.encode().len() + 2
            ));
        });
    }

    /// Checks that the dialer bounds the SynAck frame by its fixed size instead of
    /// `max_message_size`.
    #[test]
    fn test_dial_rejects_oversized_fixed_size_syn_ack_frame() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let dialer_signer = PrivateKey::from_seed(42);
            let listener_signer = PrivateKey::from_seed(24);

            let (dialer_sink, _listener_stream) = mocks::Channel::init();
            let (mut listener_sink, dialer_stream) = mocks::Channel::init();

            // Use a large application limit to make sure this path is guarded by
            // the fixed SynAck size rather than by post-handshake settings.
            let dialer_handshake = upgrader(dialer_signer.clone());
            let max_message_size = 1024 * 1024;

            // Build a valid SynAck only to derive its true encoded size for the
            // oversized prefix we inject below.
            let listener_public_key = listener_signer.public_key();
            let dialer_name = dialer_handshake.name().encode();
            let listener_name = listener_public_key.encode();
            let (now, ok_timestamps) = window(
                &context,
                dialer_handshake.handshake.synchrony_bound,
                dialer_handshake.handshake.max_handshake_age,
            );
            let dialer_context = Context::<_, _, X25519>::new(
                NAMESPACE,
                now,
                ok_timestamps.clone(),
                dialer_signer.clone(),
                listener_public_key.clone(),
                sake::Version::V1,
            );
            let listener_context = Context::<_, _, X25519>::new(
                NAMESPACE,
                now,
                ok_timestamps,
                listener_signer.clone(),
                dialer_handshake.name(),
                sake::Version::V1,
            );
            let (_, syn) = dial_start(
                context.child("dialer"),
                dialer_context,
                Names::new(&dialer_name, &listener_name),
            );
            let (_, syn_ack) = listen_start(
                context.child("listener"),
                listener_context,
                Names::new(&listener_name, &dialer_name),
                syn,
            )
            .expect("mock handshake should produce a valid syn_ack");

            // Send only a length prefix that claims a frame one byte larger than
            // the fixed SynAck encoding.
            listener_sink
                .send(oversized_handshake_prefix(&syn_ack))
                .await
                .unwrap();

            let result = Timeout::new(dialer_handshake, Duration::from_secs(1))
                .dial(
                    context,
                    NAMESPACE,
                    max_message_size,
                    listener_public_key.clone(),
                    suite(V1, cups::Version::V1),
                    dialer_stream,
                    dialer_sink,
                )
                .await;

            // The dialer should reject on the fixed handshake bound before any
            // larger application-sized receive path is considered.
            assert!(matches!(
                result,
                Err(TimeoutError::Upgrade(Error::Frame(FrameError::RecvTooLarge(n))))
                    if n == syn_ack.encode().len() + 1
            ));
        });
    }
}
