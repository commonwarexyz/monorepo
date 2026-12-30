use crate::{
    Admission, Secret,
    utils::codec::{Error as FrameError, recv_frame, send_frame},
};
use commonware_codec::{
    Buf, CodecFixedShared, Copying, DecodeExt, Encode, EncodeShared, Error as CodecError,
    FixedSize, Read, ReadExt as _, Write,
};
use commonware_cryptography::{
    Blake3, Kem, PublicKey, Signer, Verifier,
    handshake::sake::{
        Context, Error as HandshakeError, Exchange, Names, Syn, SynAck, Version, dial_end,
        dial_start, listen_end, listen_start,
    },
    transcript::{self, Hasher, Summary, Transcript},
};
use commonware_formatting::hex;
use commonware_parallel::{Sequential, Strategy};
use commonware_runtime::{Buf as _, BufMut, Clock, IoBuf, IoBufMut, IoBufs, Sink, Stream};
use commonware_utils::{DurationExt, NonEmptyBytes, SystemTimeExt};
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
    #[error("no configuration or held key runs the suite")]
    Unsupported,
    #[error("no accepted suite runs the claimed scheme: {0:?}")]
    UnacceptedScheme(Option<u8>),
    #[error("no accepted suite with the claimed scheme gives the claimed dialer key")]
    UnacceptedKey,
    #[error("no admitted pair names the claimed listener key")]
    UnacceptedPair,
    #[error("no signer holds the claimed listener key")]
    UnheldKey,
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

/// SAKE versions supported by [Keyed] entries.
///
/// V0 and V1 leave names out of the transcript. Each peer's name must encode its public key.
/// [Version::V2] commits both names and requires a [Named] entry that supplies each peer's key,
/// even when the name already encodes it.
///
/// ```
/// use commonware_cryptography::{Blake3, Signer as _, ed25519};
/// use commonware_parallel::Sequential;
/// use commonware_stream::sake::{self, Identity, Sake};
/// use std::time::Duration;
///
/// let signer = ed25519::PrivateKey::from_seed(0);
/// let identity = Identity::new(signer.public_key()).with::<Blake3>(signer, sake::X25519);
/// let handshake: Sake<_> = Sake::new(
///     identity,
///     Duration::from_secs(5),
///     Duration::from_secs(10),
///     Sequential,
/// );
/// let _ = handshake.keyed::<ed25519::PublicKey, _, Blake3>(sake::X25519, sake::KeyedVersion::V1);
/// ```
///
/// A [Keyed] entry cannot use [Version::V2].
///
/// ```compile_fail
/// use commonware_cryptography::{Blake3, Signer as _, ed25519};
/// use commonware_parallel::Sequential;
/// use commonware_stream::sake::{self, Identity, Sake};
/// use std::time::Duration;
///
/// let signer = ed25519::PrivateKey::from_seed(0);
/// let identity = Identity::new(signer.public_key()).with::<Blake3>(signer, sake::X25519);
/// let handshake: Sake<_> = Sake::new(
///     identity,
///     Duration::from_secs(5),
///     Duration::from_secs(10),
///     Sequential,
/// );
/// let _ = handshake.keyed::<ed25519::PublicKey, _, Blake3>(sake::X25519, sake::Version::V2(1));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub enum KeyedVersion {
    /// [Version::V0].
    V0,

    /// [Version::V1].
    V1,
}

impl KeyedVersion {
    /// Returns this version as a SAKE [Version].
    const fn version(self) -> Version {
        match self {
            Self::V0 => Version::V0,
            Self::V1 => Version::V1,
        }
    }
}

impl From<KeyedVersion> for Version {
    fn from(keyed: KeyedVersion) -> Self {
        keyed.version()
    }
}

/// How a peer is named under a SAKE configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Kind<P> {
    /// The peer is named by the key it holds, so the suite carries no key.
    Keyed { version: KeyedVersion },

    /// The peer's name is a label for `key`, run at SAKE V2 with `scheme`.
    Named { key: P, scheme: u8 },
}

impl<P> Kind<P> {
    /// Returns the SAKE V2 scheme byte of this suite kind, or `None` for V0 and V1.
    const fn scheme(&self) -> Option<u8> {
        match self {
            Self::Keyed { .. } => None,
            Self::Named { scheme, .. } => Some(*scheme),
        }
    }

    /// Returns the SAKE version this suite kind runs.
    const fn version(&self) -> Version {
        match self {
            Self::Keyed { version } => version.version(),
            Self::Named { scheme, .. } => Version::V2(*scheme),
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

/// Identifies a SAKE configuration by public key type, exchange and transcript hasher.
#[derive(Clone, Copy)]
struct Id {
    types: TypeId,
    key: &'static str,
    exchange: &'static str,
    hasher: &'static str,
}

impl Id {
    fn of<P: 'static, K: 'static, H: Hasher>() -> Self {
        Self {
            types: TypeId::of::<(P, K, H)>(),
            key: type_name::<P>(),
            exchange: type_name::<K>(),
            hasher: type_name::<H>(),
        }
    }
}

/// How to run SAKE with one peer.
///
/// An [Entry](crate::Entry) creates a suite for each peer. The suite fixes the public key type,
/// exchange and transcript hasher and identifies the key the peer must hold.
///
/// ```text
///   entry   suite of a peer          version      key of the peer
///   -----   ----------------------   ----------   ------------------------
///   Keyed   its name and no key      V0 or V1     the key its name encodes
///   Named   its name and its key     V2(scheme)   the key the suite carries
/// ```
///
/// [Version::V0] and [Version::V1] commit both keys and omit the names. Each peer's name must
/// therefore encode its public key. [Version::V2] also commits both names and the scheme byte. A
/// V2 suite carries the peer's key even when its name encodes that key.
///
/// Peers must agree on the key type, exchange, transcript hasher and SAKE version. A relay that can
/// convert signatures between two keyed entries over the same key can hide a disagreement about
/// the entry ([Limits](Sake#limits)).
///
/// In V2 both peers must also agree on the scheme byte. It identifies the key type, exchange,
/// transcript hasher and record protocol in the application's registry. Rotating a key within an
/// entry keeps the same byte.
///
/// A suite also names a key of the local peer. An own suite is a suite that peers hold for the
/// local peer: a keyed one names the key the local name encodes, and a named one names its key.
/// [Sake] uses the own suite to select a signer from the local [Identity]. Each handshake
/// reports the own suite it used.
///
/// Two suites are equal when they select the same configuration and are of the same kind with
/// the same version, or the same key and scheme. One key of a peer has one suite under an entry.
#[derive(Clone)]
pub struct Suite {
    /// Configuration the suite selects.
    id: Id,

    /// How the peer is named.
    kind: Kind<Key>,
}

/// Namespace of the transcript that hashes a public key for a V2 claim.
const KEY_NAMESPACE: &[u8] = b"_COMMONWARE_STREAM_SAKE_KEY";

/// Returns the hash that names the public key with encoding `encoded` in a V2 claim: the summary
/// of a transcript that commits the encoding. The transcript uses the injective framing, as the
/// keys of different configurations differ in length.
fn key_hash<H: Hasher>(encoded: &[u8]) -> Summary {
    let mut transcript = Transcript::<H>::new(KEY_NAMESPACE, transcript::Version::V1);
    transcript.commit(encoded);
    transcript.summarize()
}

/// A public key of the configuration a suite selects, with its type erased.
#[derive(Clone)]
struct Key {
    /// The key, as the public key type of the configuration.
    typed: Arc<dyn Any + Send + Sync>,

    /// Encoding of the key. Equality compares it and `Debug` shows it.
    encoded: IoBuf,

    /// The [key_hash] of the encoding, computed once.
    hash: Summary,
}

impl Key {
    /// Returns `key` with its type erased, its encoding, and its hash.
    fn new<H: Hasher>(key: impl PublicKey) -> Self {
        let encoded = IoBuf::from(key.encode());
        Self {
            hash: key_hash::<H>(encoded.as_ref()),
            encoded,
            typed: Arc::new(key),
        }
    }
}

impl PartialEq for Key {
    fn eq(&self, other: &Self) -> bool {
        self.encoded == other.encoded
    }
}

impl Eq for Key {}

impl Suite {
    /// Builds a [Keyed] suite with hasher `H` without checking for a local signer.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn keyed<P: PublicKey, K: Kem, H: Hasher>(_kem: K, version: KeyedVersion) -> Self {
        Self::of::<P, K, H>(Kind::Keyed { version })
    }

    /// Builds a [Named] suite with hasher `H` without checking for a local signer.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn named<P: PublicKey, K: Exchange, H: Hasher>(key: P, _exchange: K, scheme: u8) -> Self {
        Self::of::<P, K, H>(Kind::Named {
            key: Key::new::<H>(key),
            scheme,
        })
    }

    /// Binds the peer key to the configuration of its entry.
    fn of<P: PublicKey, K: Exchange, H: Hasher>(kind: Kind<Key>) -> Self {
        Self {
            id: Id::of::<P, K, H>(),
            kind,
        }
    }

    /// Returns the SAKE V2 scheme byte of this suite, or `None` for V0 and V1.
    pub const fn scheme(&self) -> Option<u8> {
        self.kind.scheme()
    }

    /// Returns the key the peer named `peer` must hold under the configuration of `mode`.
    fn peer_key<M>(
        &self,
        mode: &dyn Mode<M>,
        peer: &[u8],
    ) -> Result<Arc<dyn Any + Send + Sync>, Error> {
        match &self.kind {
            Kind::Keyed { .. } => mode.decode_key(peer),
            Kind::Named { key, .. } => Ok(key.typed.clone()),
        }
    }

    /// Returns the encoding of the key this suite gives the peer named `name`. A keyed suite
    /// gives `name` itself, whether or not it is the encoding of a key.
    fn key<'a>(&'a self, name: &'a [u8]) -> &'a [u8] {
        match &self.kind {
            Kind::Keyed { .. } => name,
            Kind::Named { key, .. } => key.encoded.as_ref(),
        }
    }

    /// Returns the key and the scheme byte this suite carries, or `None` for a keyed suite.
    const fn carried(&self) -> Option<(&Key, u8)> {
        match &self.kind {
            Kind::Keyed { .. } => None,
            Kind::Named { key, scheme } => Some((key, *scheme)),
        }
    }

    /// Returns whether this suite and `other` select the same configuration and run the same
    /// SAKE version, so that one can name the key of each end of a connection.
    pub(crate) fn pairs(&self, other: &Self) -> bool {
        self.id.types == other.id.types && self.kind.version() == other.kind.version()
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
        suite
            .field("exchange", &self.id.exchange)
            .field("hasher", &self.id.hasher)
            .finish()
    }
}

/// Suite construction must use the exact types checked at registration. Using the types
/// in both positions makes the marker invariant without owning any of them.
type EntryTypes<P, K, H> = PhantomData<fn(P, K, H) -> (P, K, H)>;

/// A SAKE V2 [Entry](crate::Entry) for peers identified by labels. Its scheme byte selects the
/// public key type `P`, exchange `K` and transcript hasher `H`. The default hasher is [Blake3].
///
/// Each peer set supplies a public key for every label, even when the label encodes that key.
/// [Sake::named] checks that the local node holds a signer for the entry.
///
/// The checked configuration cannot change by coercion.
///
/// ```compile_fail
/// use commonware_stream::sake::Named;
/// fn retag<P>(entry: Named<P, fn(&())>) -> Named<P, fn(&'static ())> {
///     entry
/// }
/// ```
pub struct Named<P, K, H = Blake3> {
    scheme: u8,
    types: EntryTypes<P, K, H>,
}

impl<P, K, H> Clone for Named<P, K, H> {
    fn clone(&self) -> Self {
        Self {
            scheme: self.scheme,
            types: PhantomData,
        }
    }
}

impl<P, K, H> fmt::Debug for Named<P, K, H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Named")
            .field("key", &type_name::<P>())
            .field("exchange", &type_name::<K>())
            .field("hasher", &type_name::<H>())
            .field("scheme", &self.scheme)
            .finish()
    }
}

impl<P: PublicKey, K: Exchange, H: Hasher> crate::Entry for Named<P, K, H> {
    type Suite = Suite;
    type Key = P;

    fn suite(&self, key: &P) -> Suite {
        Suite::of::<P, K, H>(Kind::Named {
            key: Key::new::<H>(key.clone()),
            scheme: self.scheme,
        })
    }
}

/// A SAKE [Entry](crate::Entry) for peers named by their public keys of type `P`.
///
/// The entry selects the version, KEM `K` and transcript hasher `H` (default [Blake3]).
/// The peer set supplies only names. [Sake::keyed] checks that the local node holds the
/// signer for the key its own name encodes.
///
/// The checked configuration cannot change by coercion.
///
/// ```compile_fail
/// use commonware_stream::sake::Keyed;
/// fn retag<P>(entry: Keyed<P, fn(&())>) -> Keyed<P, fn(&'static ())> {
///     entry
/// }
/// ```
pub struct Keyed<P, K, H = Blake3> {
    version: KeyedVersion,
    types: EntryTypes<P, K, H>,
}

impl<P, K, H> Clone for Keyed<P, K, H> {
    fn clone(&self) -> Self {
        Self {
            version: self.version,
            types: PhantomData,
        }
    }
}

impl<P, K, H> fmt::Debug for Keyed<P, K, H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Keyed")
            .field("key", &type_name::<P>())
            .field("exchange", &type_name::<K>())
            .field("hasher", &type_name::<H>())
            .field("version", &self.version)
            .finish()
    }
}

impl<P: PublicKey, K: Kem, H: Hasher> crate::Entry for Keyed<P, K, H> {
    type Suite = Suite;
    type Key = ();

    fn suite(&self, _key: &()) -> Suite {
        Suite::of::<P, K, H>(Kind::Keyed {
            version: self.version,
        })
    }
}

/// Inputs of one handshake: the application namespace, the local time in milliseconds, the peer
/// timestamps accepted around it, the SAKE version, and the encoded names of both peers. A job
/// owns it.
struct Session {
    namespace: Vec<u8>,
    current_time: u64,
    ok_timestamps: Range<u64>,
    version: Version,
    local: IoBuf,
    peer: IoBuf,
}

impl Session {
    fn names(&self) -> Names<'_> {
        Names::new(self.local.as_ref(), self.peer.as_ref())
    }
}

/// Checks the encoded SynAck and returns the encoded Ack and the session it confirms.
type DialEnd<M> = Box<dyn FnOnce(IoBufs) -> Result<(IoBuf, M), Error> + Send>;

/// The selected exchange fixes both the read bound and the verifier for the last frame.
struct ListenEnd<M> {
    size: u32,
    finish: Box<dyn FnOnce(IoBufs) -> Result<M, Error> + Send>,
}

/// Signers in the order added, each with the types of its configuration.
type Signers<M> = Vec<(TypeId, Arc<dyn Mode<M>>)>;

/// One signer with its key type, exchange and transcript hasher erased. Each role
/// returns a continuation that finishes the handshake with those same types and returns
/// the established `M`.
trait Mode<M>: Send + Sync {
    /// Returns the public key of this signer.
    fn key(&self) -> &Key;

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
        session: &Session,
        key: &(dyn Any + Send + Sync),
    ) -> (IoBuf, DialEnd<M>);

    /// Verify the encoded `syn` with `key`. Return the [ListenEnd] that checks the dialer's
    /// confirmation, along with the encoded `SynAck` to send.
    ///
    /// # Panics
    ///
    /// Panics if `key` is not of the public key type of this configuration.
    fn listen(
        &self,
        rng: &mut dyn CryptoRng,
        session: &Session,
        key: &(dyn Any + Send + Sync),
        syn: IoBuf,
    ) -> Result<(ListenEnd<M>, IoBuf), Error>;

    /// Encoded size of a signature of this configuration.
    fn signature_size(&self) -> usize;

    /// Signs `message` in `namespace` with this signer, returning the encoded signature.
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

/// A signer and its public key under one exchange and transcript hasher.
struct Pair<S, K, H> {
    signer: S,
    key: Key,
    types: PhantomData<fn() -> (K, H)>,
}

impl<S: Signer, K: Exchange, H: Hasher> Pair<S, K, H> {
    /// Caches the V2 key hash before erasing the configuration.
    fn erased<M>(signer: S, _exchange: K) -> (Id, Arc<dyn Mode<M>>)
    where
        K::Output<H>: Into<M>,
    {
        let key = Key::new::<H>(signer.public_key());
        let pair = Self {
            signer,
            key,
            types: PhantomData,
        };
        (Id::of::<S::PublicKey, K, H>(), Arc::new(pair))
    }

    /// Returns the SAKE context for `session` with the holder of `key`.
    fn context(
        &self,
        session: &Session,
        key: &(dyn Any + Send + Sync),
    ) -> Context<S, S::PublicKey, K, H> {
        let key = key
            .downcast_ref::<S::PublicKey>()
            .expect("key must be of the public key type of its configuration");
        Context::new(
            &session.namespace,
            session.current_time,
            session.ok_timestamps.clone(),
            self.signer.clone(),
            key.clone(),
            K::Version::try_from(session.version)
                .ok()
                .expect("an entry runs only a version of its exchange"),
        )
    }
}

impl<S: Signer, K: Exchange<Output<H>: Into<M>>, H: Hasher, M> Mode<M> for Pair<S, K, H> {
    fn key(&self) -> &Key {
        &self.key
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
        mut rng: &mut dyn CryptoRng,
        session: &Session,
        key: &(dyn Any + Send + Sync),
    ) -> (IoBuf, DialEnd<M>) {
        let (state, syn) = dial_start(&mut rng, self.context(session, key), session.names());
        let end = move |syn_ack: IoBufs| {
            let syn_ack = SynAck::<S::Signature, K>::decode(syn_ack)?;
            let (ack, material) = dial_end(state, syn_ack)?;
            Ok((IoBuf::from(ack.encode()), material.into()))
        };
        (IoBuf::from(syn.encode()), Box::new(end))
    }

    fn listen(
        &self,
        mut rng: &mut dyn CryptoRng,
        session: &Session,
        key: &(dyn Any + Send + Sync),
        syn: IoBuf,
    ) -> Result<(ListenEnd<M>, IoBuf), Error> {
        let syn = Syn::<S::Signature, K>::decode(syn)?;
        let (state, syn_ack) =
            listen_start(&mut rng, self.context(session, key), session.names(), syn)?;
        let end = ListenEnd {
            size: frame_size(K::Ack::SIZE),
            finish: Box::new(move |frame| {
                let ack = K::Ack::decode(frame)?;
                Ok(listen_end(state, ack)?.into())
            }),
        };
        Ok((end, IoBuf::from(syn_ack.encode())))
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
/// name. SAKE authenticates names by their fixed-size encodings, so distinct names must
/// have distinct encodings.
///
/// A configuration is a public key type, an exchange and a transcript hasher. Each [Suite] selects
/// one configuration. A node can serve several configurations during an upgrade and hold
/// several keys of one configuration during a key rotation.
///
/// ```text
///   Identity                                           peer sets
///     (Ed25519,   X25519, BLAKE3)     key A   <---   set 0, named by key A
///     (Ed25519,   X25519, SHA3-256)   key A   <---   set 1, label for key A
///     (ML-DSA-65, ML-KEM, SHA3-256)   key B   <---   set 2, label for key B
///                                     key C   <---   set 3, label for key C
/// ```
///
/// The local peer claims one name under every configuration. V0/V1 record signing and
/// verification ([Identity::sign], [Identity::verify]) also require the configuration's
/// public key type to be `N`.
///
/// # Signers
///
/// The handshake uses the keys registered on its [Identity] at construction. Each signer
/// serves every suite of its configuration, whatever the version or scheme byte. A peer set
/// can activate any of these keys. Adding a key requires restarting the node.
///
/// # Own Key
///
/// A handshake authenticates the local peer with one signer of the configuration the peer's
/// suite selects. The version of that suite and the own suite of the handshake choose it:
///
/// ```text
///   version   own suite   signer
///   -------   ---------   ---------------------------------------------
///   V0, V1    any         the one whose public key the local name encodes
///   V2        given       the one whose public key the own suite names
///   V2        none        the default signer of the configuration
/// ```
///
/// The default signer of a configuration is the signer added to it last.
/// [Version::V0] and [Version::V1] leave names out, so the local peer runs them only as the key
/// its name encodes, and a handshake fails when no signer of the configuration holds that key.
/// Under [Version::V2] the local name is a label even when it encodes the key of a signer, so it
/// does not decide the default.
///
/// A dialer supplies its own suite or none. A given own suite must pair with the peer's suite
/// ([crate::Handshake::pairs]): it selects the same configuration and runs the same version. If
/// no signer holds the key it names, the dial fails. The dial returns the own suite as given.
/// With none, it returns a suite that names the key of the signer it used: the keyed suite of
/// the version under V0 and V1, and a named suite with the scheme byte under V2.
///
/// # Claim
///
/// The dialer first sends its name in a cleartext claim. Under [Version::V2] the claim also
/// carries the scheme byte and names both keys of the handshake by hash: the key the dialer
/// signs with and the key it dials.
///
/// ```text
///   length         claim                                                 version
///   ------------   ---------------------------------------------------   -------
///   N::SIZE        name                                                  V0, V1
///   N::SIZE + 65   name | byte | hash(dialer key) | hash(listener key)   V2
///   any other      rejected
/// ```
///
/// A listener reads a first frame of up to `N::SIZE + 65` bytes before it rejects one of any
/// other length, even when it accepts only V0 and V1 suites.
///
/// Each key hash is the 32-byte summary of a transcript using the suite's hasher, the
/// namespace `_COMMONWARE_STREAM_SAKE_KEY` and V1 framing. Its only packet after the namespace
/// is the encoded public key. The `Syn` signature covers both keys directly, so changing the
/// hashes to select different keys invalidates the signature.
///
/// # Listener
///
/// The listener refuses a dial outside the admitted pairs before it answers: before it reads
/// the `Syn` under V2, and before it sends the `SynAck` under V0 and V1.
///
/// Under V2 the listener finds both keys from the claim before it reads the `Syn`:
///
/// ```text
///   claim:  name | byte | hash D | hash L
///
///   admitted pairs (peer suite, own suite) for name
///   with scheme byte = byte
///     first whose peer suite carries a key with hash D
///     and whose own suite names a key with hash L, or leaves the key open
///              |                                          |
///              v                                          v
///         dialer key  ----  one Syn, one signature check  ----  own signer, the one of the
///                                                               configuration with hash L
/// ```
///
/// It fails with [Error::UnacceptedScheme] if no admitted pair runs the byte, with
/// [Error::UnacceptedKey] if none of those gives the dialer a key with the first hash, with
/// [Error::UnacceptedPair] if none of those lets the local peer answer under a key with the
/// second hash, and with [Error::UnheldKey] if no signer of the configuration holds such a key.
/// It then reads one `Syn` and checks its signature once, under those two keys.
///
/// The listener returns the suites of the pair it found, the first in the bouncer's order when
/// several match. If that pair leaves the own key open, its own suite is the suite a [Named]
/// entry makes for the key of the signer: a named suite with that key and the claimed byte.
///
/// Under V0 and V1 (no scheme byte on the wire), the listener reads the `Syn` and checks
/// it under the keyed peer suites of the admitted pairs whose `Syn` size matches, in order,
/// each with the signer whose public key the local name encodes. It returns the keyed suite of
/// the version it ran as its own suite.
///
/// # Panics
///
/// A dial panics if its own suite does not pair with the suite of the peer
/// ([crate::Handshake::pairs]). A listen panics if its bouncer admits a pair whose own suite
/// does not pair with its peer suite. A connection runs one entry at both ends, so either is an
/// error of the caller. An own suite that pairs and names a key no signer holds is no such
/// error: the dial fails with [Error::Unsupported].
///
/// # Limits
///
/// A keyed claim names neither the version nor the entry. The listener filters admitted suites
/// by `Syn` size and checks the signature under each matching configuration and version in
/// order. Entries with indistinguishable handshakes cannot coexist.
///
/// ```text
///   the two entries have                             the listener
///   ----------------------------------------------   ------------------------------------
///   one SAKE version, key type and hasher, and       answers with the KEM of the entry it
///   equal-sized KEM encapsulation keys               prefers, which the dialer may not run
///   one handshake and two record protocols           runs the records of the entry it
///                                                    prefers
/// ```
///
/// Such a change takes a V2 entry, whose scheme byte names it in the claim.
///
/// A keyed handshake commits neither its signatures nor its entry. Two keyed entries over
/// one key whose signatures convert into each other without the private key complete a
/// handshake across a party on the path that converts them, each end under its own entry. The
/// same keys are authenticated, but the two ends do not agree on the entry. Such a change
/// takes a V2 entry too.
///
/// # Errors
///
/// A dial fails with [Error::Unsupported] before sending anything when its suite selects no
/// configuration, or when its own suite names a key no signer holds. A listener needs a
/// configuration only for the pair it answers under. Under V2 it
/// fails with [Error::Unsupported] before reading the `Syn` if the pair the claim selects has
/// no configuration, whatever other pairs are admitted. A keyed suite with no configuration
/// does not resolve. When no admitted keyed suite resolves, a listener that reads a keyed
/// claim fails before reading the `Syn` with the first resolution error if any, and with
/// [Error::UnacceptedScheme] otherwise. A `Syn` longer than the expected `Syn` size fails with
/// [Error::Frame], and one of any other unmatched size with [Error::UnableToDecode].
///
/// # Examples
///
/// ```
/// use commonware_cryptography::{Blake3, Signer as _, ed25519};
/// use commonware_parallel::Sequential;
/// use commonware_stream::sake::{self, Identity, Sake};
/// use std::time::Duration;
///
/// let signer = ed25519::PrivateKey::from_seed(0);
/// let identity = Identity::new(signer.public_key())
///     .with::<Blake3>(signer, sake::X25519)
///     .with::<Blake3>(ed25519::PrivateKey::from_seed(1), sake::X25519);
/// let handshake: Sake<_> = Sake::new(
///     identity,
///     Duration::from_secs(5),
///     Duration::from_secs(10),
///     Sequential,
/// );
/// ```
///
/// `M` is what a handshake establishes. The default [Secret] admits only KEMs and implements
/// [crate::Handshake].
///
/// # Execution
///
/// Signatures and key generation can take many milliseconds. Each side runs them as jobs on the
/// strategy `T`, and keeps its reads, writes and clock on the calling task:
///
/// ```text
///   listener   read Syn, sample clock                              write SynAck, read Ack
///                        |                                           ^
///   strategy             +--> verify Syn --> generate Y --> sign ----+
///
///   dialer     sample clock              write Syn, read SynAck                write Ack
///                   |                      ^               |                     ^
///   strategy        +--> generate, sign ---+               +--> verify, prove ---+
/// ```
///
/// The strategy decides where a job runs. [Sequential] runs it on the calling task. Dropping the
/// handshake cancels a job that has not started. A job that has started runs to its end.
pub struct Sake<N, M = Secret, T = Sequential> {
    identity: Identity<N, M>,
    synchrony_bound: Duration,
    max_handshake_age: Duration,

    /// One fork for each configuration, since signatures of different schemes differ in cost.
    strategies: Arc<[(TypeId, T)]>,
}

// Manual implementation avoids the `M: Clone` bound a derive would add.
impl<N: Clone, M, T> Clone for Sake<N, M, T> {
    fn clone(&self) -> Self {
        Self {
            identity: self.identity.clone(),
            synchrony_bound: self.synchrony_bound,
            max_handshake_age: self.max_handshake_age,
            strategies: self.strategies.clone(),
        }
    }
}

impl<N, M, T: Strategy> Sake<N, M, T> {
    /// Authenticates connections with the keys registered on `identity`.
    ///
    /// `synchrony_bound` limits clock drift into the future. `max_handshake_age` limits
    /// the age of handshake messages. `strategy` runs the signing work of each handshake.
    pub fn new(
        identity: Identity<N, M>,
        synchrony_bound: Duration,
        max_handshake_age: Duration,
        strategy: T,
    ) -> Self {
        let mut strategies: Vec<(TypeId, T)> = Vec::new();
        for (types, _) in identity.signers.iter() {
            if strategies.iter().all(|(known, _)| known != types) {
                strategies.push((*types, strategy.fork()));
            }
        }
        Self {
            identity,
            synchrony_bound,
            max_handshake_age,
            strategies: strategies.into(),
        }
    }
}

impl<N, M, T> Sake<N, M, T> {
    /// The identity used to authenticate this node.
    pub const fn identity(&self) -> &Identity<N, M> {
        &self.identity
    }

    /// Creates a [Named] entry at SAKE V2 with `scheme` and transcript hasher `H`. The exchange
    /// must establish `M`, as in [Identity::with].
    ///
    /// # Panics
    ///
    /// Panics if the identity has no signer registered under `(P, K, H)`.
    pub fn named<P: PublicKey, K: Exchange<Output<H>: Into<M>>, H: Hasher>(
        &self,
        _exchange: K,
        scheme: u8,
    ) -> Named<P, K, H> {
        let id = Id::of::<P, K, H>();
        assert!(
            self.identity.default_signer(&id).is_some(),
            "handshake must hold a signer for {} with {} and {}",
            id.key,
            id.exchange,
            id.hasher
        );
        Named {
            scheme,
            types: PhantomData,
        }
    }
}

impl<N: Encode, M, T> Sake<N, M, T> {
    /// Creates a [Keyed] entry for the given `version` and transcript hasher `H`.
    ///
    /// The local name can have any type `N` whose encoding matches a public key of type `P`. For
    /// SAKE V2, pass the key to a [Self::named] entry even when the name encodes it.
    ///
    /// # Panics
    ///
    /// Panics unless the identity holds a signer for `(P, K, H)` whose public key matches the
    /// local name's encoding.
    pub fn keyed<P: PublicKey, K: Kem, H: Hasher>(
        &self,
        _kem: K,
        version: KeyedVersion,
    ) -> Keyed<P, K, H>
    where
        Transcript<H>: Into<M>,
    {
        let id = Id::of::<P, K, H>();
        assert!(
            self.identity
                .holding(&id, &self.identity.name().encode())
                .is_some(),
            "handshake must hold a signer for {} with {} and {} whose public key its name encodes",
            id.key,
            id.exchange,
            id.hasher
        );
        Keyed {
            version,
            types: PhantomData,
        }
    }
}

/// A local name and the signing keys registered for each [Sake] configuration.
///
/// Clones share the keys. Adding a key to a clone leaves the original identity unchanged.
/// [Sake] commits its namespace to the handshake transcript and signs the summary in the
/// empty namespace. Application signatures use a nonempty namespace so a caller cannot
/// obtain a handshake signature by passing a transcript summary as the message.
/// Use [`NonEmptyBytes!`] for constants or [`NonEmptyBytes::new`] for runtime input.
///
/// ```text
///                         Identity
///                        /        \
///         SAKE transcript          Discovery address record
///         connection suite         connection or peer-set suite
/// ```
///
/// `M` is what the exchange of every key establishes ([Sake]).
pub struct Identity<N, M = Secret> {
    name: N,
    signers: Arc<Signers<M>>,
}

// Manual implementation avoids the `M: Clone` bound a derive would add.
impl<N: Clone, M> Clone for Identity<N, M> {
    fn clone(&self) -> Self {
        Self {
            name: self.name.clone(),
            signers: self.signers.clone(),
        }
    }
}

impl<N, M> Identity<N, M> {
    /// Creates an identity with no keys.
    pub fn new(name: N) -> Self {
        Self {
            name,
            signers: Arc::new(Vec::new()),
        }
    }

    /// The name claimed under every configuration.
    pub const fn name(&self) -> &N {
        &self.name
    }

    /// Register `signer` for its public key type, the given exchange and transcript hasher `H`.
    /// The exchange must establish `M`. Only a KEM establishes a [Secret].
    ///
    /// The same key can serve several configurations. Each configuration can hold several keys
    /// and uses the last signer added as its default.
    ///
    /// # Panics
    ///
    /// Panics if the configuration already holds this public key.
    pub fn with<H: Hasher>(
        mut self,
        signer: impl Signer,
        exchange: impl Exchange<Output<H>: Into<M>>,
    ) -> Self {
        let (id, signer) = Pair::<_, _, H>::erased(signer, exchange);
        let key = signer.key();
        assert!(
            self.holding(&id, key.encoded.as_ref()).is_none(),
            "signer of {} for {} with {} and {} must be added at most once",
            hex(key.encoded.as_ref()),
            id.key,
            id.exchange,
            id.hasher
        );
        Arc::make_mut(&mut self.signers).push((id.types, signer));
        self
    }

    /// Returns the width of the largest encoded signature of any added configuration.
    pub fn max_signature_size(&self) -> usize {
        self.signers
            .iter()
            .map(|(_, mode)| mode.signature_size())
            .max()
            .unwrap_or(0)
    }

    /// Returns the signers of the configuration `id` names, in the order added.
    fn of(&self, id: &Id) -> impl DoubleEndedIterator<Item = &Arc<dyn Mode<M>>> {
        let types = id.types;
        self.signers
            .iter()
            .filter(move |(added, _)| *added == types)
            .map(|(_, mode)| mode)
    }

    /// Returns the default signer of the configuration `id` names, the one added last, if the
    /// configuration was added.
    fn default_signer(&self, id: &Id) -> Option<&Arc<dyn Mode<M>>> {
        self.of(id).next_back()
    }

    /// Returns the signer of the configuration `id` names whose encoded public key is `key`, if
    /// it was added.
    fn holding(&self, id: &Id, key: &[u8]) -> Option<&Arc<dyn Mode<M>>> {
        self.of(id).find(|mode| mode.key().encoded.as_ref() == key)
    }

    /// Returns the signer that authenticates the local peer named `name` to a peer under `peer`,
    /// and the own suite that names its key. `own` is the own suite of the handshake, if any,
    /// and pairs with `peer`.
    ///
    /// Fails with [Error::Unsupported] if `own` names a key no signer holds, or if the
    /// configuration has no signer. Fails to decode the suite if `peer` runs V0 or V1, `own` is
    /// `None`, and no signer holds the key `name` encodes.
    fn local(
        &self,
        peer: &Suite,
        own: Option<&Suite>,
        name: &[u8],
    ) -> Result<(&Arc<dyn Mode<M>>, Suite), Error> {
        let id = peer.id;
        if let Some(own) = own {
            let signer = self.holding(&id, own.key(name)).ok_or(Error::Unsupported)?;
            return Ok((signer, own.clone()));
        }
        match peer.kind {
            // A version that leaves names out runs only between two peers named by their keys.
            Kind::Keyed { version } => {
                let signer = self.holding(&id, name).ok_or(CodecError::Invalid(
                    "Suite",
                    "V0 and V1 require both peers to be named by their keys",
                ))?;
                let kind = Kind::Keyed { version };
                Ok((signer, Suite { id, kind }))
            }
            Kind::Named { scheme, .. } => {
                let signer = self.default_signer(&id).ok_or(Error::Unsupported)?;
                let key = signer.key().clone();
                let kind = Kind::Named { key, scheme };
                Ok((signer, Suite { id, kind }))
            }
        }
    }
}

impl<N: EncodeShared + 'static, M> Identity<N, M> {
    /// Signs `message` in `namespace` with the signer whose public key `own` names for the
    /// local name, returning the encoded signature bytes.
    ///
    /// Returns `None` for an unheld key or a keyed suite whose public key type differs from `N`.
    pub fn sign(&self, own: &Suite, namespace: NonEmptyBytes<'_>, message: &[u8]) -> Option<IoBuf> {
        let signer = self.holding(&own.id, own.key(&self.name.encode()))?;
        if own.scheme().is_none() && signer.key_type() != TypeId::of::<N>() {
            return None;
        }
        Some(signer.sign(namespace.get(), message))
    }

    /// Returns whether `signature` verifies `message` in `namespace` under the key `suite` gives
    /// the peer named `name`.
    ///
    /// The signature is checked under the configuration the suite selects and no other. Returns
    /// `false` for a missing configuration or an invalid signature.
    /// A keyed suite also requires a name of its public key type.
    pub fn verify(
        &self,
        name: &N,
        suite: &Suite,
        namespace: NonEmptyBytes<'_>,
        message: &[u8],
        signature: &[u8],
    ) -> bool {
        let Some(mode) = self.default_signer(&suite.id) else {
            return false;
        };
        if suite.scheme().is_none() && mode.key_type() != TypeId::of::<N>() {
            return false;
        }
        suite
            .peer_key(mode.as_ref(), &name.encode())
            .is_ok_and(|key| mode.verify(key.as_ref(), namespace.get(), message, signature))
    }

    /// Returns a signer whose public key type is `N`, if one was added.
    fn keyed_mode(&self) -> Option<&dyn Mode<M>> {
        let name_type = TypeId::of::<N>();
        self.signers
            .iter()
            .find(|(_, mode)| mode.key_type() == name_type)
            .map(|(_, mode)| mode.as_ref())
    }

    /// Returns the width of a signature made by a key of type `N`, or `None` if no added
    /// configuration uses `N` as its public key type.
    pub fn keyed_signature_size(&self) -> Option<usize> {
        self.keyed_mode().map(|mode| mode.signature_size())
    }

    /// Returns whether `signature` verifies `message` in `namespace` under the key `name`
    /// itself is, using an added configuration whose public key type is `N`.
    ///
    /// Returns `false` for an invalid signature or a name type that no configuration
    /// uses as its public key type.
    pub fn verify_keyed(
        &self,
        name: &N,
        namespace: NonEmptyBytes<'_>,
        message: &[u8],
        signature: &[u8],
    ) -> bool {
        let Some(mode) = self.keyed_mode() else {
            return false;
        };
        mode.verify(name, namespace.get(), message, signature)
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

/// The part of a V2 claim that follows the name: the scheme byte and the hashes that name the two
/// keys of the handshake.
struct Claim {
    /// Scheme byte of the suite the dialer runs.
    scheme: u8,

    /// Hash of the key the dialer signs with.
    dialer: Summary,

    /// Hash of the key the dialer dials.
    listener: Summary,
}

impl FixedSize for Claim {
    const SIZE: usize = u8::SIZE + 2 * Summary::SIZE;
}

impl Write for Claim {
    fn write(&self, buf: &mut impl BufMut) {
        self.scheme.write(buf);
        self.dialer.write(buf);
        self.listener.write(buf);
    }
}

impl Read for Claim {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        Ok(Self {
            scheme: u8::read(buf)?,
            dialer: Summary::read(buf)?,
            listener: Summary::read(buf)?,
        })
    }
}

/// Sends the cleartext prelude of a dial: the local name, followed under V2 by `claim`.
fn send_claim<N, T>(
    sink: &mut T,
    name: &N,
    claim: Option<Claim>,
) -> impl Future<Output = Result<(), FrameError>> + Send
where
    N: Write + FixedSize,
    T: Sink,
{
    let size = N::SIZE
        .checked_add(claim.as_ref().map_or(0, |_| Claim::SIZE))
        .expect("handshake frame should fit in usize");
    let max_size = u32::try_from(size).expect("handshake frame should fit in u32");
    let mut frame = IoBufMut::with_capacity(size);
    name.write(&mut frame);
    if let Some(claim) = claim {
        claim.write(&mut frame);
    }
    send_frame(sink, frame.freeze(), max_size)
}

/// Returns the largest prelude a listener reads from a peer named by `N`: a name and a V2
/// claim, saturated at the u32 bound.
///
/// # Panics
///
/// Panics if a name does not fit in a u32 frame.
const fn claim_bound<N: FixedSize>() -> u32 {
    assert!(
        N::SIZE <= u32::MAX as usize,
        "handshake frame should fit in u32"
    );
    (N::SIZE as u32).saturating_add(Claim::SIZE as u32)
}

/// Receives the prelude [send_claim] sends, as the claimed name and the V2 claim if one follows
/// it. The frame length says which:
///
/// ```text
///   length         frame
///   N::SIZE        name
///   N::SIZE + 65   name | scheme | hash(dialer key) | hash(listener key)
/// ```
///
/// A frame of any other length up to the bound fails to decode. A longer frame exceeds the frame
/// bound, so nothing past its length prefix is read.
async fn recv_claim<N, T>(stream: &mut T) -> Result<(N, Option<Claim>), Error>
where
    N: Read<Cfg = ()> + FixedSize,
    T: Stream,
{
    let mut frame = recv_frame(stream, claim_bound::<N>()).await?;
    let follows = frame.remaining().checked_sub(N::SIZE);
    if !matches!(follows, Some(0 | Claim::SIZE)) {
        return Err(Error::UnableToDecode(CodecError::Invalid(
            "Claim",
            "length must be a name alone or a name, a scheme byte, and two key hashes",
        )));
    }
    let name = N::read(&mut frame)?;
    let claim = if frame.has_remaining() {
        Some(Claim::read(&mut frame)?)
    } else {
        None
    };
    Ok((name, claim))
}

/// Returns the frame bound of a handshake message of `size` bytes.
fn frame_size(size: usize) -> u32 {
    u32::try_from(size).expect("handshake frame size must fit in u32")
}

impl<N: CodecFixedShared + Clone + 'static, S: Strategy> crate::Handshake for Sake<N, Secret, S> {
    type Name = N;
    type Suite = Suite;
    type Error = Error;

    fn name(&self) -> Self::Name {
        self.identity.name().clone()
    }

    fn pairs(own: &Self::Suite, peer: &Self::Suite) -> bool {
        own.pairs(peer)
    }

    async fn dial<E, I, O>(
        self,
        context: E,
        namespace: &[u8],
        peer: N,
        suite: Self::Suite,
        own: Option<Self::Suite>,
        stream: &mut I,
        sink: &mut O,
    ) -> Result<(Self::Suite, Secret), Self::Error>
    where
        E: Clock + CryptoRng,
        I: Stream,
        O: Sink,
    {
        self.connect(context, namespace, peer, (suite, own), stream, sink)
            .await
    }

    async fn listen<E, I, O, B, F, T>(
        self,
        context: E,
        namespace: &[u8],
        bouncer: B,
        stream: &mut I,
        sink: &mut O,
    ) -> Result<(N, Self::Suite, T, Self::Suite, Secret), Self::Error>
    where
        E: Clock + CryptoRng,
        I: Stream,
        O: Sink,
        B: FnOnce(N) -> F + Send,
        F: Future<Output = Admission<(Self::Suite, T), Self::Suite>> + Send,
        T: Send,
    {
        self.accept(context, namespace, bouncer, stream, sink).await
    }
}

impl<N: CodecFixedShared + Clone + 'static, M: Send + 'static, S: Strategy> Sake<N, M, S> {
    /// Returns the strategy of the configuration `id` names, which the identity must hold.
    fn strategy(&self, id: &Id) -> &S {
        self.strategies
            .iter()
            .find_map(|(types, strategy)| (*types == id.types).then_some(strategy))
            .expect("a held configuration has a strategy")
    }

    /// Runs `job` with the context and `session` on the strategy of `id`, and returns the context
    /// with the output. Moving the context keeps the order of its random draws.
    fn offload<E, F, R>(
        &self,
        id: &Id,
        mode: &Arc<dyn Mode<M>>,
        mut context: E,
        session: Session,
        job: F,
    ) -> impl Future<Output = Result<(E, R), (E, Error)>> + Send + use<E, F, R, N, M, S>
    where
        E: Clock + CryptoRng,
        F: FnOnce(&dyn Mode<M>, &mut E, Session) -> Result<R, Error> + Send + 'static,
        R: Send + 'static,
    {
        let mode = mode.clone();
        self.strategy(id).try_spawn(1, move |_| {
            match job(mode.as_ref(), &mut context, session) {
                Ok(output) => Ok((context, output)),
                Err(err) => Err((context, err)),
            }
        })
    }

    /// Runs `end` on the strategy of `id`: checks the SynAck and makes the Ack.
    fn finish_dial(
        &self,
        id: &Id,
        end: DialEnd<M>,
        syn_ack: IoBufs,
    ) -> impl Future<Output = Result<(IoBuf, M), Error>> + Send + use<N, M, S> {
        self.strategy(id).try_spawn(1, move |_| end(syn_ack))
    }

    pub(crate) async fn connect<E, I, O>(
        self,
        context: E,
        namespace: &[u8],
        peer: N,
        (suite, own): (Suite, Option<Suite>),
        stream: &mut I,
        sink: &mut O,
    ) -> Result<(Suite, M), Error>
    where
        E: Clock + CryptoRng,
        I: Stream,
        O: Sink,
    {
        // A connection runs one entry at both ends, so a caller pairs its own suite with the
        // suite of the peer before it dials.
        assert!(
            own.as_ref().is_none_or(|own| own.pairs(&suite)),
            "own suite does not pair with the suite of the peer"
        );

        // SAKE V2 commits the name the peer is dialed under and the local name, each as its
        // encoding.
        let (dialer, listener) = (self.identity.name().encode(), peer.encode());

        // Select the configuration and resolve the key the peer must hold, the local signer, and
        // the version before writing, so a suite that cannot run sends nothing.
        let config = self
            .identity
            .default_signer(&suite.id)
            .ok_or(Error::Unsupported)?;
        let key = suite.peer_key(config.as_ref(), &listener)?;
        let (mode, own) = self.identity.local(&suite, own.as_ref(), &dialer)?;
        let version = suite.kind.version();

        // Send the local name as a cleartext prelude, followed under V2 by the scheme byte and
        // the hashes of the key that signs the Syn and of the key the peer must hold. Then send
        // the Syn of the configuration.
        let claim = suite.carried().map(|(key, scheme)| Claim {
            scheme,
            dialer: mode.key().hash,
            listener: key.hash,
        });
        send_claim(sink, self.identity.name(), claim).await?;
        let (current_time, ok_timestamps) =
            window(&context, self.synchrony_bound, self.max_handshake_age);
        let session = Session {
            namespace: namespace.to_vec(),
            current_time,
            ok_timestamps,
            version,
            local: dialer.into(),
            peer: listener.into(),
        };
        let (_, (syn, end)) = self
            .offload(
                &suite.id,
                mode,
                context,
                session,
                move |mode, context, session| Ok(mode.dial(context, &session, key.as_ref())),
            )
            .await
            .map_err(|(_, err)| err)?;
        send_frame(sink, syn, frame_size(mode.syn_size())).await?;

        // Check the SynAck and answer with the Ack, which can take another signature.
        let syn_ack = recv_frame(stream, frame_size(mode.syn_ack_size())).await?;
        let (ack, material) = self.finish_dial(&suite.id, end, syn_ack).await?;
        let size = frame_size(ack.len());
        send_frame(sink, ack, size).await?;
        Ok((own, material))
    }

    pub(crate) async fn accept<E, I, O, B, F, T>(
        self,
        mut context: E,
        namespace: &[u8],
        bouncer: B,
        stream: &mut I,
        sink: &mut O,
    ) -> Result<(N, Suite, T, Suite, M), Error>
    where
        E: Clock + CryptoRng,
        I: Stream,
        O: Sink,
        B: FnOnce(N) -> F + Send,
        F: Future<Output = Admission<(Suite, T), Suite>> + Send,
        T: Send,
    {
        // Consult the bouncer on the claim. Only the completed handshake authenticates it.
        let (peer, claim) = recv_claim::<N, _>(stream).await?;
        let Admission { pairs } = bouncer(peer.clone()).await;
        if pairs.is_empty() {
            return Err(Error::PeerRejected(peer.encode().to_vec()));
        }

        // A connection runs one entry at both ends, so the bouncer admits only pairs that pair.
        assert!(
            pairs
                .iter()
                .all(|((suite, _), own)| own.as_ref().is_none_or(|own| own.pairs(suite))),
            "own suite of an admitted pair does not pair with its peer suite"
        );

        let (dialer, listener) = (peer.encode(), self.identity.name().encode());
        let (suite, value, own, (end, syn_ack)) = if let Some(claim) = claim {
            // SAKE V2 names the scheme byte and both keys in the prelude. Find the first admitted
            // pair with the claimed byte whose peer suite carries the key with the claimed hash,
            // and whose own suite names the key the dialer dialed or leaves it open.
            let (mut scheme_accepted, mut key_accepted) = (false, false);
            let found = pairs.into_iter().find_map(|((suite, value), own)| {
                let (key, scheme) = suite.carried()?;
                if scheme != claim.scheme {
                    return None;
                }
                scheme_accepted = true;
                if key.hash != claim.dialer {
                    return None;
                }
                key_accepted = true;
                let dialed = |own: &Suite| {
                    own.carried()
                        .is_some_and(|(key, _)| key.hash == claim.listener)
                };
                if !own.as_ref().is_none_or(dialed) {
                    return None;
                }
                let key = key.typed.clone();
                Some((suite, value, own, key))
            });
            let Some((suite, value, own, key)) = found else {
                return Err(if key_accepted {
                    Error::UnacceptedPair
                } else if scheme_accepted {
                    Error::UnacceptedKey
                } else {
                    Error::UnacceptedScheme(Some(claim.scheme))
                });
            };

            // Only the configuration of that pair must be held. Find its signer that holds the
            // key the dialer dialed. A pair that leaves the own key open takes a suite that
            // names the key of that signer.
            if self.identity.default_signer(&suite.id).is_none() {
                return Err(Error::Unsupported);
            }
            let Some(mode) = self
                .identity
                .of(&suite.id)
                .find(|signer| signer.key().hash == claim.listener)
            else {
                return Err(Error::UnheldKey);
            };
            let own = own.unwrap_or_else(|| Suite {
                id: suite.id,
                kind: Kind::Named {
                    key: mode.key().clone(),
                    scheme: claim.scheme,
                },
            });

            // Read the exact Syn size and check it once, under the two keys.
            let syn = recv_frame(stream, frame_size(mode.syn_size()))
                .await?
                .coalesce();

            // Read the clock only after the Syn arrives, so the acceptance window and the
            // SynAck timestamp reflect when the Syn is checked.
            let (current_time, ok_timestamps) =
                window(&context, self.synchrony_bound, self.max_handshake_age);
            let session = Session {
                namespace: namespace.to_vec(),
                current_time,
                ok_timestamps,
                version: Version::V2(claim.scheme),
                local: listener.into(),
                peer: dialer.into(),
            };
            let (_, start) = self
                .offload(
                    &suite.id,
                    mode,
                    context,
                    session,
                    move |mode, context, session| mode.listen(context, &session, key.as_ref(), syn),
                )
                .await
                .map_err(|(_, err)| err)?;
            (suite, value, own, start)
        } else {
            // V0 and V1 carry no scheme byte in the prelude. Filter to keyed suites, then
            // resolve each one. A suite whose configuration is not held does not resolve.
            let mut matching = Vec::new();
            let mut unresolved = None;
            for ((suite, value), _) in pairs {
                // Both sides of a keyed connection use the keys their names encode.
                if suite.scheme().is_some() {
                    continue;
                }
                let resolved = self
                    .identity
                    .default_signer(&suite.id)
                    .ok_or(Error::Unsupported)
                    .and_then(|config| suite.peer_key(config.as_ref(), &dialer))
                    .and_then(|key| Ok((key, self.identity.local(&suite, None, &listener)?)));
                match resolved {
                    Ok((key, (mode, own))) => matching.push((mode, suite, value, own, key)),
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
            for (mode, suite, value, own, key) in matching {
                if syn.len() != mode.syn_size() {
                    continue;
                }
                let version = suite.kind.version();
                let attempt = (suite.id.types, version);
                if tried.contains(&attempt) {
                    continue;
                }
                let session = Session {
                    namespace: namespace.to_vec(),
                    current_time,
                    ok_timestamps: ok_timestamps.clone(),
                    version,
                    local: listener.clone().into(),
                    peer: dialer.clone().into(),
                };
                tried.push(attempt);
                let syn = syn.clone();
                match self
                    .offload(
                        &suite.id,
                        mode,
                        context,
                        session,
                        move |mode, context, session| {
                            mode.listen(context, &session, key.as_ref(), syn)
                        },
                    )
                    .await
                {
                    Ok((_, start)) => {
                        started = Some((suite, value, own, start));
                        break;
                    }
                    Err((returned, err)) => {
                        context = returned;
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

        // Release the session only after the dialer confirms this reply.
        let ack = recv_frame(stream, end.size).await?;
        let material = (end.finish)(ack)?;
        Ok((peer, suite, value, own, material))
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
    use commonware_parallel::Sequential;
    use commonware_runtime::{
        BufMut, Error as RuntimeError, IoBuf, IoBufMut, IoBufs, Runner as _, Spawner as _,
        Supervisor as _, deterministic, mocks,
    };
    use commonware_utils::{NZDuration, sync::Mutex};
    use futures::FutureExt as _;
    use rstest::rstest;
    use sake::KeyedVersion::{V0, V1};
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
                    SakeCupsSuite::keyed::<PublicKey, _, Blake3>(X25519, V1, cups::Version::V1),
                    None,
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

    /// Accept timestamps from ten seconds old up to, but not including, five seconds ahead.
    #[test]
    fn test_window_bounds() {
        deterministic::Runner::default().start(|context| async move {
            context.sleep(Duration::from_secs(100)).await;
            let (now, accepted) = window(&context, Duration::from_secs(5), Duration::from_secs(10));
            assert_eq!(accepted, now - 10_000..now + 5_000);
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
                                    SakeCupsSuite::keyed::<PublicKey, _, Blake3>(
                                        X25519,
                                        V1,
                                        cups::Version::V1,
                                    ),
                                    None,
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
                                        vec![SakeCupsSuite::keyed::<PublicKey, _, Blake3>(
                                            X25519,
                                            V1,
                                            cups::Version::V1,
                                        )]
                                        .into()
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
        Sake::new(
            Identity::new(name).with::<Blake3>(signer, X25519),
            Duration::from_secs(1),
            Duration::from_secs(1),
            Sequential,
        )
    }

    /// Returns an upgrader for `signer`.
    fn upgrader(signer: PrivateKey) -> TestUpgrade {
        Cups::new(sake_handshake(signer.public_key(), signer))
    }

    /// Returns a keyed suite for the given SAKE and CUPS versions.
    fn suite(sake: sake::KeyedVersion, cups: cups::Version) -> SakeCupsSuite {
        SakeCupsSuite::keyed::<PublicKey, _, Blake3>(X25519, sake, cups)
    }

    /// Returns the suite of a peer named by its key `key` at the given SAKE and CUPS versions:
    /// the keyed suite at V0 and V1, and under V2 the named suite that carries the key.
    fn versioned(key: PublicKey, sake: sake::Version, cups: cups::Version) -> SakeCupsSuite {
        match sake {
            sake::Version::V0 => suite(V0, cups),
            sake::Version::V1 => suite(V1, cups),
            sake::Version::V2(scheme) => {
                SakeCupsSuite::named::<_, _, Blake3>(key, X25519, scheme, cups)
            }
        }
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
                            Timeout::new(listener_handshake, NZDuration!(Duration::from_secs(1)))
                                .listen(
                                    context,
                                    NAMESPACE,
                                    max_message_size,
                                    |_: PublicKey| async move { vec![suite(V1, cups)].into() },
                                    listener_stream,
                                    listener_sink,
                                )
                                .await
                        });

                    let (_, mut dialer_sender, mut dialer_receiver) =
                        Timeout::new(dialer_handshake, NZDuration!(Duration::from_secs(1)))
                            .dial(
                                context,
                                NAMESPACE,
                                max_message_size,
                                listener_signer.public_key(),
                                suite(V1, cups),
                                None,
                                dialer_stream,
                                dialer_sink,
                            )
                            .await?;

                    let (listener_peer, _, _, mut listener_sender, mut listener_receiver) =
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
            let dialer_signer = PrivateKey::from_seed(42);
            let listener_signer = PrivateKey::from_seed(24);
            let dialed = versioned(listener_signer.public_key(), dialer.0, dialer.1);
            let accepted = versioned(dialer_signer.public_key(), listener.0, listener.1);
            let records = (dialer.1, listener.1);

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
                        |_: PublicKey| async move { vec![accepted].into() },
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
                        None,
                        dialer_stream,
                        dialer_sink,
                    )
                    .await
            });

            // The listener verifies the first signed message, so its error is the informative one.
            let (peer, _, _, mut listener_sender, mut listener_receiver) =
                listener_handle.await.unwrap()?;
            assert_eq!(peer, dialer_signer.public_key());
            let (_, mut dialer_sender, mut dialer_receiver) = dialer_handle.await.unwrap()?;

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
        const V2: Versions = (sake::Version::V2(0), cups::Version::V1);
        let cases: [(Versions, &[Versions]); 7] = [
            (NEW, &[NEW, OLD]),
            (OLD, &[NEW, OLD]),
            (OLD, &[OLD, NEW]),
            (V2, &[V2, NEW]),
            (V2, &[NEW, V2]),
            (NEW, &[V2, NEW]),
            (NEW, &[NEW, V2]),
        ];

        for (dialed, accepted) in cases {
            let dialer = PrivateKey::from_seed(42);
            let listener = PrivateKey::from_seed(24);
            let accepted: Vec<_> = accepted
                .iter()
                .map(|(sake, cups)| versioned(dialer.public_key(), *sake, *cups))
                .collect();
            let expected = versioned(dialer.public_key(), dialed.0, dialed.1);
            let dialed = versioned(listener.public_key(), dialed.0, dialed.1);
            let (peer, used, delivered) = upgrade(
                upgrader(dialer.clone()),
                listener.public_key(),
                dialed,
                upgrader(listener),
                accepted.clone(),
            );
            assert_eq!(peer, dialer.public_key());
            assert_eq!(used, expected, "{expected:?} of {accepted:?}");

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

    /// Checks that a relay cannot move a dialer between V1 and V2 by removing the V2 part of the
    /// prelude or adding one. Both peers are named by their keys, and the listener accepts the
    /// dialer at V2 with scheme 7 and at V1, so each rewritten claim reaches a suite. The `Syn`
    /// the dialer signed under the other version fails there.
    #[rstest]
    #[case::removed(false)]
    #[case::added(true)]
    fn test_a_relay_cannot_change_the_version(#[case] add: bool) {
        let dialer = PrivateKey::from_seed(42);
        let listener = PrivateKey::from_seed(24);
        let keyed = Suite::keyed::<PublicKey, _, Blake3>(X25519, V1);
        let dialed = if add {
            keyed.clone()
        } else {
            Suite::named::<_, _, Blake3>(listener.public_key(), X25519, 7)
        };
        let accepted = vec![
            Suite::named::<_, _, Blake3>(dialer.public_key(), X25519, 7),
            keyed,
        ];
        let claim = Claim {
            scheme: 7,
            dialer: key_hash::<Blake3>(&dialer.public_key().encode()),
            listener: key_hash::<Blake3>(&listener.public_key().encode()),
        };
        let (dialing, listened) = relayed(
            sake_handshake(dialer.public_key(), dialer),
            listener.public_key(),
            dialed,
            sake_handshake(listener.public_key(), listener),
            accepted,
            0,
            move |prelude| {
                if add {
                    assert_eq!(prelude.len(), PublicKey::SIZE);
                    prelude.extend_from_slice(&claim.encode());
                } else {
                    assert_eq!(prelude[PublicKey::SIZE..], *claim.encode());
                    prelude.truncate(PublicKey::SIZE);
                }
            },
        );
        assert!(dialing.is_err());
        assert!(matches!(
            listened,
            Err(Error::HandshakeError(HandshakeError::InvalidSignature))
        ));
    }

    /// Checks that the prelude bound is a name and a V2 claim, saturated at the u32 bound, so a
    /// name of u32::MAX bytes keeps the bound it has under V0 and V1.
    #[test]
    fn test_claim_bound() {
        struct Huge;

        impl FixedSize for Huge {
            const SIZE: usize = u32::MAX as usize;
        }

        assert_eq!(Claim::SIZE, 65);
        assert_eq!(
            claim_bound::<PublicKey>(),
            u32::try_from(PublicKey::SIZE + 65).unwrap()
        );
        assert_eq!(claim_bound::<Huge>(), u32::MAX);
    }

    /// Checks that a prelude decodes as a name alone or as a name, a scheme byte, and two key
    /// hashes, and that one of any other length fails without a panic.
    #[test]
    fn test_recv_claim_checks_the_length() {
        // A V2 claim, and one byte more than the frame bound.
        const CLAIM: usize = PublicKey::SIZE + 65;
        const LONG: usize = CLAIM + 1;

        deterministic::Runner::default().start(|_| async move {
            let key = PrivateKey::from_seed(0).public_key();
            for len in 0..=LONG {
                // Send a name cut or padded to `len` bytes.
                let (mut sink, mut stream) = mocks::Channel::init();
                let mut prelude = key.encode().to_vec();
                prelude.resize(len, 9);
                send_frame(&mut sink, prelude, u32::MAX).await.unwrap();

                // Only a name, or a name and a whole V2 claim, decodes.
                let result = recv_claim::<PublicKey, _>(&mut stream).await;
                match len {
                    PublicKey::SIZE => {
                        let (name, claim) = result.ok().unwrap();
                        assert_eq!(name, key);
                        assert!(claim.is_none());
                    }
                    CLAIM => {
                        let (name, claim) = result.ok().unwrap();
                        let claim = claim.unwrap();
                        assert_eq!(name, key);
                        assert_eq!(claim.scheme, 9);
                        assert_eq!(claim.dialer.as_ref(), [9; 32]);
                        assert_eq!(claim.listener.as_ref(), [9; 32]);
                    }
                    LONG => assert!(matches!(
                        result,
                        Err(Error::Frame(FrameError::RecvTooLarge(LONG)))
                    )),
                    _ => assert!(matches!(result, Err(Error::UnableToDecode(_)))),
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
                            vec![SakeCupsSuite::named::<_, _, Blake3>(
                                accepted,
                                X25519,
                                0,
                                cups::Version::V1,
                            )]
                            .into()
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
                    SakeCupsSuite::named::<_, _, Blake3>(
                        listener_key,
                        X25519,
                        0,
                        cups::Version::V1,
                    ),
                    None,
                    dialer_stream,
                    dialer_sink,
                )
                .await;
            let listened = listening.await.unwrap();
            if !registered {
                assert!(dialed.is_err());
                assert!(matches!(listened, Err(Error::UnacceptedKey)));
                return;
            }

            // The listener returns the name the dialer claimed, and records pass.
            let (_, mut dialer_sender, _) = dialed.unwrap();
            let (peer, _, _, _, mut listener_receiver) = listened.unwrap();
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

    /// Checks the version each kind of suite runs.
    #[rstest]
    #[case(Kind::Keyed { version: V0 }, sake::Version::V0)]
    #[case(Kind::Keyed { version: V1 }, sake::Version::V1)]
    #[case(
        Kind::Named { key: PrivateKey::from_seed(0).public_key(), scheme: 5 },
        sake::Version::V2(5)
    )]
    fn test_version(#[case] suite: Kind<PublicKey>, #[case] expected: sake::Version) {
        assert_eq!(suite.version(), expected);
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
        let signer = PrivateKey::from_seed(1);
        let key = signer.public_key();
        let other = PrivateKey::from_seed(2).public_key();
        let handshake = sake_handshake(key.clone(), signer);
        let peer_key = |suite: &Suite, name: &[u8]| {
            let mode = handshake.identity.default_signer(&suite.id).unwrap();
            suite
                .peer_key(mode.as_ref(), name)
                .map(|key| key.downcast_ref::<PublicKey>().unwrap().clone())
        };
        let (key_name, other_name, label) = (key.encode(), other.encode(), label());

        // A keyed suite gives each name the key it encodes, and a label no key.
        let keyed = Suite::keyed::<PublicKey, _, Blake3>(X25519, V1);
        assert_eq!(peer_key(&keyed, &key_name).unwrap(), key);
        assert_eq!(peer_key(&keyed, &other_name).unwrap(), other);
        assert!(matches!(
            peer_key(&keyed, label.as_ref()),
            Err(Error::UnableToDecode(_))
        ));
        for name in [key_name.as_ref(), other_name.as_ref(), label.as_ref()] {
            assert_eq!(keyed.key(name), name);
        }

        // A named suite gives the key it carries to the name that encodes another key and to
        // a label.
        let named = Suite::named::<_, _, Blake3>(other.clone(), X25519, 0);
        for name in [key_name.as_ref(), label.as_ref()] {
            assert_eq!(peer_key(&named, name).unwrap(), other);
            assert_eq!(named.key(name), other_name.as_ref());
        }
    }

    /// Checks the version each pairing of names runs. Two peers whose names encode their keys
    /// connect under V0, whatever the type of the name. A pair with a peer whose name is not
    /// its key connects under V2, with suites that carry the keys, and a dial from such a peer
    /// under a keyed V0 suite does not resolve. `test_named_peer_requires_v2_for_keyed_peer`
    /// covers both keyed versions and both directions.
    #[rstest]
    #[case(false, false)]
    #[case(true, false)]
    #[case(false, true)]
    #[case(true, true)]
    fn test_names_bound_the_version(#[case] dialer_labeled: bool, #[case] listener_labeled: bool) {
        if !dialer_labeled && !listener_labeled {
            let dialer = PrivateKey::from_seed(42);
            let listener = PrivateKey::from_seed(24);
            let keyed = Suite::keyed::<PublicKey, _, Blake3>(X25519, V0);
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

            // V0 lookup accepts a Digest containing the key bytes. Keyed discovery records
            // also require the name and public key types to match.
            let dialer = PrivateKey::from_seed(42);
            let listener = PrivateKey::from_seed(24);
            let dialer_sake = sake_handshake(key_name(&dialer), dialer.clone());
            assert!(
                dialer_sake
                    .identity()
                    .sign(&keyed, NonEmptyBytes!(NAMESPACE), b"msg")
                    .is_none()
            );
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
            let suite = Suite::named::<_, _, Blake3>(signer.public_key(), X25519, 7);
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
                Suite::keyed::<PublicKey, _, Blake3>(X25519, V0),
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
            Suite::keyed::<PublicKey, _, Blake3>(X25519, V0),
            sake_handshake(listener.public_key(), listener),
            vec![Suite::keyed::<PublicKey, _, Blake3>(X25519, V1)],
        );
        assert!(dialed.is_err());
        assert!(matches!(
            listened,
            Err(Error::HandshakeError(HandshakeError::InvalidSignature))
        ));
    }

    /// Checks that a listener that accepts only a keyed suite refuses a dialer whose name is not
    /// a key and that claims a scheme, and that it selects a V2 suite that carries the key when
    /// it accepts one.
    #[rstest]
    #[case(false)]
    #[case(true)]
    fn test_listener_rejects_a_keyed_suite_for_a_label(#[case] registered: bool) {
        let dialer = PrivateKey::from_seed(42);
        let listener = PrivateKey::from_seed(24);
        let labeled = Suite::named::<_, _, Blake3>(dialer.public_key(), X25519, 0);
        let accepted = if registered {
            vec![
                Suite::keyed::<PublicKey, _, Blake3>(X25519, V0),
                labeled.clone(),
            ]
        } else {
            vec![Suite::keyed::<PublicKey, _, Blake3>(X25519, V0)]
        };
        let dialed = Suite::named::<_, _, Blake3>(listener.public_key(), X25519, 0);
        let (dialed, listened) = handshake(
            sake_handshake(label(), dialer),
            key_name(&listener),
            dialed,
            sake_handshake(key_name(&listener), listener),
            accepted,
        );
        if registered {
            dialed.unwrap();
            assert_eq!(listened.unwrap().1, labeled);
        } else {
            assert!(dialed.is_err());
            assert!(matches!(listened, Err(Error::UnacceptedScheme(Some(0)))));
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
                    Suite::keyed::<PublicKey, _, Blake3>(X25519, V0),
                    None,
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
                    Timeout::new(listener_handshake, NZDuration!(Duration::from_secs(1)))
                        .listen(
                            context,
                            NAMESPACE,
                            MAX_MESSAGE_SIZE,
                            |_: PublicKey| async move { vec![suite(V1, cups)].into() },
                            listener_stream,
                            listener_sink,
                        )
                        .await
                });

                let (_, mut dialer_sender, _dialer_receiver) =
                    Timeout::new(dialer_handshake, NZDuration!(Duration::from_secs(1)))
                        .dial(
                            context,
                            NAMESPACE,
                            MAX_MESSAGE_SIZE,
                            listener_signer.public_key(),
                            suite(V1, cups),
                            None,
                            dialer_stream,
                            dialer_sink,
                        )
                        .await?;

                let (_, _, _, _, mut listener_receiver) = listener_handle.await.unwrap()?;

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
                    Timeout::new(listener_handshake, NZDuration!(Duration::from_secs(1)))
                        .listen(
                            context,
                            NAMESPACE,
                            MAX_MESSAGE_SIZE,
                            |_: PublicKey| async move { vec![suite(V1, cups)].into() },
                            listener_stream,
                            listener_sink,
                        )
                        .await
                });

                let (_, mut dialer_sender, _dialer_receiver) =
                    Timeout::new(dialer_handshake, NZDuration!(Duration::from_secs(1)))
                        .dial(
                            context,
                            NAMESPACE,
                            MAX_MESSAGE_SIZE,
                            listener_signer.public_key(),
                            suite(V1, cups),
                            None,
                            dialer_stream,
                            CountingSink::new(dialer_sink, sends.clone(), chunk_counts.clone()),
                        )
                        .await?;

                let (_listener_peer, _, _, _listener_sender, mut listener_receiver) =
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
                    Timeout::new(listener_handshake, NZDuration!(Duration::from_secs(1)))
                        .listen(
                            context,
                            NAMESPACE,
                            MAX_MESSAGE_SIZE,
                            |_: PublicKey| async move { vec![suite(V1, cups)].into() },
                            listener_stream,
                            listener_sink,
                        )
                        .await
                });

                let (_, mut dialer_sender, _dialer_receiver) =
                    Timeout::new(dialer_handshake, NZDuration!(Duration::from_secs(1)))
                        .dial(
                            context,
                            NAMESPACE,
                            MAX_MESSAGE_SIZE,
                            listener_signer.public_key(),
                            suite(V1, cups),
                            None,
                            dialer_stream,
                            CountingSink::new(dialer_sink, sends.clone(), chunk_counts.clone()),
                        )
                        .await?;

                let (_listener_peer, _, _, _listener_sender, mut listener_receiver) =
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

    /// Checks that the listener bounds the unauthenticated name frame by N::SIZE + 65, a name and
    /// a V2 claim, instead of `max_message_size`.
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
            // unauthenticated name frame to N::SIZE + 65.
            let listener_handshake = upgrader(listener_signer);
            let max_message_size = 1024 * 1024;

            // Advertise a frame of N::SIZE + 66 bytes, one more than the bound, and send no
            // payload. Comparing against `max_message_size` alone would accept it.
            let size = u32::try_from(peer.encode().len() + 66).unwrap();
            dialer_sink
                .send(IoBuf::from(UInt(size).encode()))
                .await
                .unwrap();

            let result = Timeout::new(listener_handshake, NZDuration!(Duration::from_secs(1)))
                .listen(
                    context,
                    NAMESPACE,
                    max_message_size,
                    |_: PublicKey| async move { vec![suite(V1, cups::Version::V1)].into() },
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
                    if n == peer.encode().len() + 66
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
            let mut dialer_rng = context.child("dialer");
            let (_, syn) = dial_start(
                &mut dialer_rng,
                dialer_context,
                Names::new(&dialer_name, &listener_name),
            );
            let mut listener_rng = context.child("listener");
            let (_, syn_ack) = listen_start(
                &mut listener_rng,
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

            let result = Timeout::new(dialer_handshake, NZDuration!(Duration::from_secs(1)))
                .dial(
                    context,
                    NAMESPACE,
                    max_message_size,
                    listener_public_key.clone(),
                    suite(V1, cups::Version::V1),
                    None,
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
