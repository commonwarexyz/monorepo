//! Run one of several SAKE configurations with each peer.

use super::protocol::{
    Error, Suite as Kind, named, recv_claim, recv_handshake_frame, scheme, send_claim,
    send_handshake_frame, window,
};
use crate::utils::codec::{recv_frame, send_frame};
use commonware_codec::{
    Buf, Copying, DecodeExt, Encode, EncodeSize, Error as CodecError, FixedSize, Read, Write,
};
use commonware_cryptography::{
    Kem, PublicKey, Signer, Verifier,
    handshake::sake::{
        Ack, Context, ListenState, Names, Syn, SynAck, Version, dial_end, dial_start, listen_end,
        listen_start,
    },
    transcript::Transcript,
};
use commonware_formatting::hex;
use commonware_runtime::{BufMut, Clock, IoBuf, IoBufs, Sink, Stream};
use commonware_utils::{Array, vec::NonEmptyVec};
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

/// Names one configuration of [Multi] by the types of its public key and its KEM.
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

/// How to run SAKE with one peer under [Multi].
///
/// A suite selects a configuration of [Multi] by the types of the peer's key and of the KEM, and
/// says whether the peer is named by that key, as a [sake::Suite](super::Suite) does:
///
/// ```text
///   Suite::keyed::<P, _>(&kem, version)     the peer is named by its key of type P
///   Suite::labeled(key, &kem, scheme)       the peer's name is a label for key
/// ```
///
/// The version that runs follows the table of [sake::Suite](super::Suite), where the local peer
/// counts as named by its key only under a configuration whose signer holds the key it is named
/// by.
///
/// Two suites are equal when they select the same configuration and are of the same kind with
/// the same version, or the same key and scheme. A keyed suite that names no version is not equal
/// to one that names the default.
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
    /// Returns the suite of a peer named by its key of type `P` that runs the KEM `K`. The
    /// suite cannot run with a name that is not the encoding of such a key. The KEM value only
    /// names its type.
    pub fn keyed<P: PublicKey, K: Kem>(_kem: &K, version: Option<Version>) -> Self {
        Self {
            id: Id::of::<P, K>(),
            kind: Kind::Keyed { version },
        }
    }

    /// Returns the suite of a peer whose name is a label for `key` and that runs the KEM `K`
    /// at SAKE V2 with `scheme`. The KEM value only names its type.
    pub fn labeled<P: PublicKey, K: Kem>(key: P, _kem: &K, scheme: u8) -> Self {
        Self {
            id: Id::of::<P, K>(),
            kind: Kind::Labeled {
                key: Key {
                    encoded: IoBuf::from(key.encode()),
                    typed: Arc::new(key),
                },
                scheme,
            },
        }
    }

    /// Returns the key the peer named `peer` must hold under `mode`.
    fn peer_key(&self, mode: &dyn Mode, peer: &[u8]) -> Result<Arc<dyn Any + Send + Sync>, Error> {
        match &self.kind {
            Kind::Keyed { .. } => mode.named(peer),
            Kind::Labeled { key, .. } => Ok(key.typed.clone()),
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
            self.kind.version(|| mode.keyed(local), mode.version()),
        ))
    }

    /// Returns the encoding of the key the peer named `peer` must hold.
    fn key<'a>(&'a self, peer: &'a [u8]) -> &'a [u8] {
        match &self.kind {
            Kind::Keyed { .. } => peer,
            Kind::Labeled { key, .. } => key.encoded.as_ref(),
        }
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
            Kind::Labeled { key, scheme } => {
                let mut suite = f.debug_struct("Labeled");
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
/// encoded messages, so [Multi] can hold configurations of different types in one list.
trait Mode: Send + Sync {
    /// Default SAKE version of the configuration.
    fn version(&self) -> Version;

    /// Returns whether `name` is the encoding of the public key of this configuration's signer.
    fn keyed(&self, name: &[u8]) -> bool;

    /// Decodes the key a peer named `name` is named by, as the public key type of this
    /// configuration.
    fn named(&self, name: &[u8]) -> Result<Arc<dyn Any + Send + Sync>, Error>;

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

/// A signer, the KEM `K` it runs SAKE with, and the default SAKE version.
struct Pair<S, K> {
    signer: S,
    kem: PhantomData<fn() -> K>,
    version: Version,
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
    fn version(&self) -> Version {
        self.version
    }

    fn keyed(&self, name: &[u8]) -> bool {
        self.signer.public_key().encode().as_ref() == name
    }

    fn named(&self, name: &[u8]) -> Result<Arc<dyn Any + Send + Sync>, Error> {
        Ok(Arc::new(named::<S::PublicKey>(name)?))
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

/// A signature of the configuration a [Suite] selects, held as its encoding.
///
/// It encodes as that encoding alone, as the signer of the configuration encodes it, so what a
/// configuration signs reads the same whether [Multi] or a [Sake](super::Sake) with that signer
/// made it. A reader takes the width from the configuration the suite of the signature selects
/// ([Multi::signature_cfg]).
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct Signature(IoBuf);

impl Write for Signature {
    fn write(&self, buf: &mut impl BufMut) {
        buf.put_slice(self.0.as_ref());
    }
}

impl EncodeSize for Signature {
    fn encode_size(&self) -> usize {
        self.0.len()
    }
}

impl Read for Signature {
    /// Width of the signature.
    type Cfg = usize;

    fn read_cfg(buf: &mut impl Buf, width: &usize) -> Result<Self, CodecError> {
        let signature = buf
            .try_take_owned(*width)
            .map_err(|_| CodecError::EndOfBuffer)?;
        Ok(Self(signature))
    }
}

/// Implements [crate::Handshake] with SAKE, running one of several configurations with each
/// peer.
///
/// A configuration is a signer, a KEM, and a default SAKE version, as one [Sake](super::Sake)
/// holds. A peer's [Suite] selects the configuration to run with that peer, so one network can
/// hold peers on different signature schemes and KEMs while it moves from one to another:
///
/// ```text
///   Multi                                peer set
///     (Ed25519,   X25519)   <--------    A: named by its Ed25519 key,       X25519
///     (Ed25519,   ML-KEM)   <--------    B: named by its Ed25519 key,       ML-KEM
///     (ML-DSA-65, ML-KEM)   <--------    C: label for its ML-DSA-65 key,    ML-KEM
/// ```
///
/// Under each configuration, [Multi] sends the same bytes as a [Sake](super::Sake) with that
/// name, signer, KEM, and version, whether it dials or listens. A peer on [Multi] and a peer on
/// [Sake](super::Sake) therefore connect.
///
/// The local peer claims one name under every configuration. It is named by its key only under
/// a configuration whose signer holds that key, and runs [Version::V2] under every other.
///
/// The dialer names its scheme byte under [Version::V2] and nothing under V0 and V1. A listener
/// that accepts several suites from a peer keeps those that run the scheme the dialer claims and
/// runs the first one the dialer's `Syn` verifies under.
///
/// A dial fails with [Error::Unsupported] before it sends anything when its suite selects no
/// configuration. A listener skips accepted suites that select none, and fails with the same
/// error before reading the `Syn` when none is left. When no suite left runs the claimed scheme,
/// it fails before reading the `Syn`, with the first error from resolving a suite or else with
/// [Error::UnacceptedScheme]. A `Syn` longer than the largest `Syn` of a matching configuration
/// fails with [Error::Frame], and one of any other unmatched size with [Error::UnableToDecode].
///
/// # Examples
///
/// ```
/// use commonware_cryptography::{Signer as _, ed25519, secp256r1};
/// use commonware_stream::sake::{self, Multi};
/// use std::time::Duration;
///
/// let old = ed25519::PrivateKey::from_seed(0);
/// let new = secp256r1::standard::PrivateKey::from_seed(0);
/// let handshake = Multi::new(
///     old.public_key(),
///     Duration::from_secs(5),
///     Duration::from_secs(10),
/// )
/// .with(old, sake::X25519, sake::Version::V0)
/// .with(new, sake::X25519, sake::Version::V1);
/// ```
#[derive(Clone)]
pub struct Multi<N> {
    name: N,
    synchrony_bound: Duration,
    max_handshake_age: Duration,
    modes: Vec<(TypeId, Arc<dyn Mode>)>,
}

impl<N> Multi<N> {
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
    /// with the KEM `K`. It runs `version` with a peer whose suite names none. Like a suite's
    /// version, V0 or V1 applies only between two peers named by their keys. The KEM value only
    /// names its type.
    ///
    /// # Panics
    ///
    /// Panics if a configuration with the same public key and KEM types was already added.
    pub fn with<S: Signer, K: Kem>(mut self, signer: S, _kem: K, version: Version) -> Self {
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
                version,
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

    /// Signs `message` in `namespace` with the signer of the configuration `suite` selects.
    ///
    /// Returns `None` if no configuration was added for the suite.
    pub fn sign(&self, suite: &Suite, namespace: &[u8], message: &[u8]) -> Option<Signature> {
        let mode = self.mode(&suite.id)?;
        Some(Signature(mode.sign(namespace, message)))
    }

    /// Returns the width of a [Signature] of the configuration `suite` selects, or `None` if no
    /// configuration was added for the suite.
    pub fn signature_cfg(&self, suite: &Suite) -> Option<usize> {
        Some(self.mode(&suite.id)?.signature_size())
    }

    /// Returns the width of the largest [Signature] of any added configuration.
    pub fn max_signature_size(&self) -> usize {
        self.modes
            .iter()
            .map(|(_, mode)| mode.signature_size())
            .max()
            .unwrap_or(0)
    }
}

impl<N: Array> Multi<N> {
    /// Returns whether `signature` verifies `message` in `namespace` under the key `suite` gives
    /// the peer named `name`.
    ///
    /// The signature is checked under the configuration the suite selects and no other. Returns
    /// `false` if no configuration was added for the suite, if the signature is not one of its
    /// scheme, or if the suite is keyed and `name` is not the encoding of a key of its type.
    pub fn verify(
        &self,
        name: &N,
        suite: &Suite,
        namespace: &[u8],
        message: &[u8],
        signature: &Signature,
    ) -> bool {
        let Some(mode) = self.mode(&suite.id) else {
            return false;
        };
        suite
            .peer_key(mode.as_ref(), &name.encode())
            .is_ok_and(|key| mode.verify(key.as_ref(), namespace, message, signature.0.as_ref()))
    }

    /// Returns whether the key `suite` gives the peer named `name` is `name` itself: a
    /// configuration was added for the suite, its public keys have the type of the name, and the
    /// key encodes as the name does.
    ///
    /// What the peer signs under such a suite verifies under its name alone, whichever KEM and
    /// version the suite runs. A keyed suite of a configuration whose keys have another type
    /// gives the peer another key, even where the two types encode alike.
    pub fn keyed(&self, name: &N, suite: &Suite) -> bool {
        let name = name.encode();
        self.mode(&suite.id)
            .is_some_and(|mode| mode.key_type() == TypeId::of::<N>() && suite.key(&name) == name)
    }
}

impl<N: Array> crate::Handshake for Multi<N> {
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
        send_claim(sink, self.name, version).await?;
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
        F: Future<Output = Option<NonEmptyVec<(Self::Suite, T)>>> + Send,
        T: Send,
    {
        // Consult the bouncer on the unauthenticated claim before any handshake work. Only a
        // successful `listen_end` authenticates it.
        let (peer, claimed) = recv_claim::<N, _>(stream).await?;
        let Some(suites) = bouncer(peer.clone()).await else {
            return Err(Error::PeerRejected(peer.encode().to_vec()));
        };

        // Pair each accepted suite with its configuration, dropping suites with no configuration.
        let accepted: Vec<_> = suites
            .into_iter()
            .filter_map(|(suite, value)| Some((self.mode(&suite.id)?.clone(), suite, value)))
            .collect();
        if accepted.is_empty() {
            return Err(Error::Unsupported);
        }

        // Keep the suites that run the claimed scheme. A V2 dialer claims its scheme byte, and a
        // V0 or V1 dialer claims none. When no suite matches, the first suite that cannot be
        // resolved explains the failure.
        let (dialer, listener) = (peer.encode(), self.name.encode());
        let mut matching = Vec::new();
        let mut unresolved = None;
        for (mode, suite, value) in accepted {
            match suite.resolve(mode.as_ref(), &listener, &dialer) {
                Ok((key, version)) if scheme(version) == claimed => {
                    matching.push((mode, suite, value, key, version));
                }
                Ok(_) => {}
                Err(err) => {
                    unresolved.get_or_insert(err);
                }
            }
        }

        // The dialer ran one of the matching suites without saying which. Read a Syn no larger
        // than the largest Syn of their configurations.
        //
        // Read the clock only after the Syn arrives, so the acceptance window and the SynAck
        // timestamp reflect when the Syn is checked.
        let Some(max_size) = matching.iter().map(|(mode, ..)| mode.syn_size()).max() else {
            return Err(unresolved.unwrap_or(Error::UnacceptedScheme(claimed)));
        };
        let syn = recv_frame(stream, frame_size(max_size)).await?.coalesce();
        let (current_time, ok_timestamps) =
            window(&context, self.synchrony_bound, self.max_handshake_age);

        // Start under the first suite the Syn verifies under. Skip a suite whose configuration
        // sends a Syn of another size, or that resolves to a configuration, key, and version
        // already tried. Return the suite as the bouncer gave it.
        let mut tried: Vec<(TypeId, Vec<u8>, Version)> = Vec::new();
        let mut started = None;
        let mut rejected = None;
        for (mode, suite, value, key, version) in matching {
            if syn.len() != mode.syn_size() {
                continue;
            }
            let attempt = (suite.id.types, suite.key(&dialer).to_vec(), version);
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

        // With nothing started and nothing rejected, every suite was skipped for the size of its
        // Syn, so the Syn is not one a matching configuration sends.
        let Some((suite, value, (state, syn_ack))) = started else {
            return Err(
                rejected.unwrap_or(Error::UnableToDecode(CodecError::Invalid(
                    "Syn",
                    "size must match an accepted configuration",
                ))),
            );
        };
        let size = frame_size(syn_ack.len());
        send_frame(sink, syn_ack, size).await?;

        let ack = recv_handshake_frame::<Ack, _>(stream).await?;

        let transcript = listen_end(state, ack)?;
        Ok((peer, suite, value, transcript))
    }
}

/// Returns the frame bound of a handshake message of `size` bytes.
fn frame_size(size: usize) -> u32 {
    u32::try_from(size).expect("handshake frame size must fit in u32")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Handshake as _,
        cups::{self, Cups},
        sake::{
            self, Sake, X25519,
            test_utils::{Outcome, counted, handshake, relayed, upgrade},
        },
        utils::codec::Error as FrameError,
    };
    use commonware_codec::{Copying, Decode as _, varint::UInt};
    use commonware_cryptography::{
        ChaCha20Poly1305, ed25519,
        handshake::sake::Error as HandshakeError,
        secp256r1::{recoverable, standard as secp256r1},
    };
    use commonware_cryptography_ml_dsa as ml_dsa;
    use commonware_cryptography_ml_kem::MlKem768;
    use commonware_runtime::{Runner as _, deterministic, mocks};
    use commonware_utils::{non_empty_vec, sequence::U64};
    use rstest::rstest;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    const SYNCHRONY_BOUND: Duration = Duration::from_secs(1);
    const MAX_HANDSHAKE_AGE: Duration = Duration::from_secs(1);

    /// Peers are named by Ed25519 public keys. A peer named by its own key is keyed under its
    /// Ed25519 configuration, and a peer named by any other key carries a label.
    type Name = ed25519::PublicKey;

    /// Signature scheme of a test configuration over X25519.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Kind {
        Ed25519,
        Secp256r1,
    }

    /// Returns the Ed25519 public key of `peer`. A peer named by its key goes by it.
    fn key(peer: u64) -> Name {
        ed25519::PrivateKey::from_seed(peer).public_key()
    }

    /// Returns a name for `peer` that is not one of its keys.
    fn label(peer: u64) -> Name {
        key(peer + 100)
    }

    /// Returns the handshake of `peer` under `name` with a configuration for each of `kinds`,
    /// each defaulting to V1.
    fn multi(name: Name, peer: u64, kinds: &[Kind]) -> Multi<Name> {
        let mut handshake = Multi::new(name, SYNCHRONY_BOUND, MAX_HANDSHAKE_AGE);
        for kind in kinds {
            handshake = match kind {
                Kind::Ed25519 => {
                    handshake.with(ed25519::PrivateKey::from_seed(peer), X25519, Version::V1)
                }
                Kind::Secp256r1 => {
                    handshake.with(secp256r1::PrivateKey::from_seed(peer), X25519, Version::V1)
                }
            };
        }
        handshake
    }

    /// Returns the suite of a peer named by its Ed25519 key at `version`.
    fn keyed(version: Option<Version>) -> Suite {
        Suite::keyed::<ed25519::PublicKey, _>(&X25519, version)
    }

    /// Returns the suite of a peer whose name is a label for the `kind` key of `peer`.
    fn labeled(peer: u64, kind: Kind) -> Suite {
        match kind {
            Kind::Ed25519 => Suite::labeled(key(peer), &X25519, 0),
            Kind::Secp256r1 => Suite::labeled(
                secp256r1::PrivateKey::from_seed(peer).public_key(),
                &X25519,
                0,
            ),
        }
    }

    /// Checks that the listener returns the name `dialer` and the suite `expected`, and that
    /// both sides hold the same transcript.
    fn assert_connected<S: PartialEq + fmt::Debug>(
        outcome: Outcome<S, Name>,
        dialer: &Name,
        expected: &S,
    ) {
        let (dialed, listened) = outcome;
        let (name, suite, transcript) = listened.unwrap();
        assert_eq!(&name, dialer);
        assert_eq!(&suite, expected);
        assert_eq!(dialed.unwrap().summarize(), transcript.summarize());
    }

    /// Checks that the listener rejected the dialer's Syn and that the dialer failed too.
    fn assert_rejected<S, N>(outcome: Outcome<S, N>) {
        let (dialed, listened) = outcome;
        assert!(dialed.is_err());
        assert!(matches!(
            listened,
            Err(Error::HandshakeError(HandshakeError::InvalidSignature))
        ));
    }

    /// Checks that a peer on [Multi] and a peer on [Sake], each named by its key, connect at
    /// each version, whether the suite names the version or leaves it to the configuration, and
    /// whichever dials.
    #[rstest]
    fn test_keyed_peers_connect_at_each_version(
        #[values(None, Some(Version::V0), Some(Version::V1), Some(Version::V2(0)))] version: Option<
            Version,
        >,
        #[values(true, false)] multi_dials: bool,
    ) {
        let kinds = [Kind::Secp256r1, Kind::Ed25519];
        let registered = sake::Suite::Keyed { version };
        if multi_dials {
            let outcome = handshake(
                multi(key(0), 0, &kinds),
                key(1),
                keyed(version),
                stock(key(1), 1),
                vec![registered.clone()],
            );
            assert_connected(outcome, &key(0), &registered);
        } else {
            let outcome = handshake(
                stock(key(1), 1),
                key(0),
                registered,
                multi(key(0), 0, &kinds),
                vec![keyed(version)],
            );
            assert_connected(outcome, &key(1), &keyed(version));
        }
    }

    /// Checks that two peers connect under labeled suites of each configuration, whether they
    /// are named by labels or by their Ed25519 keys.
    #[rstest]
    fn test_labeled_suites_connect(
        #[values(Kind::Ed25519, Kind::Secp256r1)] kind: Kind,
        #[values(false, true)] labels: bool,
    ) {
        let kinds = [Kind::Ed25519, Kind::Secp256r1];
        let name = |peer| if labels { label(peer) } else { key(peer) };
        let outcome = handshake(
            multi(name(0), 0, &kinds),
            name(1),
            labeled(1, kind),
            multi(name(1), 1, &kinds),
            vec![labeled(0, kind)],
        );
        assert_connected(outcome, &name(0), &labeled(0, kind));
    }

    /// Checks that a peer named by a label and a peer named by its key connect whatever version
    /// the keyed suite names, whichever dials. The label makes both run V2.
    #[rstest]
    fn test_a_label_overrides_the_registered_version(
        #[values(None, Some(Version::V0), Some(Version::V1), Some(Version::V2(0)))] version: Option<
            Version,
        >,
        #[values(false, true)] label_dials: bool,
    ) {
        let kinds = [Kind::Ed25519];
        let by_label = multi(label(0), 0, &kinds);
        let by_key = multi(key(1), 1, &kinds);
        if label_dials {
            let outcome = handshake(
                by_label,
                key(1),
                keyed(version),
                by_key,
                vec![labeled(0, Kind::Ed25519)],
            );
            assert_connected(outcome, &label(0), &labeled(0, Kind::Ed25519));
        } else {
            let outcome = handshake(
                by_key,
                label(0),
                labeled(0, Kind::Ed25519),
                by_label,
                vec![keyed(version)],
            );
            assert_connected(outcome, &key(1), &keyed(version));
        }
    }

    /// Checks that a listener that accepts suites of several configurations and versions from
    /// a peer runs the one the dialer used, wherever it sits in the list.
    #[rstest]
    #[case::first(labeled(1, Kind::Secp256r1), labeled(0, Kind::Secp256r1))]
    #[case::second(keyed(Some(Version::V1)), keyed(Some(Version::V1)))]
    #[case::last(keyed(Some(Version::V0)), keyed(Some(Version::V0)))]
    fn test_listener_runs_the_suite_the_dialer_used(#[case] dialed: Suite, #[case] used: Suite) {
        let kinds = [Kind::Ed25519, Kind::Secp256r1];
        let accepted = vec![
            labeled(0, Kind::Secp256r1),
            keyed(Some(Version::V1)),
            keyed(Some(Version::V0)),
        ];
        let outcome = handshake(
            multi(key(0), 0, &kinds),
            key(1),
            dialed,
            multi(key(1), 1, &kinds),
            accepted,
        );
        assert_connected(outcome, &key(0), &used);
    }

    /// Checks that a listener that accepts a keyed peer at V1 and at V2 runs the version the
    /// dialer ran, whichever it prefers.
    #[rstest]
    fn test_listener_tells_v2_from_v1(
        #[values(Version::V1, Version::V2(0))] dialed: Version,
        #[values([Version::V1, Version::V2(0)], [Version::V2(0), Version::V1])] accepted: [Version;
            2],
    ) {
        let kinds = [Kind::Ed25519];
        let outcome = handshake(
            multi(key(0), 0, &kinds),
            key(1),
            keyed(Some(dialed)),
            multi(key(1), 1, &kinds),
            accepted.map(|version| keyed(Some(version))).to_vec(),
        );
        assert_connected(outcome, &key(0), &keyed(Some(dialed)));
    }

    /// Checks that a listener that accepts two labeled suites for one key and KEM, with schemes 3
    /// and 7, runs the one whose scheme the dialer claims.
    #[test]
    fn test_listener_runs_the_claimed_scheme() {
        let kinds = [Kind::Ed25519];
        let scheme = |scheme| Suite::labeled(key(0), &X25519, scheme);
        let outcome = handshake(
            multi(label(0), 0, &kinds),
            label(1),
            Suite::labeled(key(1), &X25519, 7),
            multi(label(1), 1, &kinds),
            vec![scheme(3), scheme(7)],
        );
        assert_connected(outcome, &label(0), &scheme(7));
    }

    /// Checks that a listener refuses a dialer whose claimed scheme no accepted suite runs, and
    /// reads nothing past the prelude.
    #[test]
    fn test_listener_refuses_an_unaccepted_scheme() {
        let kinds = [Kind::Ed25519];
        let ((dialed, listened), read) = counted(
            multi(label(0), 0, &kinds),
            label(1),
            Suite::labeled(key(1), &X25519, 7),
            multi(label(1), 1, &kinds),
            vec![Suite::labeled(key(0), &X25519, 3)],
        );
        assert!(dialed.is_err());
        assert!(matches!(listened, Err(Error::UnacceptedScheme(Some(7)))));

        // The prelude is a one-byte length prefix, a name, and a scheme byte.
        assert_eq!(read, 1 + Name::SIZE + 1);
    }

    /// Checks that a [Multi] listener tells apart two labeled suites for one key and KEM that
    /// differ in record version when they carry different scheme bytes, and that records pass in
    /// both directions.
    #[test]
    fn test_scheme_selects_the_record_version() {
        let kinds = [Kind::Ed25519, Kind::Secp256r1];
        let suite = |peer, scheme, record| cups::Suite {
            handshake: Suite::labeled(
                secp256r1::PrivateKey::from_seed(peer).public_key(),
                &X25519,
                scheme,
            ),
            version: Some(record),
        };
        for (v3, v7) in [
            (cups::Version::V0, cups::Version::V1),
            (cups::Version::V1, cups::Version::V0),
        ] {
            let accepted = vec![suite(0, 3, v3), suite(0, 7, v7)];
            let (peer, used, delivered) = upgrade(
                Cups::<_, ChaCha20Poly1305>::new(multi(label(0), 0, &kinds), v3),
                label(1),
                suite(1, 7, v7),
                Cups::<_, ChaCha20Poly1305>::new(multi(label(1), 1, &kinds), v3),
                accepted.clone(),
            );
            assert_eq!(peer, label(0));
            assert_eq!(used, accepted[1]);
            delivered.unwrap();
        }
    }

    /// Checks that a relay cannot move a [Multi] dialer to another scheme the listener accepts
    /// for the same key and KEM. The relay rewrites the scheme byte of the prelude from 7 to 3,
    /// and the `Syn` the dialer signed under scheme 7 fails under scheme 3.
    #[test]
    fn test_a_relay_cannot_change_the_scheme() {
        let kinds = [Kind::Ed25519];
        let scheme = |scheme| Suite::labeled(key(0), &X25519, scheme);
        let outcome = relayed(
            multi(label(0), 0, &kinds),
            label(1),
            Suite::labeled(key(1), &X25519, 7),
            multi(label(1), 1, &kinds),
            vec![scheme(3), scheme(7)],
            |prelude| {
                assert_eq!(prelude[Name::SIZE], 7);
                prelude[Name::SIZE] = 3;
            },
        );
        assert_rejected(outcome);
    }

    /// Checks that a [Multi] dialer that claims no scheme reaches only V0 and V1 suites, and a
    /// dialer that claims one reaches only V2 suites with that scheme. A listener whose accepted
    /// suites match no claim refuses the dialer before reading the `Syn`.
    #[test]
    fn test_claim_separates_v2_from_v0_and_v1() {
        let kinds = [Kind::Ed25519, Kind::Secp256r1];
        let labeled_secp =
            Suite::labeled(secp256r1::PrivateKey::from_seed(0).public_key(), &X25519, 1);

        // V0 and V1 dialers each connect under the keyed suite of their version.
        for version in [Version::V0, Version::V1] {
            let expected = keyed(Some(version));
            let outcome = handshake(
                multi(key(0), 0, &kinds),
                key(1),
                expected.clone(),
                multi(key(1), 1, &kinds),
                vec![
                    labeled_secp.clone(),
                    keyed(Some(Version::V1)),
                    keyed(Some(Version::V0)),
                ],
            );
            assert_connected(outcome, &key(0), &expected);
        }

        // A V2 dialer claims a scheme that no V0 or V1 suite runs.
        let ((dialed, listened), read) = counted(
            multi(key(0), 0, &kinds),
            key(1),
            keyed(Some(Version::V2(5))),
            multi(key(1), 1, &kinds),
            vec![keyed(Some(Version::V1)), keyed(Some(Version::V0))],
        );
        assert!(dialed.is_err());
        assert!(matches!(listened, Err(Error::UnacceptedScheme(Some(5)))));
        assert_eq!(read, 1 + Name::SIZE + 1);

        // A V1 dialer claims no scheme, and the only accepted suite runs V2.
        let ((dialed, listened), read) = counted(
            multi(key(0), 0, &kinds),
            key(1),
            keyed(Some(Version::V1)),
            multi(key(1), 1, &kinds),
            vec![Suite::labeled(key(0), &X25519, 1)],
        );
        assert!(dialed.is_err());
        assert!(matches!(listened, Err(Error::UnacceptedScheme(None))));
        assert_eq!(read, 1 + Name::SIZE);
    }

    /// Checks that [Multi::listen] takes a prelude of a name alone or of a name and a scheme
    /// byte to the bouncer, and rejects one of any other length before it, with an error and no
    /// panic.
    #[rstest]
    // No bytes.
    #[case::empty(0)]
    // One byte short of a name.
    #[case::short(Name::SIZE - 1)]
    // A name. The listener then waits for a `Syn`, and the stream is closed.
    #[case::name(Name::SIZE)]
    // A name and a scheme byte that no accepted suite runs.
    #[case::name_and_scheme(Name::SIZE + 1)]
    // One byte more than a name and a scheme byte.
    #[case::long(Name::SIZE + 2)]
    fn test_listen_checks_the_prelude_length(#[case] len: usize) {
        // One byte more than the frame bound.
        const LONG: usize = Name::SIZE + 2;

        deterministic::Runner::timed(Duration::from_secs(5)).start(move |context| async move {
            // Send a name cut or padded to `len` bytes, then close the stream.
            let (mut dialer_sink, mut listener_stream) = mocks::Channel::init();
            let (mut listener_sink, _dialer_stream) = mocks::Channel::init();
            let mut prelude = key(0).encode().to_vec();
            prelude.resize(len, 9);
            send_frame(&mut dialer_sink, prelude, u32::MAX)
                .await
                .unwrap();
            drop(dialer_sink);

            // Listen, and record whether the bouncer is asked about that name.
            let asked = AtomicBool::new(false);
            let result = multi(key(1), 1, &[Kind::Ed25519])
                .listen(
                    context,
                    b"sake",
                    |name| {
                        assert_eq!(name, key(0));
                        asked.store(true, Ordering::Relaxed);
                        async move { Some(non_empty_vec![(keyed(None), ())]) }
                    },
                    &mut listener_stream,
                    &mut listener_sink,
                )
                .await;

            // Only a prelude of a valid length reaches the bouncer.
            match len.checked_sub(Name::SIZE) {
                None => assert!(matches!(result, Err(Error::UnableToDecode(_)))),
                Some(0) => assert!(matches!(
                    result,
                    Err(Error::Frame(FrameError::RecvFailed(_)))
                )),
                Some(1) => assert!(matches!(result, Err(Error::UnacceptedScheme(Some(9))))),
                Some(_) => assert!(matches!(
                    result,
                    Err(Error::Frame(FrameError::RecvTooLarge(LONG)))
                )),
            }
            assert_eq!(
                asked.load(Ordering::Relaxed),
                (Name::SIZE..LONG).contains(&len)
            );
        });
    }

    /// Checks that once a suite runs the claimed scheme, the listener reports the error of checking
    /// the `Syn` under it and not the error of a later suite it cannot resolve. A secp256r1 key
    /// is longer than an Ed25519 name, so the keyed secp256r1 suite cannot be resolved.
    #[test]
    fn test_verification_error_outranks_a_resolution_error() {
        let kinds = [Kind::Ed25519, Kind::Secp256r1];
        let outcome = handshake(
            multi(label(0), 0, &kinds),
            label(1),
            Suite::labeled(key(1), &X25519, 7),
            multi(label(1), 1, &kinds),
            vec![
                Suite::labeled(key(2), &X25519, 7),
                Suite::keyed::<secp256r1::PublicKey, _>(&X25519, None),
            ],
        );
        assert_rejected(outcome);
    }

    /// Wraps a configuration and counts the `Syn`s it is asked to check and the names it is
    /// asked to compare with the key of its signer.
    struct Counting {
        inner: Arc<dyn Mode>,
        listens: Arc<AtomicUsize>,
        asked: AtomicUsize,
    }

    impl Mode for Counting {
        fn version(&self) -> Version {
            self.inner.version()
        }

        fn keyed(&self, name: &[u8]) -> bool {
            self.asked.fetch_add(1, Ordering::Relaxed);
            self.inner.keyed(name)
        }

        fn named(&self, name: &[u8]) -> Result<Arc<dyn Any + Send + Sync>, Error> {
            self.inner.named(name)
        }

        fn key_type(&self) -> TypeId {
            self.inner.key_type()
        }

        fn syn_size(&self) -> usize {
            self.inner.syn_size()
        }

        fn syn_ack_size(&self) -> usize {
            self.inner.syn_ack_size()
        }

        fn dial(
            &self,
            rng: &mut dyn CryptoRng,
            session: Session<'_>,
            key: &(dyn Any + Send + Sync),
        ) -> (IoBuf, DialEnd) {
            self.inner.dial(rng, session, key)
        }

        fn listen(
            &self,
            rng: &mut dyn CryptoRng,
            session: Session<'_>,
            key: &(dyn Any + Send + Sync),
            syn: IoBuf,
        ) -> Result<(ListenState, IoBuf), Error> {
            self.listens.fetch_add(1, Ordering::Relaxed);
            self.inner.listen(rng, session, key, syn)
        }

        fn signature_size(&self) -> usize {
            self.inner.signature_size()
        }

        fn sign(&self, namespace: &[u8], message: &[u8]) -> IoBuf {
            self.inner.sign(namespace, message)
        }

        fn verify(
            &self,
            key: &(dyn Any + Send + Sync),
            namespace: &[u8],
            message: &[u8],
            signature: &[u8],
        ) -> bool {
            self.inner.verify(key, namespace, message, signature)
        }
    }

    /// Wraps the configuration of `handshake` for key type `P` and KEM `K` in [Counting], and
    /// returns the count of `Syn`s it checks.
    fn counting<P: 'static, K: 'static>(handshake: &mut Multi<Name>) -> Arc<AtomicUsize> {
        let id = Id::of::<P, K>();
        let listens = Arc::new(AtomicUsize::new(0));
        for (types, mode) in &mut handshake.modes {
            if *types == id.types {
                *mode = Arc::new(Counting {
                    inner: mode.clone(),
                    listens: listens.clone(),
                    asked: AtomicUsize::default(),
                });
            }
        }
        listens
    }

    /// Checks that a listener checks the `Syn` only under suites that carry the claimed scheme,
    /// even when the configuration of another accepted suite sends a `Syn` of the same size.
    #[test]
    fn test_listener_checks_only_the_claimed_scheme() {
        assert_eq!(
            Syn::<ed25519::Signature, X25519>::SIZE,
            Syn::<secp256r1::Signature, X25519>::SIZE
        );
        let kinds = [Kind::Ed25519, Kind::Secp256r1];
        let secp = |peer| secp256r1::PrivateKey::from_seed(peer).public_key();
        let mut listener = multi(label(1), 1, &kinds);
        let ed25519_checks = counting::<ed25519::PublicKey, X25519>(&mut listener);
        let secp256r1_checks = counting::<secp256r1::PublicKey, X25519>(&mut listener);
        let accepted = vec![
            Suite::labeled(key(0), &X25519, 3),
            Suite::labeled(secp(0), &X25519, 7),
        ];
        let outcome = handshake(
            multi(label(0), 0, &kinds),
            label(1),
            Suite::labeled(secp(1), &X25519, 7),
            listener,
            accepted.clone(),
        );
        assert_connected(outcome, &label(0), &accepted[1]);
        assert_eq!(ed25519_checks.load(Ordering::Relaxed), 0);
        assert_eq!(secp256r1_checks.load(Ordering::Relaxed), 1);
    }

    /// Checks that a listener that accepts a peer named by its key at V1 and at V2 checks the
    /// `Syn` once, under the version the first frame claims, although it prefers the other. Both
    /// peers run through [Counting], and the dialer checks no `Syn`.
    #[rstest]
    // The dialer claims a scheme byte and the listener prefers V1.
    #[case::v2(Version::V2(7), Version::V1)]
    // The dialer claims no scheme byte and the listener prefers V2.
    #[case::v1(Version::V1, Version::V2(7))]
    fn test_listener_checks_only_the_claimed_version(
        #[case] dialed: Version,
        #[case] preferred: Version,
    ) {
        // Count the `Syn`s each peer checks.
        let kinds = [Kind::Ed25519];
        let mut dialer = multi(key(0), 0, &kinds);
        let dialer_checks = counting::<ed25519::PublicKey, X25519>(&mut dialer);
        let mut listener = multi(key(1), 1, &kinds);
        let listener_checks = counting::<ed25519::PublicKey, X25519>(&mut listener);

        // Dial under the version the listener prefers less.
        let accepted = vec![keyed(Some(preferred)), keyed(Some(dialed))];
        let outcome = handshake(
            dialer,
            key(1),
            keyed(Some(dialed)),
            listener,
            accepted.clone(),
        );

        // The listener ran the dialed suite after one check.
        assert_connected(outcome, &key(0), &accepted[1]);
        assert_eq!(dialer_checks.load(Ordering::Relaxed), 0);
        assert_eq!(listener_checks.load(Ordering::Relaxed), 1);
    }

    /// Checks that resolving a suite compares the local name with the key of the signer only for
    /// a keyed suite at V0 or V1, the one case the answer decides, and only once the peer's name
    /// gives a key. `default` is the version of the configuration, and `expected` the version
    /// the suite resolves to, or `None` if it fails to resolve.
    #[rstest]
    #[case::labeled(labeled(1, Kind::Ed25519), Version::V1, key(1).encode().to_vec(), Some(Version::V2(0)), 0)]
    #[case::keyed_v2(keyed(Some(Version::V2(7))), Version::V1, key(1).encode().to_vec(), Some(Version::V2(7)), 0)]
    #[case::keyed_v1(keyed(Some(Version::V1)), Version::V1, key(1).encode().to_vec(), Some(Version::V1), 1)]
    #[case::keyed_default(keyed(None), Version::V1, key(1).encode().to_vec(), Some(Version::V1), 1)]
    #[case::keyed_v2_default(keyed(None), Version::V2(5), key(1).encode().to_vec(), Some(Version::V2(5)), 0)]
    #[case::invalid_peer(keyed(Some(Version::V1)), Version::V1, vec![0; 3], None, 0)]
    fn test_resolve_asks_for_the_local_key_only_when_it_decides(
        #[case] suite: Suite,
        #[case] default: Version,
        #[case] peer: Vec<u8>,
        #[case] expected: Option<Version>,
        #[case] asked: usize,
    ) {
        let handshake = Multi::new(key(0), SYNCHRONY_BOUND, MAX_HANDSHAKE_AGE).with(
            ed25519::PrivateKey::from_seed(0),
            X25519,
            default,
        );
        let mode = Counting {
            inner: handshake.mode(&suite.id).unwrap().clone(),
            listens: Arc::default(),
            asked: AtomicUsize::default(),
        };
        let resolved = suite.resolve(&mode, &key(0).encode(), &peer);
        assert_eq!(resolved.ok().map(|(_, version)| version), expected);
        assert_eq!(mode.asked.load(Ordering::Relaxed), asked);
    }

    /// Returns a [Sake] handshake of `peer` under `name` over Ed25519 and X25519, defaulting
    /// to V1.
    fn stock<N>(name: N, peer: u64) -> Sake<ed25519::PrivateKey, X25519, N> {
        Sake {
            name,
            signer: ed25519::PrivateKey::from_seed(peer),
            kem: X25519,
            synchrony_bound: SYNCHRONY_BOUND,
            max_handshake_age: MAX_HANDSHAKE_AGE,
            version: Version::V1,
        }
    }

    /// Checks that a peer on [Multi] and a peer on [Sake] with one of its configurations, each
    /// named by a label, connect under labeled suites, whichever side dials.
    #[test]
    fn test_labeled_peers_connect_with_sake() {
        let kinds = [Kind::Secp256r1, Kind::Ed25519];
        let suites = |peer| {
            (
                labeled(peer, Kind::Ed25519),
                sake::Suite::Labeled {
                    key: key(peer),
                    scheme: 0,
                },
            )
        };

        // The peer on Multi dials.
        let outcome = handshake(
            multi(label(0), 0, &kinds),
            label(1),
            suites(1).0,
            stock(label(1), 1),
            vec![suites(0).1],
        );
        assert_connected(outcome, &label(0), &suites(0).1);

        // The peer on Sake dials.
        let outcome = handshake(
            stock(label(1), 1),
            label(0),
            suites(0).1,
            multi(label(0), 0, &kinds),
            vec![suites(1).0],
        );
        assert_connected(outcome, &label(1), &suites(1).0);
    }

    /// A way to have a connection filed under a name its peer never used, given two names that
    /// are registered with one key.
    #[derive(Clone, Copy, Debug)]
    enum Relay {
        /// The dialer dials a label that was registered with the listener's key. Its frames
        /// reach the listener unchanged.
        Dialed,
        /// The dialer dials the listener by its label. The relay replaces the name the dialer
        /// claims with a label that was registered with the dialer's key.
        Claimed,
        /// The listener is named by a label. The dialer, named by its key, dials the listener's
        /// key as a name, registered as a keyed peer at V1. Its frames reach the listener
        /// unchanged.
        Squatted,
    }

    /// Runs a relayed handshake from peer 0 to peer 1. Both peers run [Multi] if `stacked` and
    /// [Sake] otherwise.
    fn relay(stacked: bool, relay: Relay) -> Outcome<(), Name> {
        // Name the peers, the name the dialer dials, and the name the relay claims.
        let third = label(9);
        let (dialer, listener, dialed, claim) = match relay {
            Relay::Dialed => (label(0), label(1), third, None),
            Relay::Claimed => (label(0), label(1), label(1), Some(third)),
            Relay::Squatted => (key(0), label(1), key(1), None),
        };

        // The relay replaces the name in the dialer's prelude with the claim, if any.
        let rewrite = move |prelude: &mut Vec<u8>| {
            if let Some(claim) = claim {
                let claim = claim.encode();
                prelude[..claim.len()].copy_from_slice(&claim);
            }
        };

        // The dialer registers the dialed name with the listener's key, and the listener
        // registers the claimed name with the dialer's key.
        let squatted = matches!(relay, Relay::Squatted);
        if stacked {
            let kinds = [Kind::Ed25519];
            let (toward, from) = if squatted {
                (keyed(Some(Version::V1)), keyed(Some(Version::V1)))
            } else {
                (labeled(1, Kind::Ed25519), labeled(0, Kind::Ed25519))
            };
            let (dialing, listening) = relayed(
                multi(dialer, 0, &kinds),
                dialed,
                toward,
                multi(listener, 1, &kinds),
                vec![from],
                rewrite,
            );
            return (
                dialing,
                listening.map(|(name, _, transcript)| (name, (), transcript)),
            );
        }
        let (toward, from) = if squatted {
            let keyed = sake::Suite::Keyed {
                version: Some(Version::V1),
            };
            (keyed.clone(), keyed)
        } else {
            (
                sake::Suite::Labeled {
                    key: key(1),
                    scheme: 0,
                },
                sake::Suite::Labeled {
                    key: key(0),
                    scheme: 0,
                },
            )
        };
        let (dialing, listening) = relayed(
            stock(dialer, 0),
            dialed,
            toward,
            stock(listener, 1),
            vec![from],
            rewrite,
        );
        (
            dialing,
            listening.map(|(name, _, transcript)| (name, (), transcript)),
        )
    }

    /// Checks that a handshake relayed between two names that share a key is rejected at the
    /// listener's first check. The first relay fails only if the listener's name is committed,
    /// the second only if the dialer's is, and the third only if a peer named by a label runs
    /// V2 whatever version it registered. The V1 dialer of the third claims no scheme, so the
    /// listener refuses it before it reads the `Syn`.
    #[rstest]
    fn test_a_relay_between_names_is_rejected(
        #[values(false, true)] stacked: bool,
        #[values(Relay::Dialed, Relay::Claimed, Relay::Squatted)] kind: Relay,
    ) {
        let outcome = relay(stacked, kind);
        if matches!(kind, Relay::Squatted) {
            assert!(outcome.0.is_err());
            assert!(matches!(outcome.1, Err(Error::UnacceptedScheme(None))));
        } else {
            assert_rejected(outcome);
        }
    }

    /// Checks that a peer is named by its key per configuration. Two secp256r1 schemes encode
    /// keys alike, so a name can be the key of either. A peer named by its standard key that
    /// holds another recoverable key is named by a label under the recoverable configuration.
    /// It runs V2 there, even with a dialer it registers at V1.
    #[test]
    fn test_a_peer_is_keyed_per_configuration() {
        // Names are standard keys. A recoverable key has the same encoding.
        type Wide = secp256r1::PublicKey;
        let name = |key: recoverable::PublicKey| Wide::decode(Copying(&key.encode())).unwrap();
        let signer = recoverable::PrivateKey::from_seed;
        let suite = Suite::keyed::<recoverable::PublicKey, _>(&X25519, Some(Version::V1));
        let dialer = || {
            Multi::new(
                name(signer(0).public_key()),
                SYNCHRONY_BOUND,
                MAX_HANDSHAKE_AGE,
            )
            .with(signer(0), X25519, Version::V1)
        };

        // A listener named by its recoverable key accepts the dial at V1.
        let listener = Multi::new(
            name(signer(1).public_key()),
            SYNCHRONY_BOUND,
            MAX_HANDSHAKE_AGE,
        )
        .with(signer(1), X25519, Version::V1);
        let (dialed, listened) = handshake(
            dialer(),
            name(signer(1).public_key()),
            suite.clone(),
            listener,
            vec![suite.clone()],
        );
        assert_eq!(dialed.unwrap().summarize(), listened.unwrap().2.summarize());

        // A listener named by its standard key holds another recoverable key. The dialer
        // registers that key under the listener's name and so runs V2. The listener registers
        // the dialer at V1 and runs V2 too, because its own name is not its recoverable key.
        let standard = secp256r1::PrivateKey::from_seed(2);
        let listener: Multi<Wide> =
            Multi::new(standard.public_key(), SYNCHRONY_BOUND, MAX_HANDSHAKE_AGE)
                .with(standard.clone(), X25519, Version::V1)
                .with(signer(1), X25519, Version::V1);
        let (dialed, listened) = handshake(
            dialer(),
            standard.public_key(),
            Suite::labeled(signer(1).public_key(), &X25519, 0),
            listener,
            vec![suite],
        );
        assert_eq!(dialed.unwrap().summarize(), listened.unwrap().2.summarize());
    }

    /// Checks that a keyed suite for a name that is not the encoding of a key fails without a
    /// panic, whether the peer that holds it dials or listens.
    #[rstest]
    fn test_a_keyed_name_must_be_a_key(#[values(false, true)] stacked: bool) {
        // A secp256r1 key is longer than an Ed25519 name, and an Ed25519 key than a number.
        let run = |dial: bool| -> (Result<Transcript, Error>, bool) {
            if stacked {
                let kinds = [Kind::Ed25519, Kind::Secp256r1];
                let unnamed = Suite::keyed::<secp256r1::PublicKey, _>(&X25519, None);
                let (dialed, accepted) = if dial {
                    (unnamed, labeled(0, Kind::Secp256r1))
                } else {
                    (labeled(1, Kind::Secp256r1), unnamed)
                };
                let (dialing, listening) = handshake(
                    multi(key(0), 0, &kinds),
                    key(1),
                    dialed,
                    multi(key(1), 1, &kinds),
                    vec![accepted],
                );
                let undecodable = matches!(listening, Err(Error::UnableToDecode(_)));
                return (dialing, undecodable);
            }
            let unnamed = sake::Suite::Keyed { version: None };
            let (dialed, accepted) = if dial {
                (
                    unnamed,
                    sake::Suite::Labeled {
                        key: key(0),
                        scheme: 0,
                    },
                )
            } else {
                (
                    sake::Suite::Labeled {
                        key: key(1),
                        scheme: 0,
                    },
                    unnamed,
                )
            };
            let (dialing, listening) = handshake(
                stock(U64::new(0), 0),
                U64::new(1),
                dialed,
                stock(U64::new(1), 1),
                vec![accepted],
            );
            let undecodable = matches!(listening, Err(Error::UnableToDecode(_)));
            (dialing, undecodable)
        };

        // The dialer cannot resolve the suite.
        let (dialed, undecodable) = run(true);
        assert!(matches!(dialed, Err(Error::UnableToDecode(_))));
        assert!(!undecodable);

        // The listener cannot resolve the only suite it accepts.
        let (dialed, undecodable) = run(false);
        assert!(dialed.is_err());
        assert!(undecodable);
    }

    /// Checks that a suite with no local configuration fails with [Error::Unsupported] on the side
    /// that lacks it, whether that side dials or listens.
    #[test]
    fn test_unconfigured_suite_is_unsupported() {
        let both = [Kind::Ed25519, Kind::Secp256r1];

        // The dialer holds no Secp256r1 configuration.
        let (dialed, listened) = handshake(
            multi(key(0), 0, &[Kind::Ed25519]),
            key(1),
            labeled(1, Kind::Secp256r1),
            multi(key(1), 1, &both),
            vec![labeled(0, Kind::Secp256r1)],
        );
        assert!(matches!(dialed, Err(Error::Unsupported)));
        assert!(matches!(listened, Err(Error::Frame(_))));

        // The listener holds no Secp256r1 configuration.
        let (dialed, listened) = handshake(
            multi(key(0), 0, &both),
            key(1),
            labeled(1, Kind::Secp256r1),
            multi(key(1), 1, &[Kind::Ed25519]),
            vec![labeled(0, Kind::Secp256r1)],
        );
        assert!(dialed.is_err());
        assert!(matches!(listened, Err(Error::Unsupported)));
    }

    /// Checks that a listener connects a dialer that ran V2 under its Ed25519 key when the suite
    /// it accepts selects that key at V2, and that the handshake fails on both sides when the
    /// accepted suite selects another configuration, another version, or another key.
    #[rstest]
    #[case::same_key(labeled(0, Kind::Ed25519), true)]
    #[case::configuration(labeled(0, Kind::Secp256r1), false)]
    #[case::version(keyed(Some(Version::V0)), false)]
    #[case::key(labeled(2, Kind::Ed25519), false)]
    fn test_listener_rejects_a_suite_it_does_not_accept(
        #[case] accepted: Suite,
        #[case] connects: bool,
    ) {
        let kinds = [Kind::Ed25519, Kind::Secp256r1];
        let (dialed, listened) = handshake(
            multi(key(0), 0, &kinds),
            key(1),
            keyed(Some(Version::V2(0))),
            multi(key(1), 1, &kinds),
            vec![accepted],
        );
        assert_eq!(dialed.is_ok(), connects);
        assert_eq!(listened.is_ok(), connects);
    }

    /// Returns the handshake of `peer` under `name` with an X25519 and a `kem` configuration
    /// for its Ed25519 key, each at V1.
    fn two_kems<K: Kem>(name: Name, peer: u64, kem: K) -> Multi<Name> {
        Multi::new(name, SYNCHRONY_BOUND, MAX_HANDSHAKE_AGE)
            .with(ed25519::PrivateKey::from_seed(peer), X25519, Version::V1)
            .with(ed25519::PrivateKey::from_seed(peer), kem, Version::V1)
    }

    /// Checks that the KEM of a suite tells apart two configurations with one key type. A listener
    /// that accepts only the X25519 suite refuses to read the larger ML-KEM-768 Syn.
    #[rstest]
    #[case::same_kem(true)]
    #[case::other_kem(false)]
    fn test_kem_selects_the_configuration(#[case] same: bool) {
        let post_quantum = Suite::keyed::<ed25519::PublicKey, _>(&MlKem768, None);
        let accepted = if same {
            post_quantum.clone()
        } else {
            keyed(None)
        };
        let outcome = handshake(
            two_kems(key(0), 0, MlKem768),
            key(1),
            post_quantum,
            two_kems(key(1), 1, MlKem768),
            vec![accepted.clone()],
        );
        if same {
            assert_connected(outcome, &key(0), &accepted);
        } else {
            assert!(outcome.0.is_err());
            assert!(matches!(outcome.1, Err(Error::Frame(_))));
        }
    }

    /// Checks that a listener fails to decode a Syn that is not the size any accepted
    /// configuration sends. The listener accepts only the ML-KEM-768 suite, whose Syn bounds the
    /// frame it reads, and the dialer sends the shorter X25519 Syn.
    #[test]
    fn test_listener_rejects_a_syn_of_another_size() {
        let post_quantum = Suite::keyed::<ed25519::PublicKey, _>(&MlKem768, None);
        let (dialed, listened) = handshake(
            two_kems(key(0), 0, MlKem768),
            key(1),
            keyed(None),
            two_kems(key(1), 1, MlKem768),
            vec![post_quantum],
        );
        assert!(dialed.is_err());
        assert!(matches!(listened, Err(Error::UnableToDecode(_))));
    }

    /// Checks that a listener rejects the length prefix of a Syn larger than any accepted
    /// configuration sends, without waiting for its body. The dialer sends its name and only the
    /// prefix of an ML-KEM-768 Syn, and the listener accepts only the X25519 suite.
    #[test]
    fn test_listener_rejects_an_oversized_syn_prefix() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let (mut dialer_sink, mut listener_stream) = mocks::Channel::init();
            let (mut listener_sink, _dialer_stream) = mocks::Channel::init();

            // Send the name and the prefix of the Syn, and keep the channel open.
            send_handshake_frame(&mut dialer_sink, key(0))
                .await
                .unwrap();
            let size = Syn::<ed25519::Signature, MlKem768>::SIZE;
            dialer_sink
                .send(IoBuf::from(UInt(frame_size(size)).encode()))
                .await
                .unwrap();

            let result = two_kems(key(1), 1, MlKem768)
                .listen(
                    context,
                    b"sake",
                    |_| async move { Some(non_empty_vec![(keyed(None), ())]) },
                    &mut listener_stream,
                    &mut listener_sink,
                )
                .await;
            assert!(matches!(
                result,
                Err(Error::Frame(FrameError::RecvTooLarge(n))) if n == size
            ));
        });
    }

    /// Checks that a listener that accepts suites whose Syns differ in size runs the less preferred
    /// one when the dialer used it. The listener reads a Syn of either size, so the order of the
    /// accepted suites does not decide which KEM it can run.
    #[rstest]
    // The listener prefers ML-KEM-768, and the dialer runs X25519 with the smaller Syn.
    #[case::smaller_syn(false)]
    // The listener prefers X25519, and the dialer runs ML-KEM-768 with the larger Syn.
    #[case::larger_syn(true)]
    fn test_listener_runs_a_less_preferred_kem(#[case] post_quantum: bool) {
        // Put the dialer's suite second in the listener's preference order.
        let classical = keyed(None);
        let quantum = Suite::keyed::<ed25519::PublicKey, _>(&MlKem768, None);
        let (dialed, preferred) = if post_quantum {
            (quantum, classical)
        } else {
            (classical, quantum)
        };
        let outcome = handshake(
            two_kems(key(0), 0, MlKem768),
            key(1),
            dialed.clone(),
            two_kems(key(1), 1, MlKem768),
            vec![preferred, dialed.clone()],
        );
        assert_connected(outcome, &key(0), &dialed);
    }

    /// Checks that suites compare by configuration, kind, and version or key.
    #[test]
    fn test_suite_equality() {
        // A keyed suite that names no version is not one that names the default.
        assert_eq!(keyed(None), keyed(None));
        assert_ne!(keyed(None), keyed(Some(Version::V1)));
        assert_ne!(keyed(Some(Version::V0)), keyed(Some(Version::V1)));
        assert_ne!(keyed(Some(Version::V1)), keyed(Some(Version::V2(0))));
        assert_ne!(keyed(Some(Version::V2(1))), keyed(Some(Version::V2(2))));
        assert_ne!(
            keyed(None),
            Suite::keyed::<secp256r1::PublicKey, _>(&X25519, None)
        );

        // A labeled suite is never a keyed one, even for the same key type.
        let ed25519 = labeled(0, Kind::Ed25519);
        assert_eq!(ed25519, labeled(0, Kind::Ed25519));
        assert_ne!(ed25519, labeled(1, Kind::Ed25519));
        assert_ne!(ed25519, labeled(0, Kind::Secp256r1));
        assert_ne!(ed25519, keyed(None));

        // Suites that differ in the KEM alone are different suites.
        assert_ne!(
            keyed(None),
            Suite::keyed::<ed25519::PublicKey, _>(&MlKem768, None)
        );
        assert_ne!(ed25519, Suite::labeled(key(0), &MlKem768, 0));

        // Labeled suites that differ in the scheme alone are different suites.
        assert_ne!(ed25519, Suite::labeled(key(0), &X25519, 1));
    }

    /// Checks that `Debug` tells apart, as a log must, suites that differ in the key type or
    /// version of a keyed suite, in the key or scheme of a labeled one, or in the KEM.
    #[test]
    fn test_suite_debug() {
        let shown = |suite: &Suite| format!("{suite:?}");

        // A keyed suite shows its version, and differs by key type, version and KEM.
        let version = Some(Version::V2(7));
        let suite = shown(&keyed(version));
        assert!(suite.starts_with("Keyed {"), "{suite}");
        assert!(suite.contains("version: Some(V2(7))"), "{suite}");
        assert_ne!(suite, shown(&keyed(Some(Version::V2(8)))));
        assert_ne!(
            suite,
            shown(&Suite::keyed::<secp256r1::PublicKey, _>(&X25519, version))
        );
        assert_ne!(
            suite,
            shown(&Suite::keyed::<ed25519::PublicKey, _>(&MlKem768, version))
        );

        // A labeled suite shows its key and scheme, and differs by key, scheme and KEM.
        let suite = shown(&Suite::labeled(key(0), &X25519, 7));
        assert!(suite.starts_with("Labeled {"), "{suite}");
        assert!(suite.contains(&hex(&key(0).encode())), "{suite}");
        assert!(suite.contains("scheme: 7"), "{suite}");
        assert_ne!(suite, shown(&Suite::labeled(key(1), &X25519, 7)));
        assert_ne!(suite, shown(&Suite::labeled(key(0), &X25519, 8)));
        assert_ne!(suite, shown(&Suite::labeled(key(0), &MlKem768, 7)));
    }

    /// Checks that a configuration cannot be added twice.
    #[test]
    #[should_panic(expected = "must be added at most once")]
    fn test_configuration_is_added_once() {
        let _ = multi(key(0), 0, &[Kind::Ed25519, Kind::Ed25519]);
    }

    const NAMESPACE: &[u8] = b"multi_signatures";
    const MESSAGE: &[u8] = b"message";

    /// Checks that a signature made for a suite verifies under the key that suite gives the peer
    /// and under no other: not for another message, under a suite that gives another key, or under
    /// a suite of the other configuration with the same peer's key.
    #[rstest]
    fn test_signature_verifies_under_its_configuration(
        #[values(Kind::Ed25519, Kind::Secp256r1)] kind: Kind,
    ) {
        let kinds = [Kind::Ed25519, Kind::Secp256r1];
        let other = match kind {
            Kind::Ed25519 => Kind::Secp256r1,
            Kind::Secp256r1 => Kind::Ed25519,
        };
        let signer = multi(label(0), 0, &kinds);
        let verifier = multi(label(1), 1, &kinds);

        // The signature verifies under the suite it was made for.
        let suite = labeled(0, kind);
        let signature = signer.sign(&suite, NAMESPACE, MESSAGE).unwrap();
        assert!(verifier.verify(&label(0), &suite, NAMESPACE, MESSAGE, &signature));
        assert!(!verifier.verify(&label(0), &suite, NAMESPACE, b"other", &signature));

        // A suite that gives another key, or selects the other configuration, rejects it.
        assert!(!verifier.verify(&label(0), &labeled(2, kind), NAMESPACE, MESSAGE, &signature));
        assert!(!verifier.verify(
            &label(0),
            &labeled(0, other),
            NAMESPACE,
            MESSAGE,
            &signature
        ));
    }

    /// Checks that a keyed suite verifies under the key the name encodes, and rejects a name that
    /// is another key or is not a key of the configuration's type.
    #[test]
    fn test_keyed_signature_verifies_under_the_name() {
        let kinds = [Kind::Ed25519, Kind::Secp256r1];
        let signer = multi(key(0), 0, &kinds);
        let verifier = multi(key(1), 1, &kinds);
        let signature = signer.sign(&keyed(None), NAMESPACE, MESSAGE).unwrap();
        assert!(verifier.verify(&key(0), &keyed(None), NAMESPACE, MESSAGE, &signature));
        assert!(!verifier.verify(&key(2), &keyed(None), NAMESPACE, MESSAGE, &signature));

        // An Ed25519 name is not the encoding of a secp256r1 key.
        let secp = Suite::keyed::<secp256r1::PublicKey, _>(&X25519, None);
        let signature = signer.sign(&secp, NAMESPACE, MESSAGE).unwrap();
        assert!(!verifier.verify(&key(0), &secp, NAMESPACE, MESSAGE, &signature));
    }

    /// Checks which suites give a peer the key its name is. A keyed suite does at any version,
    /// and so does a label for the name's own key. A label for another key does not, nor a suite
    /// without a configuration, nor a keyed suite of a configuration whose keys have another type
    /// although they encode as the name does.
    #[test]
    fn test_keyed_suites_give_the_name_as_the_key() {
        let handshake = multi(key(0), 0, &[Kind::Ed25519]);

        // The key is the name under a keyed suite and under a label for the name's own key.
        assert!(handshake.keyed(&key(1), &keyed(None)));
        assert!(handshake.keyed(&key(1), &keyed(Some(Version::V0))));
        assert!(handshake.keyed(&key(1), &labeled(1, Kind::Ed25519)));

        // A label for another key gives that key.
        assert!(!handshake.keyed(&key(1), &labeled(2, Kind::Ed25519)));
        assert!(!handshake.keyed(&label(1), &labeled(1, Kind::Ed25519)));

        // A suite without a configuration gives no key.
        let unconfigured = Suite::keyed::<ed25519::PublicKey, _>(&MlKem768, None);
        assert!(!handshake.keyed(&key(1), &unconfigured));

        // Two secp256r1 schemes encode keys alike. Only the configuration whose keys have the
        // type of the name gives the name as the key.
        type Wide = secp256r1::PublicKey;
        let standard = secp256r1::PrivateKey::from_seed(0);
        let handshake: Multi<Wide> =
            Multi::new(standard.public_key(), SYNCHRONY_BOUND, MAX_HANDSHAKE_AGE)
                .with(standard, X25519, Version::V1)
                .with(recoverable::PrivateKey::from_seed(0), X25519, Version::V1);
        let name = secp256r1::PrivateKey::from_seed(1).public_key();
        assert!(handshake.keyed(&name, &Suite::keyed::<Wide, _>(&X25519, None)));
        assert!(!handshake.keyed(
            &name,
            &Suite::keyed::<recoverable::PublicKey, _>(&X25519, None)
        ));
    }

    /// Checks that a handshake without the configuration a suite selects neither signs nor
    /// verifies under it.
    #[test]
    fn test_signature_needs_the_configuration() {
        let full = multi(label(0), 0, &[Kind::Ed25519, Kind::Secp256r1]);
        let partial = multi(label(1), 1, &[Kind::Ed25519]);
        let suite = labeled(0, Kind::Secp256r1);
        assert!(partial.sign(&suite, NAMESPACE, MESSAGE).is_none());
        let signature = full.sign(&suite, NAMESPACE, MESSAGE).unwrap();
        assert!(full.verify(&label(0), &suite, NAMESPACE, MESSAGE, &signature));
        assert!(!partial.verify(&label(0), &suite, NAMESPACE, MESSAGE, &signature));
    }

    /// Checks that a signature encodes as the signer's encoding alone and reads back at the width
    /// of the configuration its suite selects, with an Ed25519 and an ML-DSA-65 configuration
    /// added in either order.
    #[rstest]
    fn test_signature_width_follows_the_suite(#[values(false, true)] ml_dsa_first: bool) {
        type MlDsa = ml_dsa::PrivateKey<ml_dsa::MlDsa65>;
        let ed25519_signer = ed25519::PrivateKey::from_seed(0);
        let ml_dsa_signer = MlDsa::from_seed(0);
        let handshake = Multi::new(label(0), SYNCHRONY_BOUND, MAX_HANDSHAKE_AGE);
        let handshake = if ml_dsa_first {
            handshake
                .with(ml_dsa_signer.clone(), X25519, Version::V1)
                .with(ed25519_signer.clone(), X25519, Version::V1)
        } else {
            handshake
                .with(ed25519_signer.clone(), X25519, Version::V1)
                .with(ml_dsa_signer.clone(), X25519, Version::V1)
        };
        let ed25519_suite = Suite::labeled(ed25519_signer.public_key(), &X25519, 0);
        let ml_dsa_suite = Suite::labeled(ml_dsa_signer.public_key(), &X25519, 1);
        let widths = [
            (&ed25519_suite, ed25519::Signature::SIZE),
            (&ml_dsa_suite, ml_dsa::Signature::<ml_dsa::MlDsa65>::SIZE),
        ];
        assert_eq!(handshake.max_signature_size(), widths[1].1);

        // Each signature is the signer's encoding and reads back at the width of its suite.
        for (suite, width) in widths {
            assert_eq!(handshake.signature_cfg(suite), Some(width));
            let signature = handshake.sign(suite, NAMESPACE, MESSAGE).unwrap();
            assert_eq!(signature.encode_size(), width);
            assert_eq!(
                Signature::decode_cfg(signature.encode(), &width).unwrap(),
                signature
            );
            assert!(handshake.verify(&label(0), suite, NAMESPACE, MESSAGE, &signature));
        }
        let signature = handshake.sign(&ed25519_suite, NAMESPACE, MESSAGE).unwrap();
        assert_eq!(
            signature.encode(),
            ed25519_signer.sign(NAMESPACE, MESSAGE).encode()
        );

        // A signature read at the width of the other configuration fails.
        assert!(matches!(
            Signature::decode_cfg(signature.encode(), &widths[1].1),
            Err(CodecError::EndOfBuffer)
        ));
        let long = handshake.sign(&ml_dsa_suite, NAMESPACE, MESSAGE).unwrap();
        assert!(matches!(
            Signature::decode_cfg(long.encode(), &widths[0].1),
            Err(CodecError::ExtraData(_))
        ));

        // A suite of a configuration that was not added gives no width.
        let secp256r1_suite = labeled(0, Kind::Secp256r1);
        assert_eq!(handshake.signature_cfg(&secp256r1_suite), None);
    }

    #[cfg(feature = "arbitrary")]
    mod conformance {
        use super::*;
        use commonware_codec::conformance::CodecConformance;

        commonware_conformance::conformance_tests! {
            CodecConformance<Signature>,
        }
    }
}
