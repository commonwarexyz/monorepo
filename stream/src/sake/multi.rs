//! Run one of several SAKE configurations with each peer.

use super::protocol::{Error, named, recv_handshake_frame, resolve, send_handshake_frame, window};
use crate::utils::codec::{recv_frame, send_frame};
use commonware_codec::{DecodeExt, Encode, FixedSize};
use commonware_cryptography::{
    Kem, PublicKey, Signer,
    handshake::sake::{
        Ack, Context, ListenState, Names, Syn, SynAck, Version, dial_end, dial_start, listen_end,
        listen_start,
    },
    transcript::Transcript,
};
use commonware_formatting::hex;
use commonware_runtime::{Clock, IoBuf, Sink, Stream};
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
///   Suite::labeled(key, &kem)               the peer's name is a label for key
/// ```
///
/// The version that runs follows the table of [sake::Suite](super::Suite), where the local peer
/// counts as named by its key only under a configuration whose signer holds the key it is named
/// by.
///
/// Two suites are equal when they select the same configuration and are of the same kind with
/// the same version or key. A keyed suite that names no version is not equal to one that names
/// the default.
#[derive(Clone)]
pub struct Suite {
    /// Configuration the suite selects.
    id: Id,

    /// How the peer is named.
    kind: Kind,
}

/// How a peer is named under one configuration.
#[derive(Clone)]
enum Kind {
    /// The peer is named by its key. `version` is the SAKE version to run when the local peer
    /// is too, or `None` for the default version of the configuration.
    Keyed { version: Option<Version> },

    /// The peer's name is a label for `key`, of the public key type of the configuration.
    /// Equality and `Debug` use `encoded` because `key` has its type erased.
    Labeled {
        key: Arc<dyn Any + Send + Sync>,
        encoded: IoBuf,
    },
}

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

    /// Returns the suite of a peer whose name is a label for `key` and that runs the KEM `K`.
    /// The KEM value only names its type.
    pub fn labeled<P: PublicKey, K: Kem>(key: P, _kem: &K) -> Self {
        Self {
            id: Id::of::<P, K>(),
            kind: Kind::Labeled {
                encoded: IoBuf::from(key.encode()),
                key: Arc::new(key),
            },
        }
    }
}

impl Kind {
    /// Returns the key the peer named `peer` must hold and the version to run with it under
    /// `mode`, where the local peer is named `local`.
    fn resolve(
        &self,
        mode: &dyn Mode,
        local: &[u8],
        peer: &[u8],
    ) -> Result<(Arc<dyn Any + Send + Sync>, Version), Error> {
        let keyed = mode.keyed(local);
        match self {
            Self::Keyed { version } => Ok((
                mode.named(peer)?,
                resolve(keyed, Some(*version), mode.version()),
            )),
            Self::Labeled { key, .. } => Ok((key.clone(), resolve(keyed, None, mode.version()))),
        }
    }

    /// Returns the encoding of the key the peer named `peer` must hold.
    fn key<'a>(&'a self, peer: &'a [u8]) -> &'a [u8] {
        match self {
            Self::Keyed { .. } => peer,
            Self::Labeled { encoded, .. } => encoded.as_ref(),
        }
    }
}

impl PartialEq for Suite {
    fn eq(&self, other: &Self) -> bool {
        if self.id.types != other.id.types {
            return false;
        }
        match (&self.kind, &other.kind) {
            (Kind::Keyed { version }, Kind::Keyed { version: other }) => version == other,
            (Kind::Labeled { encoded, .. }, Kind::Labeled { encoded: other, .. }) => {
                encoded == other
            }
            _ => false,
        }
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
            Kind::Labeled { encoded, .. } => {
                let mut suite = f.debug_struct("Labeled");
                suite.field(
                    "key",
                    &format_args!("{}({})", self.id.key, hex(encoded.as_ref())),
                );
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
type DialEnd = Box<dyn FnOnce(IoBuf) -> Result<(Ack, Transcript), Error> + Send>;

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
            session.names,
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
        let (state, syn) = dial_start(rng, self.context(session, key));
        let end = move |syn_ack: IoBuf| {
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
        let (state, syn_ack) = listen_start(rng, self.context(session, key), syn)?;
        Ok((state, IoBuf::from(syn_ack.encode())))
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
/// The dialer does not name its suite. A listener that accepts several suites from a peer runs
/// the first one the dialer's `Syn` verifies under. A dial fails with
/// [Error::Unsupported] before it sends anything when its suite
/// selects no configuration. A listener skips accepted suites that select none, and fails with
/// the same error when it has no suite left to try.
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
    /// version, it applies only between two peers named by their keys. The KEM value only names its
    /// type.
    ///
    /// # Panics
    ///
    /// Panics if a configuration with the same public key and KEM types was already added.
    pub fn with<S: Signer, K: Kem>(mut self, signer: S, _kem: K, version: Version) -> Self {
        let id = Id::of::<S::PublicKey, K>();
        assert!(
            self.mode(&id).is_none(),
            "configuration for {} with {} must be added once",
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
        let (key, version) = suite.kind.resolve(mode.as_ref(), &dialer, &listener)?;

        // Send the local name as a cleartext prelude, then the Syn of the configuration.
        send_handshake_frame(sink, self.name).await?;
        let (current_time, ok_timestamps) =
            window(&context, self.synchrony_bound, self.max_handshake_age);
        let session = Session {
            namespace,
            current_time,
            ok_timestamps,
            version,
            names: Names::dialing(&dialer, &listener),
        };
        let (syn, end) = mode.dial(&mut context, session, key.as_ref());
        send_frame(sink, syn, frame_size(mode.syn_size())).await?;

        // Check the SynAck and answer with the Ack.
        let syn_ack = recv_frame(stream, frame_size(mode.syn_ack_size()))
            .await?
            .coalesce();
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
        let peer = recv_handshake_frame::<N, _>(stream).await?;
        let Some(suites) = bouncer(peer.clone()).await else {
            return Err(Error::PeerRejected(peer.encode().to_vec()));
        };

        // Pair each accepted suite with its configuration, dropping suites with no configuration.
        let accepted: Vec<_> = suites
            .into_iter()
            .filter_map(|(suite, value)| Some((self.mode(&suite.id)?.clone(), suite, value)))
            .collect();

        // The dialer ran one of the accepted suites without saying which. Read a Syn no larger
        // than the largest Syn of their configurations.
        //
        // Read the clock only after the Syn arrives, so the acceptance window and the SynAck
        // timestamp reflect when the Syn is checked.
        let max_size = accepted
            .iter()
            .map(|(mode, _, _)| mode.syn_size())
            .max()
            .ok_or(Error::Unsupported)?;
        let syn = recv_frame(stream, frame_size(max_size)).await?.coalesce();
        let (current_time, ok_timestamps) =
            window(&context, self.synchrony_bound, self.max_handshake_age);

        // Start under the first suite the Syn verifies under. Skip a suite whose configuration
        // sends a Syn of another size, or that resolves to a configuration, key, and version
        // already tried. A suite that cannot be resolved is rejected like one the Syn fails
        // under. Return the suite as the bouncer gave it.
        let (dialer, listener) = (peer.encode(), self.name.encode());
        let mut tried: Vec<(TypeId, Vec<u8>, Version)> = Vec::new();
        let mut started = None;
        let mut rejected = None;
        for (mode, suite, value) in accepted {
            if syn.len() != mode.syn_size() {
                continue;
            }
            let (key, version) = match suite.kind.resolve(mode.as_ref(), &listener, &dialer) {
                Ok(resolved) => resolved,
                Err(err) => {
                    rejected.get_or_insert(err);
                    continue;
                }
            };
            let attempt = (suite.id.types, suite.kind.key(&dialer).to_vec(), version);
            if tried.contains(&attempt) {
                continue;
            }
            let session = Session {
                namespace,
                current_time,
                ok_timestamps: ok_timestamps.clone(),
                version,
                names: Names::listening(&listener, &dialer),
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
        let Some((suite, value, (state, syn_ack))) = started else {
            return Err(rejected.unwrap_or(Error::Unsupported));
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
        Handshake,
        sake::{self, Sake, X25519},
    };
    use commonware_codec::Copying;
    use commonware_cryptography::{
        ed25519,
        handshake::sake::Error as HandshakeError,
        ml_kem::MlKem768,
        secp256r1::{recoverable, standard as secp256r1},
    };
    use commonware_runtime::{Runner as _, Spawner as _, Supervisor as _, deterministic, mocks};
    use commonware_utils::sequence::U64;
    use rstest::rstest;

    const NAMESPACE: &[u8] = b"multi";
    const SYNCHRONY_BOUND: Duration = Duration::from_secs(1);
    const MAX_HANDSHAKE_AGE: Duration = Duration::from_secs(1);

    /// Peers are named by Ed25519 public keys. A peer named by its own key is keyed under its
    /// Ed25519 configuration, and a peer named by any other key carries a label.
    type Name = ed25519::PublicKey;

    /// Results of the dialer and the listener of one handshake. `S` is the suite type of the
    /// listener and `N` names the peers.
    type Outcome<S, N = Name> = (Result<Transcript, Error>, Result<(N, S, Transcript), Error>);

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
            Kind::Ed25519 => Suite::labeled(key(peer), &X25519),
            Kind::Secp256r1 => {
                Suite::labeled(secp256r1::PrivateKey::from_seed(peer).public_key(), &X25519)
            }
        }
    }

    /// Runs one handshake in which `dialer` dials `peer` under `dialed` and `listener` accepts
    /// any claimed name under `accepted`. Returns the result of each side.
    fn handshake<D, L>(
        dialer: D,
        peer: D::Name,
        dialed: D::Suite,
        listener: L,
        accepted: Vec<L::Suite>,
    ) -> Outcome<L::Suite, D::Name>
    where
        D: Handshake<Error = Error>,
        D::Name: Array,
        D::Suite: Send + 'static,
        L: Handshake<Name = D::Name, Error = Error>,
        L::Suite: Send + 'static,
    {
        relayed(dialer, peer, dialed, listener, accepted, None)
    }

    /// Runs [handshake] through a relay. If `claim` is set, the relay replaces the name the
    /// dialer sends in its first frame with it and forwards every other frame unchanged:
    ///
    /// ```text
    ///   dialer --- name, Syn, Ack ---> relay --- claim, Syn, Ack ---> listener
    ///   dialer <------------------------ SynAck ------------------------ listener
    /// ```
    fn relayed<D, L>(
        dialer: D,
        peer: D::Name,
        dialed: D::Suite,
        listener: L,
        accepted: Vec<L::Suite>,
        claim: Option<D::Name>,
    ) -> Outcome<L::Suite, D::Name>
    where
        D: Handshake<Error = Error>,
        D::Name: Array,
        D::Suite: Send + 'static,
        L: Handshake<Name = D::Name, Error = Error>,
        L::Suite: Send + 'static,
    {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let (mut dialer_sink, mut relay_stream) = mocks::Channel::init();
            let (mut relay_sink, mut listener_stream) = mocks::Channel::init();
            let (mut listener_sink, mut dialer_stream) = mocks::Channel::init();

            // Forward the three frames the dialer sends, replacing the first if asked to. The
            // relay stops when either side fails and closes its end.
            let relay = context.child("relay").spawn(move |_| async move {
                const MAX_FRAME: u32 = 1 << 16;
                for index in 0..3 {
                    let Ok(frame) = recv_frame(&mut relay_stream, MAX_FRAME).await else {
                        return;
                    };
                    let frame = match &claim {
                        Some(claim) if index == 0 => claim.encode().into(),
                        _ => frame,
                    };
                    if send_frame(&mut relay_sink, frame, MAX_FRAME).await.is_err() {
                        return;
                    }
                }
            });
            let accepted = NonEmptyVec::try_from(accepted)
                .ok()
                .map(|suites| suites.map_into(|suite| (suite, ())));
            let listening = context.child("listener").spawn(move |context| async move {
                listener
                    .listen(
                        context,
                        NAMESPACE,
                        |_| async move { accepted },
                        &mut listener_stream,
                        &mut listener_sink,
                    )
                    .await
                    .map(|(name, suite, (), transcript)| (name, suite, transcript))
            });
            let dialing = context.child("dialer").spawn(move |context| async move {
                dialer
                    .dial(
                        context,
                        NAMESPACE,
                        peer,
                        dialed,
                        &mut dialer_stream,
                        &mut dialer_sink,
                    )
                    .await
            });
            let outcome = (dialing.await.unwrap(), listening.await.unwrap());
            relay.abort();
            outcome
        })
    }

    /// Checks that the listener returns the name `dialer` and the suite `expected`, and that
    /// both sides hold the same transcript.
    fn assert_connected<S: PartialEq + fmt::Debug>(
        outcome: Outcome<S>,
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

    /// Checks that two peers named by their keys connect at each version, whether the suite
    /// names the version or leaves it to the configuration.
    #[rstest]
    fn test_keyed_peers_connect_at_each_version(
        #[values(None, Some(Version::V0), Some(Version::V1), Some(Version::V2))] version: Option<
            Version,
        >,
    ) {
        let kinds = [Kind::Ed25519, Kind::Secp256r1];
        let outcome = handshake(
            multi(key(0), 0, &kinds),
            key(1),
            keyed(version),
            multi(key(1), 1, &kinds),
            vec![keyed(version)],
        );
        assert_connected(outcome, &key(0), &keyed(version));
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
        #[values(None, Some(Version::V0), Some(Version::V1), Some(Version::V2))] version: Option<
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
        #[values(Version::V1, Version::V2)] dialed: Version,
        #[values([Version::V1, Version::V2], [Version::V2, Version::V1])] accepted: [Version; 2],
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

    /// Checks that a peer on [Multi] and a peer on [Sake] with one of its configurations connect,
    /// whichever side dials and whether they are named by their keys or by labels.
    #[rstest]
    fn test_connects_with_sake(#[values(false, true)] labels: bool) {
        let kinds = [Kind::Secp256r1, Kind::Ed25519];
        let name = |peer| if labels { label(peer) } else { key(peer) };
        let suites = |peer| {
            if labels {
                (
                    labeled(peer, Kind::Ed25519),
                    sake::Suite::Labeled { key: key(peer) },
                )
            } else {
                (keyed(None), sake::Suite::Keyed { version: None })
            }
        };

        // The peer on Multi dials.
        let outcome = handshake(
            multi(name(0), 0, &kinds),
            name(1),
            suites(1).0,
            stock(name(1), 1),
            vec![suites(0).1],
        );
        assert_connected(outcome, &name(0), &suites(0).1);

        // The peer on Sake dials.
        let outcome = handshake(
            stock(name(1), 1),
            name(0),
            suites(0).1,
            multi(name(0), 0, &kinds),
            vec![suites(1).0],
        );
        assert_connected(outcome, &name(1), &suites(1).0);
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
    fn relay(stacked: bool, relay: Relay) -> Outcome<()> {
        // Name the peers, the name the dialer dials, and the name the relay claims.
        let third = label(9);
        let (dialer, listener, dialed, claim) = match relay {
            Relay::Dialed => (label(0), label(1), third, None),
            Relay::Claimed => (label(0), label(1), label(1), Some(third)),
            Relay::Squatted => (key(0), label(1), key(1), None),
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
                claim,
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
                sake::Suite::Labeled { key: key(1) },
                sake::Suite::Labeled { key: key(0) },
            )
        };
        let (dialing, listening) = relayed(
            stock(dialer, 0),
            dialed,
            toward,
            stock(listener, 1),
            vec![from],
            claim,
        );
        (
            dialing,
            listening.map(|(name, _, transcript)| (name, (), transcript)),
        )
    }

    /// Checks that a handshake relayed between two names that share a key is rejected at the
    /// listener's first check. The first relay fails only if the listener's name is committed,
    /// the second only if the dialer's is, and the third only if a peer named by a label runs
    /// V2 whatever version it registered.
    #[rstest]
    fn test_a_relay_between_names_is_rejected(
        #[values(false, true)] stacked: bool,
        #[values(Relay::Dialed, Relay::Claimed, Relay::Squatted)] kind: Relay,
    ) {
        assert_rejected(relay(stacked, kind));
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
            Suite::labeled(signer(1).public_key(), &X25519),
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
                (unnamed, sake::Suite::Labeled { key: key(0) })
            } else {
                (sake::Suite::Labeled { key: key(1) }, unnamed)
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

    /// Checks that a handshake fails on both sides when the listener accepts no suite the dialer
    /// used: another configuration, another version, or another key.
    #[rstest]
    #[case::configuration(labeled(0, Kind::Secp256r1))]
    #[case::version(keyed(Some(Version::V0)))]
    #[case::key(labeled(2, Kind::Ed25519))]
    fn test_listener_rejects_a_suite_it_does_not_accept(#[case] accepted: Suite) {
        let kinds = [Kind::Ed25519, Kind::Secp256r1];
        let (dialed, listened) = handshake(
            multi(key(0), 0, &kinds),
            key(1),
            keyed(None),
            multi(key(1), 1, &kinds),
            vec![accepted],
        );
        assert!(dialed.is_err());
        assert!(listened.is_err());
    }

    /// Checks that the KEM of a suite tells apart two configurations with one key type. A listener
    /// that accepts only the X25519 suite refuses to read the larger ML-KEM-768 Syn.
    #[rstest]
    #[case::same_kem(true)]
    #[case::other_kem(false)]
    fn test_kem_selects_the_configuration(#[case] same: bool) {
        let peer = |peer| {
            Multi::new(key(peer), SYNCHRONY_BOUND, MAX_HANDSHAKE_AGE)
                .with(ed25519::PrivateKey::from_seed(peer), X25519, Version::V1)
                .with(ed25519::PrivateKey::from_seed(peer), MlKem768, Version::V1)
        };
        let post_quantum = Suite::keyed::<ed25519::PublicKey, _>(&MlKem768, None);
        let accepted = if same {
            post_quantum.clone()
        } else {
            keyed(None)
        };
        let outcome = handshake(
            peer(0),
            key(1),
            post_quantum,
            peer(1),
            vec![accepted.clone()],
        );
        if same {
            assert_connected(outcome, &key(0), &accepted);
        } else {
            assert!(outcome.0.is_err());
            assert!(matches!(outcome.1, Err(Error::Frame(_))));
        }
    }

    /// Checks that suites compare by configuration, kind, and version or key.
    #[test]
    fn test_suite_equality() {
        // A keyed suite that names no version is not one that names the default.
        assert_eq!(keyed(None), keyed(None));
        assert_ne!(keyed(None), keyed(Some(Version::V1)));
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
    }

    /// Checks that a configuration cannot be added twice.
    #[test]
    #[should_panic(expected = "must be added once")]
    fn test_configuration_is_added_once() {
        let _ = multi(key(0), 0, &[Kind::Ed25519, Kind::Ed25519]);
    }
}
