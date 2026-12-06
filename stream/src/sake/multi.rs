//! Run one of several SAKE configurations with each peer.

use super::protocol::{Error, recv_handshake_frame, send_handshake_frame, window};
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
/// A suite carries the key the peer must hold and selects a configuration of [Multi] by the
/// types of that key and of the KEM:
///
/// ```text
///   Suite::new(key, &kem, version)
///               |     |      |
///               |     |      +--> SAKE version, or `None` for the configuration's default
///               |     +---------> with the type of `key`, selects the configuration
///               +---------------> key the peer must hold
/// ```
///
/// Two suites are equal when they select the same configuration, carry the same key, and name
/// the same version. A suite that names no version is not equal to one that names the default.
#[derive(Clone)]
pub struct Suite {
    /// Configuration the suite selects.
    id: Id,

    /// Key the peer must hold, of the public key type of the configuration.
    key: Arc<dyn Any + Send + Sync>,

    /// Encoding of `key`. Equality and `Debug` use it because `key` has its type erased.
    encoded: IoBuf,

    /// SAKE version to run with the peer, or `None` for the default version of the
    /// configuration.
    pub version: Option<Version>,
}

impl Suite {
    /// Returns the suite of a peer that holds `key` and runs the KEM `K`. The KEM value only
    /// names its type.
    pub fn new<P: PublicKey, K: Kem>(key: P, _kem: &K, version: Option<Version>) -> Self {
        Self {
            id: Id::of::<P, K>(),
            encoded: IoBuf::from(key.encode()),
            key: Arc::new(key),
            version,
        }
    }
}

impl PartialEq for Suite {
    fn eq(&self, other: &Self) -> bool {
        self.id.types == other.id.types
            && self.encoded == other.encoded
            && self.version == other.version
    }
}

impl Eq for Suite {}

impl fmt::Debug for Suite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Suite")
            .field(
                "key",
                &format_args!("{}({})", self.id.key, hex(self.encoded.as_ref())),
            )
            .field("kem", &self.id.kem)
            .field("version", &self.version)
            .finish()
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
    /// SAKE version to run with a peer whose suite names none.
    fn version(&self) -> Version;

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
            .expect("suite must carry a key of its configuration");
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
///     (Ed25519,   X25519)   <--------    A: Suite(Ed25519 key of A,   X25519)
///     (Ed25519,   ML-KEM)   <--------    B: Suite(Ed25519 key of B,   ML-KEM)
///     (ML-DSA-65, ML-KEM)   <--------    C: Suite(ML-DSA-65 key of C, ML-KEM)
/// ```
///
/// Under each configuration, [Multi] sends the same bytes as a [Sake](super::Sake) with that
/// signer, KEM, and version, whether it dials or listens. A peer on [Multi] and a peer on
/// [Sake](super::Sake) therefore connect.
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

    /// Adds the configuration that authenticates the local peer with `signer` and exchanges
    /// keys with the KEM `K`. It runs `version` with a peer whose suite names none. The KEM value
    /// only names its type.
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
        // The peer is authenticated under the key of its suite. SAKE V2 also commits the name it
        // is dialed under and the local name, each as its encoding.
        let (dialer, listener) = (self.name.encode(), peer.encode());

        // Select the configuration before writing to the connection.
        let mode = self.mode(&suite.id).ok_or(Error::Unsupported)?.clone();

        // Send the local name as a cleartext prelude, then the Syn of the configuration.
        send_handshake_frame(sink, self.name).await?;
        let (current_time, ok_timestamps) =
            window(&context, self.synchrony_bound, self.max_handshake_age);
        let session = Session {
            namespace,
            current_time,
            ok_timestamps,
            version: suite.version.unwrap_or_else(|| mode.version()),
            names: Names::dialing(&dialer, &listener),
        };
        let (syn, end) = mode.dial(&mut context, session, suite.key.as_ref());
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
        // sends a Syn of another size, or that resolves to a key, configuration, and version
        // already tried. Return the suite as the bouncer gave it, with its version unresolved.
        let (dialer, listener) = (peer.encode(), self.name.encode());
        let mut tried: Vec<Suite> = Vec::new();
        let mut started = None;
        let mut rejected = None;
        for (mode, mut suite, value) in accepted {
            if syn.len() != mode.syn_size() {
                continue;
            }
            let named = suite.version;
            let version = named.unwrap_or_else(|| mode.version());
            suite.version = Some(version);
            if tried.contains(&suite) {
                continue;
            }
            let session = Session {
                namespace,
                current_time,
                ok_timestamps: ok_timestamps.clone(),
                version,
                names: Names::listening(&listener, &dialer),
            };
            let attempt = mode.listen(&mut context, session, suite.key.as_ref(), syn.clone());
            tried.push(suite.clone());
            match attempt {
                Ok(start) => {
                    suite.version = named;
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
        sake::{Sake, X25519},
    };
    use commonware_cryptography::{
        ed25519, handshake::sake::Error as HandshakeError, ml_kem::MlKem768,
        secp256r1::standard as secp256r1,
    };
    use commonware_runtime::{Runner as _, Spawner as _, Supervisor as _, deterministic, mocks};
    use commonware_utils::sequence::U64;
    use rstest::rstest;

    const NAMESPACE: &[u8] = b"multi";
    const SYNCHRONY_BOUND: Duration = Duration::from_secs(1);
    const MAX_HANDSHAKE_AGE: Duration = Duration::from_secs(1);

    /// Peers are named by numbers, which are not keys of any configuration.
    type Name = U64;

    /// Results of the dialer and the listener of one handshake. `S` is the suite type of the
    /// listener.
    type Outcome<S> = (
        Result<Transcript, Error>,
        Result<(Name, S, Transcript), Error>,
    );

    /// Signature scheme of a test configuration over X25519.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Kind {
        Ed25519,
        Secp256r1,
    }

    /// Returns the handshake of `peer` with a configuration for each of `kinds`, each defaulting
    /// to V1.
    fn multi(peer: u64, kinds: &[Kind]) -> Multi<Name> {
        let mut handshake = Multi::new(Name::new(peer), SYNCHRONY_BOUND, MAX_HANDSHAKE_AGE);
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

    /// Returns the suite of `peer` under `kind` at `version`.
    fn suite(peer: u64, kind: Kind, version: Option<Version>) -> Suite {
        match kind {
            Kind::Ed25519 => Suite::new(
                ed25519::PrivateKey::from_seed(peer).public_key(),
                &X25519,
                version,
            ),
            Kind::Secp256r1 => Suite::new(
                secp256r1::PrivateKey::from_seed(peer).public_key(),
                &X25519,
                version,
            ),
        }
    }

    /// Runs one handshake in which `dialer` dials `peer` under `dialed` and `listener` accepts
    /// any claimed name under `accepted`. Returns the result of each side.
    fn handshake<D, L>(
        dialer: D,
        peer: u64,
        dialed: D::Suite,
        listener: L,
        accepted: Vec<L::Suite>,
    ) -> Outcome<L::Suite>
    where
        D: Handshake<Name = Name, Error = Error>,
        D::Suite: Send + 'static,
        L: Handshake<Name = Name, Error = Error>,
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
        peer: u64,
        dialed: D::Suite,
        listener: L,
        accepted: Vec<L::Suite>,
        claim: Option<u64>,
    ) -> Outcome<L::Suite>
    where
        D: Handshake<Name = Name, Error = Error>,
        D::Suite: Send + 'static,
        L: Handshake<Name = Name, Error = Error>,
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
                    let frame = match claim {
                        Some(claim) if index == 0 => Name::new(claim).encode().into(),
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
                        Name::new(peer),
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

    /// Checks that the listener returns the name of `dialer` and the suite `expected`, and that
    /// both sides hold the same transcript.
    fn assert_connected<S: PartialEq + fmt::Debug>(outcome: Outcome<S>, dialer: u64, expected: &S) {
        let (dialed, listened) = outcome;
        let (name, suite, transcript) = listened.unwrap();
        assert_eq!(name, Name::new(dialer));
        assert_eq!(&suite, expected);
        assert_eq!(dialed.unwrap().summarize(), transcript.summarize());
    }

    /// Checks that two peers connect under each configuration at each version, whether the suite
    /// names the version or leaves it to the configuration.
    #[rstest]
    fn test_each_configuration_connects(
        #[values(Kind::Ed25519, Kind::Secp256r1)] kind: Kind,
        #[values(None, Some(Version::V0), Some(Version::V1), Some(Version::V2))] version: Option<
            Version,
        >,
    ) {
        let kinds = [Kind::Ed25519, Kind::Secp256r1];
        let accepted = suite(0, kind, version);
        let outcome = handshake(
            multi(0, &kinds),
            1,
            suite(1, kind, version),
            multi(1, &kinds),
            vec![accepted.clone()],
        );
        assert_connected(outcome, 0, &accepted);
    }

    /// Checks that a listener that accepts suites of several configurations and versions from
    /// a peer runs the one the dialer used, wherever it sits in the list.
    #[rstest]
    #[case::first(Kind::Secp256r1, Version::V1)]
    #[case::second(Kind::Ed25519, Version::V1)]
    #[case::last(Kind::Ed25519, Version::V0)]
    fn test_listener_runs_the_suite_the_dialer_used(#[case] kind: Kind, #[case] version: Version) {
        let kinds = [Kind::Ed25519, Kind::Secp256r1];
        let accepted = vec![
            suite(0, Kind::Secp256r1, Some(Version::V1)),
            suite(0, Kind::Ed25519, Some(Version::V1)),
            suite(0, Kind::Ed25519, Some(Version::V0)),
        ];
        let outcome = handshake(
            multi(0, &kinds),
            1,
            suite(1, kind, Some(version)),
            multi(1, &kinds),
            accepted,
        );
        assert_connected(outcome, 0, &suite(0, kind, Some(version)));
    }

    /// Returns a [Sake] handshake of `peer` over Ed25519 and X25519, defaulting to V1.
    fn stock(peer: u64) -> Sake<ed25519::PrivateKey, X25519, Name> {
        Sake {
            name: Name::new(peer),
            signer: ed25519::PrivateKey::from_seed(peer),
            kem: X25519,
            synchrony_bound: SYNCHRONY_BOUND,
            max_handshake_age: MAX_HANDSHAKE_AGE,
            version: Version::V1,
        }
    }

    /// Checks that a peer on [Multi] and a peer on [Sake] with one of its configurations connect,
    /// whichever side dials.
    #[test]
    fn test_connects_with_sake() {
        let kinds = [Kind::Secp256r1, Kind::Ed25519];
        let key = |peer| ed25519::PrivateKey::from_seed(peer).public_key();

        // The peer on Multi dials.
        let accepted = crate::sake::Suite::self_named(key(0));
        let outcome = handshake(
            multi(0, &kinds),
            1,
            suite(1, Kind::Ed25519, None),
            stock(1),
            vec![accepted.clone()],
        );
        assert_connected(outcome, 0, &accepted);

        // The peer on Sake dials.
        let accepted = suite(1, Kind::Ed25519, None);
        let outcome = handshake(
            stock(1),
            0,
            crate::sake::Suite::self_named(key(0)),
            multi(0, &kinds),
            vec![accepted.clone()],
        );
        assert_connected(outcome, 1, &accepted);
    }

    /// A way to relay a handshake between two names that are registered with one key.
    #[derive(Clone, Copy, Debug)]
    enum Relay {
        /// The dialer dials a name that was registered with the listener's key. Its frames reach
        /// the listener unchanged.
        Dialed,
        /// The dialer dials the listener by its own name. The relay replaces the name the dialer
        /// claims with one that was registered with the dialer's key.
        Claimed,
    }

    /// Runs a relayed handshake between peer 0 and peer 1 at `version`, where name 9 shares a key
    /// with one of them. Both peers run [Multi] if `stacked` and [Sake] otherwise.
    fn relay(stacked: bool, relay: Relay, version: Version) -> Outcome<()> {
        let (dialed, claim) = match relay {
            Relay::Dialed => (9, None),
            Relay::Claimed => (1, Some(9)),
        };
        if stacked {
            let kinds = [Kind::Ed25519];
            let (dialing, listening) = relayed(
                multi(0, &kinds),
                dialed,
                suite(1, Kind::Ed25519, Some(version)),
                multi(1, &kinds),
                vec![suite(0, Kind::Ed25519, Some(version))],
                claim,
            );
            return (
                dialing,
                listening.map(|(name, _, transcript)| (name, (), transcript)),
            );
        }
        let keyed = |peer| crate::sake::Suite {
            key: ed25519::PrivateKey::from_seed(peer).public_key(),
            version: Some(version),
        };
        let (dialing, listening) =
            relayed(stock(0), dialed, keyed(1), stock(1), vec![keyed(0)], claim);
        (
            dialing,
            listening.map(|(name, _, transcript)| (name, (), transcript)),
        )
    }

    /// Checks that V1 completes a relayed handshake, so a peer files the connection under a name
    /// the other peer never used, and that V2 rejects it at the listener's first check. The first
    /// relay fails only if the listener's name is committed and the second only if the dialer's
    /// is.
    #[rstest]
    fn test_v2_rejects_a_relay_between_names(
        #[values(false, true)] stacked: bool,
        #[values(Relay::Dialed, Relay::Claimed)] kind: Relay,
    ) {
        // Under V1 both peers complete. The dialer believes it reached the name it dialed, and
        // the listener files it under the name the relay claimed.
        let (dialed, listened) = relay(stacked, kind, Version::V1);
        let (name, (), transcript) = listened.unwrap();
        let claimed = match kind {
            Relay::Dialed => 0,
            Relay::Claimed => 9,
        };
        assert_eq!(name, Name::new(claimed));
        assert_eq!(dialed.unwrap().summarize(), transcript.summarize());

        // Under V2 the two peers commit different names and the listener rejects the Syn.
        let (dialed, listened) = relay(stacked, kind, Version::V2);
        assert!(dialed.is_err());
        assert!(matches!(
            listened,
            Err(Error::HandshakeError(HandshakeError::InvalidSignature))
        ));
    }

    /// Checks that a listener that accepts one key at V1 and at V2 runs the version the dialer
    /// ran, whichever it prefers.
    #[rstest]
    fn test_listener_tells_v2_from_v1(
        #[values(Version::V1, Version::V2)] dialed: Version,
        #[values([Version::V1, Version::V2], [Version::V2, Version::V1])] accepted: [Version; 2],
    ) {
        let kinds = [Kind::Ed25519];
        let outcome = handshake(
            multi(0, &kinds),
            1,
            suite(1, Kind::Ed25519, Some(dialed)),
            multi(1, &kinds),
            accepted
                .map(|version| suite(0, Kind::Ed25519, Some(version)))
                .to_vec(),
        );
        assert_connected(outcome, 0, &suite(0, Kind::Ed25519, Some(dialed)));
    }

    /// Checks that a suite with no local configuration fails with [Error::Unsupported] on the side
    /// that lacks it, whether that side dials or listens.
    #[test]
    fn test_unconfigured_suite_is_unsupported() {
        let both = [Kind::Ed25519, Kind::Secp256r1];

        // The dialer holds no Secp256r1 configuration.
        let (dialed, listened) = handshake(
            multi(0, &[Kind::Ed25519]),
            1,
            suite(1, Kind::Secp256r1, None),
            multi(1, &both),
            vec![suite(0, Kind::Secp256r1, None)],
        );
        assert!(matches!(dialed, Err(Error::Unsupported)));
        assert!(matches!(listened, Err(Error::Frame(_))));

        // The listener holds no Secp256r1 configuration.
        let (dialed, listened) = handshake(
            multi(0, &both),
            1,
            suite(1, Kind::Secp256r1, None),
            multi(1, &[Kind::Ed25519]),
            vec![suite(0, Kind::Secp256r1, None)],
        );
        assert!(dialed.is_err());
        assert!(matches!(listened, Err(Error::Unsupported)));
    }

    /// Checks that a handshake fails on both sides when the listener accepts no suite the dialer
    /// used: another configuration, another version, or another key.
    #[rstest]
    #[case::configuration(suite(0, Kind::Secp256r1, None))]
    #[case::version(suite(0, Kind::Ed25519, Some(Version::V0)))]
    #[case::key(suite(2, Kind::Ed25519, None))]
    fn test_listener_rejects_a_suite_it_does_not_accept(#[case] accepted: Suite) {
        let kinds = [Kind::Ed25519, Kind::Secp256r1];
        let (dialed, listened) = handshake(
            multi(0, &kinds),
            1,
            suite(1, Kind::Ed25519, None),
            multi(1, &kinds),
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
            Multi::new(Name::new(peer), SYNCHRONY_BOUND, MAX_HANDSHAKE_AGE)
                .with(ed25519::PrivateKey::from_seed(peer), X25519, Version::V1)
                .with(ed25519::PrivateKey::from_seed(peer), MlKem768, Version::V1)
        };
        let key = |peer| ed25519::PrivateKey::from_seed(peer).public_key();
        let accepted = if same {
            Suite::new(key(0), &MlKem768, None)
        } else {
            Suite::new(key(0), &X25519, None)
        };
        let outcome = handshake(
            peer(0),
            1,
            Suite::new(key(1), &MlKem768, None),
            peer(1),
            vec![accepted.clone()],
        );
        if same {
            assert_connected(outcome, 0, &accepted);
        } else {
            assert!(outcome.0.is_err());
            assert!(matches!(outcome.1, Err(Error::Frame(_))));
        }
    }

    /// Checks that suites compare by configuration, key, and version.
    #[test]
    fn test_suite_equality() {
        let ed25519 = suite(0, Kind::Ed25519, None);
        assert_eq!(ed25519, suite(0, Kind::Ed25519, None));
        assert_ne!(ed25519, suite(1, Kind::Ed25519, None));
        assert_ne!(ed25519, suite(0, Kind::Ed25519, Some(Version::V1)));
        assert_ne!(ed25519, suite(0, Kind::Secp256r1, None));
    }

    /// Checks that a configuration cannot be added twice.
    #[test]
    #[should_panic(expected = "must be added once")]
    fn test_configuration_is_added_once() {
        let _ = multi(0, &[Kind::Ed25519, Kind::Ed25519]);
    }
}
