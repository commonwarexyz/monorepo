use crate::utils::codec::{Error as FrameError, recv_frame, send_frame};
use commonware_codec::{
    Copying, DecodeExt, Encode, Error as CodecError, FixedSize, Read, ReadExt as _, Write,
};
use commonware_cryptography::{
    Kem, PublicKey, Signer,
    handshake::sake::{
        Ack, Context, Error as HandshakeError, Names, Syn, SynAck, Version, X25519, dial_end,
        dial_start, listen_end, listen_start,
    },
    transcript::Transcript,
};
use commonware_formatting::hex;
use commonware_runtime::{Buf as _, Clock, IoBuf, IoBufMut, Sink, Stream};
use commonware_utils::{Array, DurationExt, SystemTimeExt, vec::NonEmptyVec};
use rand_core::CryptoRng;
use std::{future::Future, ops::Range, time::Duration};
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

/// How to run SAKE with one peer.
///
/// A suite says whether the peer is named by the key it holds. The caller takes it from its own
/// configuration and never from the connection:
///
/// ```text
///   name    suite                    key the peer must hold
///   -----   ----------------------   ------------------------
///   K       Keyed { version }        K, decoded from the name
///   N       Named { key: K, .. }   K, taken from the suite
/// ```
///
/// [Version::V0] and [Version::V1] commit both keys and neither name. They bind a connection to
/// a name only when the name is the key. If two names are registered with one key, a third party
/// can relay such a handshake so that a peer files the connection under the wrong name.
/// [Version::V2] also commits both names. The version that runs therefore follows from how the
/// two peers are named:
///
/// ```text
///                         peer suite
///   local peer            Keyed { version }                  Named { key, scheme }
///   -------------------   --------------------------------   -----------------------
///   named by its key      version, or the configured         V2(scheme)
///   named by a label      V2(s) if version or configured     V2(scheme)
///                         is V2(s); rejected for V0 or V1
/// ```
///
/// The local peer is named by its key when its name and its public key have the same encoding.
/// Two peers connect only if both derive the same keys and version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Suite<P> {
    /// The peer is named by the key it holds, so the suite carries no key. The suite cannot run
    /// with a name that is not the encoding of a key. A dial under it fails, and a listener
    /// passes over it.
    Keyed {
        /// SAKE version to run, or `None` for the configured [version](Sake::version).
        /// [Version::V0] and [Version::V1] run only when the local peer is also named by its
        /// key; a peer named by a label must resolve to an explicit [Version::V2] scheme.
        version: Option<Version>,
    },

    /// The peer's name is a label for a key. The handshake runs [Version::V2] with `scheme`, the
    /// one version that commits names.
    Named {
        /// Key the peer must hold.
        key: P,

        /// Scheme byte of the [Version::V2] handshake.
        scheme: u8,
    },
}

impl<P> Suite<P> {
    /// Returns the SAKE version to run with the peer.
    ///
    /// `keyed` says whether the local peer is named by its key. A version that leaves names out
    /// runs only between two peers named by their keys; a peer named by a label must resolve to
    /// [Version::V2]. `keyed` is called only for a keyed suite at V0 or V1, the one case its
    /// answer decides.
    pub(super) fn version(
        &self,
        keyed: impl FnOnce() -> bool,
        configured: Version,
    ) -> Result<Version, CodecError> {
        match self {
            Self::Keyed { version } => match version.unwrap_or(configured) {
                version @ (Version::V0 | Version::V1) => {
                    if keyed() {
                        Ok(version)
                    } else {
                        Err(CodecError::Invalid(
                            "Suite",
                            "V0 and V1 require both peers to be named by their keys",
                        ))
                    }
                }
                version => Ok(version),
            },
            Self::Named { scheme, .. } => Ok(Version::V2(*scheme)),
        }
    }
}

impl<P: PublicKey> Suite<P> {
    /// Returns the key the peer whose name encodes to `name` must hold: the key the name encodes
    /// under a keyed suite, and the key the suite carries under a named one.
    ///
    /// Fails under a keyed suite if `name` is not the encoding of a key.
    pub fn key(&self, name: &[u8]) -> Result<P, CodecError> {
        match self {
            Self::Keyed { .. } => named(name),
            Self::Named { key, .. } => Ok(key.clone()),
        }
    }

    /// Returns the key the peer named `name` must hold and the version to run with it. `keyed`
    /// says whether the local peer is named by its key.
    fn resolve(
        self,
        name: &[u8],
        keyed: bool,
        configured: Version,
    ) -> Result<(P, Version), CodecError> {
        Ok((self.key(name)?, self.version(|| keyed, configured)?))
    }
}

/// Decodes the key a peer is named by from the encoding of its name.
///
/// Fails unless the key encodes back to the same bytes, so no two names yield one key.
pub(super) fn named<P: DecodeExt<()> + Encode>(name: &[u8]) -> Result<P, CodecError> {
    let key = P::decode(Copying(name))?;
    if key.encode().as_ref() != name {
        return Err(CodecError::Invalid(
            "Suite",
            "name must be the encoding of a key",
        ));
    }
    Ok(key)
}

/// Implements [crate::Handshake] with SAKE.
///
/// `K` is the key encapsulation mechanism and defaults to [X25519]. Both peers must use the same
/// one.
///
/// `N` names a peer and defaults to the signer's public key. A name is sent in the clear as the
/// first frame, followed under [Version::V2] by the scheme byte. Each peer is authenticated under
/// the key its [Suite] gives it, so a peer can keep its name while its key changes. A connection
/// that involves a name that is not a key runs [Version::V2], as [Suite] describes.
///
/// A listener that accepts several suites from a peer keeps those that run the scheme the dialer
/// claims and runs the first one the dialer's `Syn` verifies under.
///
/// # Examples
///
/// ```
/// use commonware_cryptography::{Signer as _, ed25519::PrivateKey};
/// use commonware_stream::sake::{self, Sake};
/// use std::time::Duration;
///
/// let signer = PrivateKey::from_seed(0);
/// let handshake = Sake {
///     name: signer.public_key(),
///     signer,
///     kem: sake::X25519,
///     synchrony_bound: Duration::from_secs(5),
///     max_handshake_age: Duration::from_secs(10),
///     version: sake::Version::V1,
/// };
/// ```
#[derive(Clone)]
pub struct Sake<S: Signer, K = X25519, N = <S as Signer>::PublicKey> {
    /// Name the local peer claims. Other peers register it as [Suite::Keyed] if it is the
    /// encoding of the signer's public key, and as [Suite::Named] with that key otherwise.
    pub name: N,

    /// Signer used to authenticate the local peer.
    pub signer: S,

    /// Key encapsulation mechanism used for the ephemeral key exchange. The value names the type
    /// and holds no state.
    pub kem: K,

    /// Maximum time drift allowed for future timestamps.
    pub synchrony_bound: Duration,

    /// Maximum age of handshake messages before rejection.
    pub max_handshake_age: Duration,

    /// SAKE version to run with a peer whose suite names none. Like a suite's version, V0 or V1
    /// applies only between two peers named by their keys.
    pub version: Version,
}

impl<S: Signer, K> Sake<S, K, S::PublicKey> {
    /// Creates a SAKE handshake for a peer named by its signer's public key.
    pub fn new(
        signer: S,
        kem: K,
        synchrony_bound: Duration,
        max_handshake_age: Duration,
        version: Version,
    ) -> Self {
        Self {
            name: signer.public_key(),
            signer,
            kem,
            synchrony_bound,
            max_handshake_age,
            version,
        }
    }
}

impl<S: Signer, K: Kem, N> Sake<S, K, N> {
    /// Returns the local time and the peer timestamps accepted around it, as [window] does.
    fn window(&self, clock: &impl Clock) -> (u64, Range<u64>) {
        window(clock, self.synchrony_bound, self.max_handshake_age)
    }

    /// Returns the SAKE context for a handshake with the holder of `key` in `namespace` at
    /// `version`, checked against the [window](Self::window) read for it.
    fn context<P>(
        self,
        (current_time, ok_timestamps): (u64, Range<u64>),
        namespace: &[u8],
        key: P,
        version: Version,
    ) -> Context<S, P, K> {
        Context::new(
            namespace,
            current_time,
            ok_timestamps,
            self.signer,
            key,
            version,
        )
    }
}

/// What a dialer settles before it sends anything.
struct Dial<S: Signer, K, N> {
    /// Local name, sent as the cleartext prelude.
    name: N,

    /// Encoding of the local name.
    dialer: IoBuf,

    /// Encoding of the name the peer is dialed under.
    listener: IoBuf,

    /// Key the peer must hold.
    key: S::PublicKey,

    /// SAKE version to run.
    version: Version,

    /// The handshake without its name.
    handshake: Sake<S, K, ()>,
}

impl<S: Signer, K: Kem, N: Array> Sake<S, K, N> {
    /// Settles what a dial to `peer` under `suite` runs.
    ///
    /// A future stores a value it borrows across every later await. The names and the suite are
    /// borrowed in this function, so the dial future stores only what [Dial] carries.
    fn dialing(self, peer: N, suite: Suite<S::PublicKey>) -> Result<Dial<S, K, N>, CodecError> {
        let (dialer, listener) = (self.name.encode(), peer.encode());
        let keyed = dialer == self.signer.public_key().encode();
        let (key, version) = suite.resolve(&listener, keyed, self.version)?;
        Ok(Dial {
            name: self.name,
            dialer: dialer.into(),
            listener: listener.into(),
            key,
            version,
            handshake: Sake {
                name: (),
                signer: self.signer,
                kem: self.kem,
                synchrony_bound: self.synchrony_bound,
                max_handshake_age: self.max_handshake_age,
                version: self.version,
            },
        })
    }
}

/// Returns the local time in milliseconds and the half-open range of peer timestamps accepted
/// around it, `[now - max_handshake_age, now + synchrony_bound)` saturated at the u64 bounds.
pub(super) fn window(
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
pub(super) fn send_handshake_frame<M, T>(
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
pub(super) async fn recv_handshake_frame<M, T>(stream: &mut T) -> Result<M, Error>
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

/// Returns the scheme byte a dialer at `version` claims, or `None` under V0 and V1.
pub(super) const fn scheme(version: Version) -> Option<u8> {
    match version {
        Version::V0 | Version::V1 => None,
        Version::V2(scheme) => Some(scheme),
    }
}

/// Sends the cleartext prelude of a dial at `version`: the local name, followed by the scheme
/// byte under [Version::V2].
pub(super) fn send_claim<N, T>(
    sink: &mut T,
    name: N,
    version: Version,
) -> impl Future<Output = Result<(), FrameError>> + Send
where
    N: Write + FixedSize,
    T: Sink,
{
    let scheme = scheme(version);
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
pub(super) const fn claim_bound<N: FixedSize>() -> u32 {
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
pub(super) async fn recv_claim<N, T>(stream: &mut T) -> Result<(N, Option<u8>), Error>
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

impl<S: Signer, K: Kem, N: Array> crate::Handshake for Sake<S, K, N> {
    type Name = N;
    type Suite = Suite<S::PublicKey>;
    type Error = Error;

    fn name(&self) -> Self::Name {
        self.name.clone()
    }

    async fn dial<E, I, O>(
        self,
        context: E,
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
        // Resolve the suite before anything is sent, so a suite that cannot be resolved fails
        // the dial without a write.
        let Dial {
            name,
            dialer,
            listener,
            key,
            version,
            handshake,
        } = self.dialing(peer, suite)?;

        // Send the local name, followed under V2 by the scheme byte, as a cleartext prelude. The
        // listener passes the name to its bouncer and binds the key an accepted suite gives it
        // into its SAKE context.
        send_claim(sink, name, version).await?;

        // SAKE V2 commits the name the peer is dialed under and the local name, each as its
        // encoding.
        let names = Names::new(dialer.as_ref(), listener.as_ref());
        let window = window(
            &context,
            handshake.synchrony_bound,
            handshake.max_handshake_age,
        );
        let sake = handshake.context(window, namespace, key, version);
        let (state, syn) = dial_start(context, sake, names);
        send_handshake_frame(sink, syn).await?;

        let syn_ack = recv_handshake_frame::<SynAck<S::Signature, K>, _>(stream).await?;

        let (ack, transcript) = dial_end(state, syn_ack)?;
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

        // Keep the accepted suites that run the claimed scheme. A V2 dialer claims its scheme
        // byte, and a V0 or V1 dialer claims none. When no suite matches, the first suite that
        // cannot be resolved explains the failure.
        let (dialer, listener) = (peer.encode(), self.name.encode());
        let keyed = listener == self.signer.public_key().encode();
        let mut matching = Vec::new();
        let mut unresolved = None;
        for (suite, value) in suites {
            match suite.clone().resolve(&dialer, keyed, self.version) {
                Ok((key, version)) if scheme(version) == claimed => {
                    matching.push((suite, value, key, version));
                }
                Ok(_) => {}
                Err(err) => {
                    unresolved.get_or_insert(err);
                }
            }
        }
        if matching.is_empty() {
            return Err(unresolved.map_or(Error::UnacceptedScheme(claimed), Error::UnableToDecode));
        }

        // The dialer ran one of the matching suites without saying which, and every suite sends a
        // Syn of the same size. Start under the first suite the Syn verifies under.
        //
        // Read the clock only after the Syn arrives, so the acceptance window and the SynAck
        // timestamp reflect when the Syn is checked. Read it once, so every suite checks the
        // Syn against the same window.
        let max_size = u32::try_from(Syn::<S::Signature, K>::SIZE)
            .expect("handshake frame size must fit in u32");
        let syn = recv_frame(stream, max_size).await?.coalesce();
        let window = self.window(&context);
        let names = Names::new(&listener, &dialer);
        let mut tried = Vec::new();
        let mut started = None;
        let mut rejected = None;
        for (suite, value, key, version) in matching {
            let attempt = (key.clone(), version);
            if tried.contains(&attempt) {
                continue;
            }
            let msg1 = Syn::<S::Signature, K>::decode(syn.clone())?;
            let sake = self
                .clone()
                .context(window.clone(), namespace, key, version);
            tried.push(attempt);
            match listen_start(&mut context, sake, names, msg1) {
                Ok(start) => {
                    started = Some((suite, value, start));
                    break;
                }
                Err(err) => {
                    rejected.get_or_insert(Error::HandshakeError(err));
                }
            }
        }
        let Some((suite, value, (state, syn_ack))) = started else {
            return Err(rejected.expect("a matching suite must be tried"));
        };
        send_handshake_frame(sink, syn_ack).await?;

        let ack = recv_handshake_frame::<Ack, _>(stream).await?;

        let transcript = listen_end(state, ack)?;
        Ok((peer, suite, value, transcript))
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::{
        Handshake as _, SakeCupsSuite, Upgrader as _,
        cups::{self, Cups},
        sake::{
            self,
            test_utils::{counted, handshake, relayed, upgrade},
        },
        utils::{Timeout, TimeoutError},
    };
    use commonware_codec::{Buf, Read, Write, varint::UInt};
    use commonware_cryptography::{
        ChaCha20Poly1305, Hasher as _, Sha256, Signer,
        ed25519::{PrivateKey, PublicKey},
        sha256::Digest,
    };
    use commonware_runtime::{
        BufMut, Error as RuntimeError, IoBuf, IoBufMut, IoBufs, Runner as _, Spawner as _,
        Supervisor as _, deterministic, mocks,
    };
    use commonware_utils::{non_empty_vec, sync::Mutex};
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
    type TestUpgrade = Cups<Sake<PrivateKey>, ChaCha20Poly1305>;

    /// Checks that a closed peer fails the first handshake frame with a send error.
    #[test]
    fn test_frame_errors_surface_as_handshake_errors() {
        deterministic::Runner::default().start(|context| async move {
            let (sink, peer_stream) = mocks::Channel::init();
            let (_peer_sink, stream) = mocks::Channel::init();
            drop(peer_stream);
            let result = upgrader(
                PrivateKey::from_seed(0),
                sake::Version::V1,
                cups::Version::V1,
            )
            .dial(
                context.child("dialer"),
                NAMESPACE,
                MAX_MESSAGE_SIZE,
                PrivateKey::from_seed(1).public_key(),
                SakeCupsSuite::keyed(),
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
                    let handshake = upgrader(
                        PrivateKey::from_seed(0),
                        sake::Version::V1,
                        cups::Version::V1,
                    );
                    let attempt = async {
                        if dialer {
                            handshake
                                .dial(
                                    context.child("dialer"),
                                    NAMESPACE,
                                    max_message_size,
                                    PrivateKey::from_seed(1).public_key(),
                                    SakeCupsSuite::keyed(),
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
                                        Some(non_empty_vec![SakeCupsSuite::keyed()])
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

    /// Returns the X25519 handshake of `signer` under `name`, configured at `version`.
    fn sake_handshake<N>(
        name: N,
        signer: PrivateKey,
        version: sake::Version,
    ) -> Sake<PrivateKey, X25519, N> {
        Sake {
            name,
            signer,
            kem: X25519,
            synchrony_bound: Duration::from_secs(1),
            max_handshake_age: Duration::from_secs(1),
            version,
        }
    }

    /// Returns an upgrader for `signer` at the given SAKE and CUPS versions.
    fn upgrader(signer: PrivateKey, sake: sake::Version, cups: cups::Version) -> TestUpgrade {
        Cups::new(sake_handshake(signer.public_key(), signer, sake), cups)
    }

    /// Returns the suite of a peer named by its key at the given SAKE and CUPS versions.
    const fn suite(
        sake: Option<sake::Version>,
        cups: Option<cups::Version>,
    ) -> SakeCupsSuite<PublicKey> {
        cups::Suite {
            handshake: sake::Suite::Keyed { version: sake },
            version: cups,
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

                    let dialer_handshake = upgrader(dialer_signer.clone(), sake::Version::V1, cups);
                    let listener_handshake =
                        upgrader(listener_signer.clone(), sake::Version::V1, cups);

                    // Run both sides of the handshake.
                    let listener_handle =
                        context.child("listener").spawn(move |context| async move {
                            Timeout::new(listener_handshake, Duration::from_secs(1))
                                .listen(
                                    context,
                                    NAMESPACE,
                                    max_message_size,
                                    |_: PublicKey| async move {
                                        Some(non_empty_vec![SakeCupsSuite::keyed()])
                                    },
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
                                SakeCupsSuite::keyed(),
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
            let dialed = suite(None, None);
            let accepted = dialed.clone();
            let records = (dialer.1, listener.1);

            let dialer_signer = PrivateKey::from_seed(42);
            let listener_signer = PrivateKey::from_seed(24);
            let (dialer_sink, listener_stream) = mocks::Channel::init();
            let (listener_sink, dialer_stream) = mocks::Channel::init();
            let dialer_handshake = upgrader(dialer_signer.clone(), dialer.0, dialer.1);
            let listener_handshake = upgrader(listener_signer.clone(), listener.0, listener.1);

            // Run both sides of the handshake.
            let listener_handle = context.child("listener").spawn(move |context| async move {
                listener_handshake
                    .listen(
                        context,
                        NAMESPACE,
                        MAX_MESSAGE_SIZE,
                        |_: PublicKey| async move { Some(non_empty_vec![accepted]) },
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

    /// Checks that two peers configured with different record versions exchange records in both
    /// directions when the suites they register for each other name one record version,
    /// whichever of the two it is.
    #[rstest]
    fn test_suite_overrides_the_configured_record_version(
        #[values(cups::Version::V0, cups::Version::V1)] record: cups::Version,
    ) {
        let dialer = PrivateKey::from_seed(42);
        let listener = PrivateKey::from_seed(24);
        let registered = suite(None, Some(record));
        let (peer, used, delivered) = upgrade(
            upgrader(dialer.clone(), V1, cups::Version::V0),
            listener.public_key(),
            registered.clone(),
            upgrader(listener, V1, cups::Version::V1),
            vec![registered.clone()],
        );
        assert_eq!(peer, dialer.public_key());
        assert_eq!(used, registered);
        delivered.unwrap();
    }

    /// Checks that a listener that accepts several suites from a peer runs the one the dialer
    /// used and returns it, and that `None` stands for the configured versions.
    #[test]
    fn test_listener_runs_the_suite_the_dialer_used() {
        type Versions = (Option<sake::Version>, Option<cups::Version>);
        const OLD: Versions = (Some(sake::Version::V0), Some(cups::Version::V0));
        const NEW: Versions = (Some(sake::Version::V1), Some(cups::Version::V1));
        const NAMED: Versions = (Some(sake::Version::V2(0)), Some(cups::Version::V1));
        const CONFIGURED: Versions = (None, None);
        let cases: [(Versions, &[Versions]); 9] = [
            (NEW, &[NEW, OLD]),
            (OLD, &[NEW, OLD]),
            (OLD, &[OLD, NEW]),
            (CONFIGURED, &[NEW, OLD]),
            (OLD, &[NEW, CONFIGURED]),
            (NAMED, &[NAMED, NEW]),
            (NAMED, &[NEW, NAMED]),
            (NEW, &[NAMED, NEW]),
            (NEW, &[NEW, NAMED]),
        ];

        // Read an unset version as the configured V0.
        let versions = |suite: &SakeCupsSuite<PublicKey>| {
            let sake::Suite::Keyed { version } = suite.handshake else {
                panic!("suite must be keyed");
            };
            (
                version.unwrap_or(sake::Version::V0),
                suite.version.unwrap_or(cups::Version::V0),
            )
        };
        for (dialed, accepted) in cases {
            // Configure both peers at V0, so `None` stands for the old suite.
            let dialer = PrivateKey::from_seed(42);
            let listener = PrivateKey::from_seed(24);
            let accepted: Vec<_> = accepted
                .iter()
                .map(|(sake, cups)| suite(*sake, *cups))
                .collect();
            let dialed = suite(dialed.0, dialed.1);
            let (peer, used, delivered) = upgrade(
                upgrader(dialer.clone(), V0, cups::Version::V0),
                listener.public_key(),
                dialed.clone(),
                upgrader(listener, V0, cups::Version::V0),
                accepted.clone(),
            );
            assert_eq!(peer, dialer.public_key());

            // The listener returns the accepted suite that runs the dialer's versions.
            assert!(accepted.contains(&used));
            assert_eq!(
                versions(&used),
                versions(&dialed),
                "{dialed:?} of {accepted:?}"
            );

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
        let keyed = |version| suite(Some(V1), Some(version));
        let (_, used, delivered) = upgrade(
            upgrader(dialer, V1, cups::Version::V1),
            listener.public_key(),
            keyed(cups::Version::V0),
            upgrader(listener, V1, cups::Version::V1),
            vec![keyed(cups::Version::V1), keyed(cups::Version::V0)],
        );
        assert_eq!(used, keyed(cups::Version::V1));
        assert!(matches!(delivered, Err(cups::Error::OpenFailed)));
    }

    /// Checks that a listener rejects a dialer that used a suite it does not accept.
    #[test]
    fn test_listener_rejects_a_suite_it_does_not_accept() {
        // Dial at the configured V0 a listener that accepts V1 alone.
        let dialer = PrivateKey::from_seed(42);
        let listener = PrivateKey::from_seed(24);
        let (dialed, listened) = handshake(
            sake_handshake(dialer.public_key(), dialer, V0),
            listener.public_key(),
            Suite::Keyed { version: None },
            sake_handshake(listener.public_key(), listener, V0),
            vec![Suite::Keyed { version: Some(V1) }],
        );
        assert!(dialed.is_err());
        assert!(matches!(
            listened,
            Err(Error::HandshakeError(HandshakeError::InvalidSignature))
        ));
    }

    /// Returns a name for the peer `seed` that is a digest and not a key.
    fn labeled_name(seed: u64) -> Digest {
        Sha256::hash(&[&seed.to_be_bytes()])
    }

    /// Checks that a listener that accepts two named suites for one key, with schemes 3 and 7,
    /// runs the one whose scheme the dialer claims.
    #[test]
    fn test_listener_runs_the_claimed_scheme() {
        let dialer = PrivateKey::from_seed(42);
        let listener = PrivateKey::from_seed(24);
        let scheme = |scheme| Suite::Named {
            key: dialer.public_key(),
            scheme,
        };
        let (dialed, listened) = handshake(
            sake_handshake(labeled_name(42), dialer.clone(), V1),
            labeled_name(24),
            Suite::Named {
                key: listener.public_key(),
                scheme: 7,
            },
            sake_handshake(labeled_name(24), listener, V1),
            vec![scheme(3), scheme(7)],
        );
        let (peer, used, transcript) = listened.unwrap();
        assert_eq!(peer, labeled_name(42));
        assert_eq!(used, scheme(7));
        assert_eq!(dialed.unwrap().summarize(), transcript.summarize());
    }

    /// Checks that a listener tells apart two suites for one key that differ in record version
    /// when they carry different scheme bytes, and that records pass in both directions.
    #[test]
    fn test_scheme_selects_the_record_version() {
        let dialer = PrivateKey::from_seed(42);
        let listener = PrivateKey::from_seed(24);
        let suite = |key: PublicKey, scheme, record| cups::Suite {
            handshake: Suite::Named { key, scheme },
            version: Some(record),
        };
        let accepted = vec![
            suite(dialer.public_key(), 3, cups::Version::V0),
            suite(dialer.public_key(), 7, cups::Version::V1),
        ];
        let (_, used, delivered) = upgrade(
            upgrader(dialer, V1, cups::Version::V0),
            listener.public_key(),
            suite(listener.public_key(), 7, cups::Version::V1),
            upgrader(listener, V1, cups::Version::V0),
            accepted.clone(),
        );
        assert_eq!(used, accepted[1]);
        delivered.unwrap();
    }

    /// Checks that a listener refuses a dialer whose claimed scheme no accepted suite runs, and
    /// reads nothing past the prelude.
    #[test]
    fn test_listener_refuses_an_unaccepted_scheme() {
        let dialer = PrivateKey::from_seed(42);
        let listener = PrivateKey::from_seed(24);
        let ((dialed, listened), read) = counted(
            sake_handshake(labeled_name(42), dialer.clone(), V1),
            labeled_name(24),
            Suite::Named {
                key: listener.public_key(),
                scheme: 7,
            },
            sake_handshake(labeled_name(24), listener, V1),
            vec![Suite::Named {
                key: dialer.public_key(),
                scheme: 3,
            }],
        );
        assert!(dialed.is_err());
        assert!(matches!(listened, Err(Error::UnacceptedScheme(Some(7)))));

        // The prelude is a one-byte length prefix, a name, and a scheme byte.
        assert_eq!(read, 1 + Digest::SIZE + 1);
    }

    /// Checks that a relay cannot move a dialer to another scheme the listener accepts for the
    /// same key. The relay rewrites the scheme byte of the prelude from 7 to 3, and the `Syn`
    /// the dialer signed under scheme 7 fails under scheme 3.
    #[test]
    fn test_a_relay_cannot_change_the_scheme() {
        let dialer = PrivateKey::from_seed(42);
        let listener = PrivateKey::from_seed(24);
        let scheme = |scheme| Suite::Named {
            key: dialer.public_key(),
            scheme,
        };
        let (dialed, listened) = relayed(
            sake_handshake(labeled_name(42), dialer.clone(), V1),
            labeled_name(24),
            Suite::Named {
                key: listener.public_key(),
                scheme: 7,
            },
            sake_handshake(labeled_name(24), listener, V1),
            vec![scheme(7), scheme(3)],
            |prelude| {
                assert_eq!(prelude[Digest::SIZE], 7);
                prelude[Digest::SIZE] = 3;
            },
        );
        assert!(dialed.is_err());
        assert!(matches!(
            listened,
            Err(Error::HandshakeError(HandshakeError::InvalidSignature))
        ));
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
        let keyed = |version| Suite::Keyed {
            version: Some(version),
        };
        let (dialing, listened) = relayed(
            sake_handshake(dialer.public_key(), dialer, V1),
            listener.public_key(),
            keyed(dialed),
            sake_handshake(listener.public_key(), listener, V1),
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

    /// Checks that a dialer that claims no scheme reaches only V0 and V1 suites, and a dialer that
    /// claims one only V2 suites with that scheme. A listener whose accepted suites match no claim
    /// refuses the dialer.
    #[test]
    fn test_claim_separates_v2_from_v0_and_v1() {
        let dialer = PrivateKey::from_seed(42);
        let listener = PrivateKey::from_seed(24);
        let keyed = |version| Suite::Keyed {
            version: Some(version),
        };
        let named_suite = Suite::Named {
            key: dialer.public_key(),
            scheme: 1,
        };
        let run = |version, accepted| {
            handshake(
                sake_handshake(dialer.public_key(), dialer.clone(), V1),
                listener.public_key(),
                keyed(version),
                sake_handshake(listener.public_key(), listener.clone(), V1),
                accepted,
            )
        };

        // V0 and V1 dialers each connect under the keyed suite of their version.
        for version in [V0, V1] {
            let (dialed, listened) = run(version, vec![named_suite.clone(), keyed(V1), keyed(V0)]);
            let (_, used, transcript) = listened.unwrap();
            assert_eq!(used, keyed(version));
            assert_eq!(dialed.unwrap().summarize(), transcript.summarize());
        }

        // A V2 dialer claims a scheme that no V0 or V1 suite runs.
        let (dialed, listened) = run(V2(5), vec![keyed(V0), keyed(V1)]);
        assert!(dialed.is_err());
        assert!(matches!(listened, Err(Error::UnacceptedScheme(Some(5)))));

        // A V1 dialer claims no scheme, and the only accepted suite runs V2.
        let (dialed, listened) = run(V1, vec![named_suite]);
        assert!(dialed.is_err());
        assert!(matches!(listened, Err(Error::UnacceptedScheme(None))));
    }

    /// Checks that once a suite runs the claimed scheme, the listener reports the error of checking
    /// the `Syn` under it and not the error of a later suite it cannot resolve.
    #[test]
    fn test_verification_error_outranks_a_resolution_error() {
        let dialer = PrivateKey::from_seed(42);
        let listener = PrivateKey::from_seed(24);
        let (dialed, listened) = handshake(
            sake_handshake(label(), dialer, V1),
            labeled_name(24),
            Suite::Named {
                key: listener.public_key(),
                scheme: 7,
            },
            sake_handshake(labeled_name(24), listener, V1),
            vec![
                Suite::Named {
                    key: PrivateKey::from_seed(7).public_key(),
                    scheme: 7,
                },
                Suite::Keyed { version: None },
            ],
        );
        assert!(dialed.is_err());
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
                    Cups::new(sake_handshake(name, signer.clone(), V1), cups::Version::V1);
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
                            Some(non_empty_vec![SakeCupsSuite::named(accepted, 0)])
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
                    SakeCupsSuite::named(listener_key, 0),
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
            .find(|name| named::<PublicKey>(name.as_ref()).is_err())
            .unwrap()
    }

    /// Checks the version each pairing of names runs. A version that leaves names out runs only
    /// between two peers named by their keys, and a label runs V2 whatever is registered. Checks
    /// that the version asks whether the local peer is named by its key only when the answer
    /// decides.
    #[rstest]
    #[case(true, Suite::Keyed { version: None }, V0, Some(V0), 1)]
    #[case(true, Suite::Keyed { version: None }, V1, Some(V1), 1)]
    #[case(true, Suite::Keyed { version: None }, V2(3), Some(V2(3)), 0)]
    #[case(true, Suite::Keyed { version: Some(V0) }, V1, Some(V0), 1)]
    #[case(true, Suite::Keyed { version: Some(V1) }, V0, Some(V1), 1)]
    #[case(true, Suite::Keyed { version: Some(V2(3)) }, V0, Some(V2(3)), 0)]
    #[case(true, Suite::Named { key: PrivateKey::from_seed(0).public_key(), scheme: 5 }, V2(3), Some(V2(5)), 0)]
    #[case(false, Suite::Keyed { version: None }, V0, None, 1)]
    #[case(false, Suite::Keyed { version: None }, V2(3), Some(V2(3)), 0)]
    #[case(false, Suite::Keyed { version: Some(V0) }, V2(3), None, 1)]
    #[case(false, Suite::Keyed { version: Some(V1) }, V1, None, 1)]
    #[case(false, Suite::Keyed { version: Some(V2(4)) }, V2(3), Some(V2(4)), 0)]
    #[case(false, Suite::Named { key: PrivateKey::from_seed(0).public_key(), scheme: 5 }, V0, Some(V2(5)), 0)]
    fn test_version(
        #[case] keyed: bool,
        #[case] suite: Suite<PublicKey>,
        #[case] configured: sake::Version,
        #[case] expected: Option<sake::Version>,
        #[case] asked: usize,
    ) {
        let mut calls = 0;
        let version = suite
            .version(
                || {
                    calls += 1;
                    keyed
                },
                configured,
            )
            .ok();
        assert_eq!(version, expected);
        assert_eq!(calls, asked);
    }

    /// Checks that a name yields a key only if the key encodes back to the name. `Lenient`
    /// ignores the top bit of its one byte, so two names decode to each value.
    #[test]
    fn test_named_rejects_a_second_encoding() {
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

        assert_eq!(named::<Lenient>(&[0x01]).unwrap(), Lenient(0x01));
        assert!(matches!(
            named::<Lenient>(&[0x81]),
            Err(CodecError::Invalid("Suite", _))
        ));
    }

    /// Checks that a keyed suite takes the key from the name and fails on a name that is not a
    /// key, while a named suite takes the key it carries under any name.
    #[test]
    fn test_suite_key() {
        let key = PrivateKey::from_seed(1).public_key();
        let other = PrivateKey::from_seed(2).public_key();
        let keyed = Suite::<PublicKey>::Keyed { version: None };
        assert_eq!(
            keyed.clone().resolve(&key.encode(), true, V1).unwrap(),
            (key.clone(), V1)
        );
        assert!(keyed.resolve(label().as_ref(), true, V1).is_err());
        let named_suite = Suite::Named {
            key: other.clone(),
            scheme: 0,
        };
        assert_eq!(
            named_suite
                .clone()
                .resolve(&key.encode(), true, V1)
                .unwrap(),
            (other.clone(), V2(0))
        );
        assert_eq!(
            named_suite.resolve(label().as_ref(), false, V1).unwrap(),
            (other, V2(0))
        );
    }

    /// Checks that two peers named by their keys connect under V0, and that any pair with a
    /// peer named by a label connects under an explicit V2 scheme (and rejects V0/V1).
    #[rstest]
    #[case(false, false)]
    #[case(true, false)]
    #[case(false, true)]
    #[case(true, true)]
    fn test_version_follows_from_names(
        #[case] dialer_labeled: bool,
        #[case] listener_labeled: bool,
    ) {
        let keyed_version = if dialer_labeled || listener_labeled {
            V2(7)
        } else {
            V0
        };
        let peer = |seed: u64, labeled: bool| {
            let signer = PrivateKey::from_seed(seed);
            let name = if labeled {
                Sha256::hash(&[&seed.to_be_bytes()])
            } else {
                key_name(&signer)
            };
            let suite = if labeled {
                Suite::Named {
                    key: signer.public_key(),
                    scheme: 7,
                }
            } else {
                Suite::Keyed {
                    version: Some(keyed_version),
                }
            };
            (name, sake_handshake(name, signer, V0), suite)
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

        // A peer named by a label rejects a keyed suite at V0 instead of inventing a scheme.
        if dialer_labeled && !listener_labeled {
            let (_, dialer, _) = peer(42, true);
            let (listener_name, listener, _) = peer(24, false);
            let (dialed, _) = handshake(
                dialer,
                listener_name,
                Suite::Keyed { version: Some(V0) },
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
            sake_handshake(key_name(&dialer), dialer, V0),
            key_name(&listener),
            Suite::Keyed { version: Some(V0) },
            sake_handshake(key_name(&listener), listener, V0),
            vec![Suite::Keyed { version: Some(V1) }],
        );
        assert!(dialed.is_err());
        assert!(matches!(
            listened,
            Err(Error::HandshakeError(HandshakeError::InvalidSignature))
        ));
    }

    /// Checks that a listener rejects a keyed suite for a dialer whose name is not a key, and
    /// still runs a later suite that carries the key.
    #[rstest]
    #[case(false)]
    #[case(true)]
    fn test_listener_rejects_a_keyed_suite_for_a_label(#[case] registered: bool) {
        let dialer = PrivateKey::from_seed(42);
        let listener = PrivateKey::from_seed(24);
        let named_suite = Suite::Named {
            key: dialer.public_key(),
            scheme: 0,
        };
        let mut accepted = vec![Suite::Keyed { version: None }];
        if registered {
            accepted.push(named_suite.clone());
        }
        let (dialed, listened) = handshake(
            sake_handshake(label(), dialer, V2(0)),
            key_name(&listener),
            Suite::Keyed { version: None },
            sake_handshake(key_name(&listener), listener, V0),
            accepted,
        );
        if registered {
            dialed.unwrap();
            assert_eq!(listened.unwrap().1, named_suite);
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
            let dialed = sake_handshake(key_name(&signer), signer, V0)
                .dial(
                    context,
                    NAMESPACE,
                    label(),
                    Suite::Keyed { version: None },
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

                let dialer_handshake = upgrader(dialer_signer, sake::Version::V1, cups);
                let listener_handshake = upgrader(listener_signer.clone(), sake::Version::V1, cups);

                let listener_handle = context.child("listener").spawn(move |context| async move {
                    Timeout::new(listener_handshake, Duration::from_secs(1))
                        .listen(
                            context,
                            NAMESPACE,
                            MAX_MESSAGE_SIZE,
                            |_: PublicKey| async move {
                                Some(non_empty_vec![SakeCupsSuite::keyed()])
                            },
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
                            SakeCupsSuite::keyed(),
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

                let dialer_handshake = upgrader(dialer_signer.clone(), sake::Version::V1, cups);
                let listener_handshake = upgrader(listener_signer.clone(), sake::Version::V1, cups);

                let listener_handle = context.child("listener").spawn(move |context| async move {
                    Timeout::new(listener_handshake, Duration::from_secs(1))
                        .listen(
                            context,
                            NAMESPACE,
                            MAX_MESSAGE_SIZE,
                            |_: PublicKey| async move {
                                Some(non_empty_vec![SakeCupsSuite::keyed()])
                            },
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
                            SakeCupsSuite::keyed(),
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

                let dialer_handshake = upgrader(dialer_signer.clone(), sake::Version::V1, cups);
                let listener_handshake = upgrader(listener_signer.clone(), sake::Version::V1, cups);

                let listener_handle = context.child("listener").spawn(move |context| async move {
                    Timeout::new(listener_handshake, Duration::from_secs(1))
                        .listen(
                            context,
                            NAMESPACE,
                            MAX_MESSAGE_SIZE,
                            |_: PublicKey| async move {
                                Some(non_empty_vec![SakeCupsSuite::keyed()])
                            },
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
                            SakeCupsSuite::keyed(),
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
            let listener_handshake =
                upgrader(listener_signer, sake::Version::V1, cups::Version::V1);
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
                    |_: PublicKey| async move { Some(non_empty_vec![SakeCupsSuite::keyed()]) },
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
            let dialer_handshake = upgrader(dialer_signer, sake::Version::V1, cups::Version::V1);
            let max_message_size = 1024 * 1024;

            // Build a valid SynAck only to derive its true encoded size for the
            // oversized prefix we inject below.
            let listener_public_key = listener_signer.public_key();
            let listener_handshake =
                upgrader(listener_signer, sake::Version::V1, cups::Version::V1);
            let dialer_name = dialer_handshake.name().encode();
            let listener_name = listener_public_key.encode();
            let dialer_context = dialer_handshake.handshake.clone().context(
                dialer_handshake.handshake.window(&context),
                NAMESPACE,
                listener_public_key.clone(),
                sake::Version::V1,
            );
            let listener_context = listener_handshake.handshake.clone().context(
                listener_handshake.handshake.window(&context),
                NAMESPACE,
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
                    SakeCupsSuite::keyed(),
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
