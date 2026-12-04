use crate::utils::codec::{Error as FrameError, recv_frame, send_frame};
use commonware_codec::{Copying, DecodeExt, Encode, Error as CodecError, FixedSize};
use commonware_cryptography::{
    Kem, PublicKey, Signer,
    handshake::sake::{
        Ack, Context, Error as HandshakeError, Names, Syn, SynAck, Version, X25519, dial_end,
        dial_start, listen_end, listen_start,
    },
    transcript::Transcript,
};
use commonware_formatting::hex;
use commonware_runtime::{Clock, IoBuf, Sink, Stream};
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
///   name    suite                 key the peer must hold
///   -----   -------------------   ------------------------
///   K       Keyed { version }     K, decoded from the name
///   N       Labeled { key: K }    K, taken from the suite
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
///   local peer            Keyed { version }               Labeled { key }
///   -------------------   -----------------------------   ---------------
///   named by its key      version, or the configured      V2
///   named by a label      V2                              V2
/// ```
///
/// The local peer is named by its key when its name and its public key have the same encoding.
/// Two peers connect only if both derive the same keys and version, so they register each
/// other's kind alike.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Suite<P> {
    /// The peer is named by the key it holds, so the suite carries no key. The suite cannot run
    /// with a name that is not the encoding of a key. A dial under it fails, and a listener
    /// passes over it.
    Keyed {
        /// SAKE version to run when the local peer is also named by its key, or `None` for the
        /// configured [version](Sake::version).
        version: Option<Version>,
    },

    /// The peer's name is a label for a key. The handshake runs [Version::V2], the one version
    /// that commits names.
    Labeled {
        /// Key the peer must hold.
        key: P,
    },
}

impl<P: PublicKey> Suite<P> {
    /// Returns the key the peer named `name` must hold and the version to run with it. `keyed`
    /// says whether the local peer is named by its key.
    fn resolve(
        self,
        name: &[u8],
        keyed: bool,
        configured: Version,
    ) -> Result<(P, Version), CodecError> {
        match self {
            Self::Keyed { version } => {
                Ok((named(name)?, resolve(keyed, Some(version), configured)))
            }
            Self::Labeled { key } => Ok((key, resolve(keyed, None, configured))),
        }
    }
}

/// Returns the SAKE version to run with a peer.
///
/// `registered` is the version of the peer's [Suite::Keyed] suite, or `None` if the peer is
/// named by a label. `keyed` says whether the local peer is named by its key. A version that
/// leaves names out runs only between two peers named by their keys.
pub(super) fn resolve(
    keyed: bool,
    registered: Option<Option<Version>>,
    configured: Version,
) -> Version {
    match registered {
        Some(version) if keyed => version.unwrap_or(configured),
        _ => Version::V2,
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
/// first frame. Each peer is authenticated under the key its [Suite] gives it, so a peer can
/// keep its name while its key changes. A connection that involves a name that is not a key
/// runs [Version::V2], as [Suite] describes.
///
/// A listener that accepts several suites from a peer runs the first one the dialer's first
/// message verifies under.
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
    /// encoding of the signer's public key, and as [Suite::Labeled] with that key otherwise.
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

    /// SAKE version to run with a peer whose suite names none. Like a suite's version, it
    /// applies only between two peers named by their keys.
    pub version: Version,
}

impl<S: Signer, K: Kem, N> Sake<S, K, N> {
    /// Returns the local time and the peer timestamps accepted around it, as [window] does.
    fn window(&self, clock: &impl Clock) -> (u64, Range<u64>) {
        window(clock, self.synchrony_bound, self.max_handshake_age)
    }

    /// Returns the SAKE context for a handshake with the holder of `key` in `namespace` at
    /// `version`, between the peers that go by `names`, checked against the
    /// [window](Self::window) read for it.
    fn context<P>(
        self,
        (current_time, ok_timestamps): (u64, Range<u64>),
        namespace: &[u8],
        key: P,
        version: Version,
        names: Names<'_>,
    ) -> Context<S, P, K> {
        Context::new(
            namespace,
            current_time,
            ok_timestamps,
            self.signer,
            key,
            version,
            names,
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

        // Send the local name as a cleartext prelude. The listener passes it to its bouncer and
        // binds the key an accepted suite gives it into its SAKE context.
        send_handshake_frame(sink, name).await?;

        // SAKE V2 commits the name the peer is dialed under and the local name, each as its
        // encoding.
        let names = Names::dialing(dialer.as_ref(), listener.as_ref());
        let window = window(
            &context,
            handshake.synchrony_bound,
            handshake.max_handshake_age,
        );
        let sake = handshake.context(window, namespace, key, version, names);
        let (state, syn) = dial_start(context, sake);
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
        let peer = recv_handshake_frame::<N, _>(stream).await?;
        let Some(suites) = bouncer(peer.clone()).await else {
            return Err(Error::PeerRejected(peer.encode().to_vec()));
        };

        // The dialer ran one of the accepted suites without saying which, and every suite sends a
        // Syn of the same size. Start under the first suite the Syn verifies under. A suite that
        // cannot be resolved is rejected like one the Syn fails under.
        //
        // Read the clock only after the Syn arrives, so the acceptance window and the SynAck
        // timestamp reflect when the Syn is checked. Read it once, so every suite checks the
        // Syn against the same window.
        let max_size = u32::try_from(Syn::<S::Signature, K>::SIZE)
            .expect("handshake frame size must fit in u32");
        let syn = recv_frame(stream, max_size).await?.coalesce();
        let window = self.window(&context);
        let (dialer, listener) = (peer.encode(), self.name.encode());
        let keyed = listener == self.signer.public_key().encode();
        let names = Names::listening(&listener, &dialer);
        let mut tried = Vec::new();
        let mut started = None;
        let mut rejected = None;
        for (suite, value) in suites {
            let (key, version) = match suite.clone().resolve(&dialer, keyed, self.version) {
                Ok(resolved) => resolved,
                Err(err) => {
                    rejected.get_or_insert(Error::UnableToDecode(err));
                    continue;
                }
            };
            let attempt = (key.clone(), version);
            if tried.contains(&attempt) {
                continue;
            }
            let msg1 = Syn::<S::Signature, K>::decode(syn.clone())?;
            let sake = self
                .clone()
                .context(window.clone(), namespace, key, version, names);
            tried.push(attempt);
            match listen_start(&mut context, sake, msg1) {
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
            return Err(rejected.expect("an accepted suite must be tried or rejected"));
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
        SakeCupsSuite, Upgrader as _,
        cups::{self, Cups},
        sake,
        utils::{Timeout, TimeoutError},
    };
    use commonware_codec::{Buf, Read, ReadExt as _, Write, varint::UInt};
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

    /// Returns an upgrader for `signer` at the given SAKE and CUPS versions.
    fn upgrader(signer: PrivateKey, sake: sake::Version, cups: cups::Version) -> TestUpgrade {
        Cups::new(
            Sake {
                name: signer.public_key(),
                signer,
                kem: X25519,
                synchrony_bound: Duration::from_secs(1),
                max_handshake_age: Duration::from_secs(1),
                version: sake,
            },
            cups,
        )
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
                        |_: PublicKey| async move { Some(non_empty_vec![SakeCupsSuite::keyed()]) },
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
                        SakeCupsSuite::keyed(),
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
            if dialer.1 == listener.1 {
                // Verify that each sender's key matches the peer's receive key.
                dialer_sender.send(&b"hello"[..]).await.unwrap();
                assert_eq!(listener_receiver.recv().await.unwrap().coalesce(), b"hello");
                listener_sender.send(&b"world"[..]).await.unwrap();
                assert_eq!(dialer_receiver.recv().await.unwrap().coalesce(), b"world");
            } else {
                // Send enough V0 bytes to reach V1 header authentication.
                let (sender, receiver) = if dialer.1 == cups::Version::V0 {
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

    /// Checks that mismatched SAKE versions fail with `InvalidSignature`, while matching versions
    /// establish streams that accept matching CUPS records and reject V0 records at V1 receivers.
    #[test]
    fn test_versions() {
        let versions = [
            (sake::Version::V0, cups::Version::V0),
            (sake::Version::V0, cups::Version::V1),
            (sake::Version::V1, cups::Version::V0),
            (sake::Version::V1, cups::Version::V1),
            (sake::Version::V2, cups::Version::V0),
            (sake::Version::V2, cups::Version::V1),
        ];
        for dialer in versions {
            for listener in versions {
                let result = connect_with(dialer, listener);
                if dialer.0 == listener.0 {
                    result.unwrap();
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
    /// used and returns it, and that `None` stands for the configured versions.
    #[test]
    fn test_listener_runs_the_suite_the_dialer_used() {
        type Versions = (Option<sake::Version>, Option<cups::Version>);
        const OLD: Versions = (Some(sake::Version::V0), Some(cups::Version::V0));
        const NEW: Versions = (Some(sake::Version::V1), Some(cups::Version::V1));
        const NAMED: Versions = (Some(sake::Version::V2), Some(cups::Version::V1));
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
        for (dialed, accepted) in cases {
            deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
                // Configure both peers at V0, so `None` stands for the old suite.
                let dialer_signer = PrivateKey::from_seed(42);
                let listener_signer = PrivateKey::from_seed(24);
                let (dialer_sink, listener_stream) = mocks::Channel::init();
                let (listener_sink, dialer_stream) = mocks::Channel::init();
                let dialer = upgrader(dialer_signer.clone(), sake::Version::V0, cups::Version::V0);
                let listener = upgrader(
                    listener_signer.clone(),
                    sake::Version::V0,
                    cups::Version::V0,
                );
                let accepted: Vec<_> = accepted
                    .iter()
                    .map(|(sake, cups)| suite(*sake, *cups))
                    .collect();
                let dialed = suite(dialed.0, dialed.1);

                // Run both sides of the handshake.
                let offered = accepted.clone();
                let listening = context.child("listener").spawn(move |context| async move {
                    listener
                        .listen(
                            context,
                            NAMESPACE,
                            MAX_MESSAGE_SIZE,
                            |_| async move { NonEmptyVec::try_from(offered).ok() },
                            listener_stream,
                            listener_sink,
                        )
                        .await
                });
                let (mut dialer_sender, mut dialer_receiver) = dialer
                    .dial(
                        context.child("dialer"),
                        NAMESPACE,
                        MAX_MESSAGE_SIZE,
                        listener_signer.public_key(),
                        dialed.clone(),
                        dialer_stream,
                        dialer_sink,
                    )
                    .await
                    .unwrap();
                let (peer, used, mut listener_sender, mut listener_receiver) =
                    listening.await.unwrap().unwrap();
                assert_eq!(peer, dialer_signer.public_key());

                // The listener returns the accepted suite that runs the dialer's versions.
                let versions = |suite: &SakeCupsSuite<PublicKey>| {
                    let sake::Suite::Keyed { version } = suite.handshake else {
                        panic!("suite must be keyed");
                    };
                    (
                        version.unwrap_or(sake::Version::V0),
                        suite.version.unwrap_or(cups::Version::V0),
                    )
                };
                assert!(accepted.contains(&used));
                assert_eq!(
                    versions(&used),
                    versions(&dialed),
                    "{dialed:?} of {accepted:?}"
                );

                // Records pass in both directions only if both sides frame them alike.
                dialer_sender.send(&b"hello"[..]).await.unwrap();
                assert_eq!(listener_receiver.recv().await.unwrap().coalesce(), b"hello");
                listener_sender.send(&b"world"[..]).await.unwrap();
                assert_eq!(dialer_receiver.recv().await.unwrap().coalesce(), b"world");
            });
        }
    }

    /// Checks that a listener rejects a dialer that used a suite it does not accept.
    #[test]
    fn test_listener_rejects_a_suite_it_does_not_accept() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let dialer_signer = PrivateKey::from_seed(42);
            let listener_signer = PrivateKey::from_seed(24);
            let (dialer_sink, listener_stream) = mocks::Channel::init();
            let (listener_sink, dialer_stream) = mocks::Channel::init();
            let dialer = upgrader(dialer_signer, sake::Version::V0, cups::Version::V0);
            let listener = upgrader(
                listener_signer.clone(),
                sake::Version::V0,
                cups::Version::V0,
            );

            // Dial at the configured V0 a listener that accepts V1 alone.
            let listening = context.child("listener").spawn(move |context| async move {
                listener
                    .listen(
                        context,
                        NAMESPACE,
                        MAX_MESSAGE_SIZE,
                        |_| async move {
                            Some(non_empty_vec![suite(
                                Some(sake::Version::V1),
                                Some(cups::Version::V1),
                            )])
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
                    listener_signer.public_key(),
                    SakeCupsSuite::keyed(),
                    dialer_stream,
                    dialer_sink,
                )
                .await;
            assert!(dialed.is_err());
            assert!(matches!(
                listening.await.unwrap(),
                Err(Error::HandshakeError(HandshakeError::InvalidSignature))
            ));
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
                let upgrader: Cups<Sake<PrivateKey, X25519, Digest>, ChaCha20Poly1305> = Cups::new(
                    Sake {
                        name,
                        signer: signer.clone(),
                        kem: X25519,
                        synchrony_bound: Duration::from_secs(1),
                        max_handshake_age: Duration::from_secs(1),
                        version: sake::Version::V1,
                    },
                    cups::Version::V1,
                );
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
                            Some(non_empty_vec![SakeCupsSuite::labeled(accepted)])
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
                    SakeCupsSuite::labeled(listener_key),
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

    type Named = Cups<Sake<PrivateKey, X25519, Digest>, ChaCha20Poly1305>;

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

    /// Returns an upgrader for `signer` under `name`, configured at SAKE V0 and CUPS V1.
    fn named_upgrader(name: Digest, signer: PrivateKey) -> Named {
        Cups::new(
            Sake {
                name,
                signer,
                kem: X25519,
                synchrony_bound: Duration::from_secs(1),
                max_handshake_age: Duration::from_secs(1),
                version: sake::Version::V0,
            },
            cups::Version::V1,
        )
    }

    /// Runs one handshake between a dialer and a listener, each given as its name and signer.
    /// The dialer runs `dialed` and the listener accepts `accepted`. Returns the dialer's result
    /// and the suite the listener ran.
    fn connect_named(
        dialer: (Digest, PrivateKey),
        listener: (Digest, PrivateKey),
        dialed: Suite<PublicKey>,
        accepted: Vec<Suite<PublicKey>>,
    ) -> (Result<(), Error>, Result<Suite<PublicKey>, Error>) {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let (dialer_sink, listener_stream) = mocks::Channel::init();
            let (listener_sink, dialer_stream) = mocks::Channel::init();
            let peer = listener.0;
            let dialer = named_upgrader(dialer.0, dialer.1);
            let listener = named_upgrader(listener.0, listener.1);
            let cups = |handshake| cups::Suite {
                handshake,
                version: None,
            };
            let accepted: Vec<_> = accepted.into_iter().map(cups).collect();
            let listening = context.child("listener").spawn(move |context| async move {
                listener
                    .listen(
                        context,
                        NAMESPACE,
                        MAX_MESSAGE_SIZE,
                        |_| async move { NonEmptyVec::try_from(accepted).ok() },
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
                    peer,
                    cups(dialed),
                    dialer_stream,
                    dialer_sink,
                )
                .await
                .map(|_| ());
            let listened = listening
                .await
                .unwrap()
                .map(|(_, suite, _, _)| suite.handshake);
            (dialed, listened)
        })
    }

    /// Checks the version each pairing of names runs. A version that leaves names out runs only
    /// between two peers named by their keys, and a label runs V2 whatever is registered.
    #[rstest]
    #[case(true, Some(None), V0, V0)]
    #[case(true, Some(None), V1, V1)]
    #[case(true, Some(None), V2, V2)]
    #[case(true, Some(Some(V0)), V1, V0)]
    #[case(true, Some(Some(V1)), V0, V1)]
    #[case(true, Some(Some(V2)), V0, V2)]
    #[case(true, None, V0, V2)]
    #[case(false, Some(None), V0, V2)]
    #[case(false, Some(Some(V0)), V0, V2)]
    #[case(false, Some(Some(V1)), V1, V2)]
    #[case(false, None, V0, V2)]
    fn test_resolve(
        #[case] keyed: bool,
        #[case] registered: Option<Option<sake::Version>>,
        #[case] configured: sake::Version,
        #[case] expected: sake::Version,
    ) {
        assert_eq!(resolve(keyed, registered, configured), expected);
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
    /// key, while a labeled suite takes the key it carries under any name.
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
        let labeled = Suite::Labeled { key: other.clone() };
        assert_eq!(
            labeled.clone().resolve(&key.encode(), true, V1).unwrap(),
            (other.clone(), V2)
        );
        assert_eq!(
            labeled.resolve(label().as_ref(), false, V1).unwrap(),
            (other, V2)
        );
    }

    /// Checks that two peers agree on a version from how they are named. Each peer registers
    /// V0 for a peer named by its key. Two such peers connect, and so do two peers of which
    /// either is named by a label, whichever side it is on.
    #[rstest]
    #[case(false, false)]
    #[case(true, false)]
    #[case(false, true)]
    #[case(true, true)]
    fn test_version_follows_from_names(
        #[case] dialer_labeled: bool,
        #[case] listener_labeled: bool,
    ) {
        let peer = |seed: u64, labeled: bool| {
            let signer = PrivateKey::from_seed(seed);
            let name = if labeled {
                Sha256::hash(&[&seed.to_be_bytes()])
            } else {
                key_name(&signer)
            };
            let suite = if labeled {
                Suite::Labeled {
                    key: signer.public_key(),
                }
            } else {
                Suite::Keyed { version: Some(V0) }
            };
            ((name, signer), suite)
        };
        let (dialer, accepted) = peer(42, dialer_labeled);
        let (listener, dialed) = peer(24, listener_labeled);
        let (dialed, listened) = connect_named(dialer, listener, dialed, vec![accepted.clone()]);
        dialed.unwrap();
        assert_eq!(listened.unwrap(), accepted);
    }

    /// Checks that peers named by their keys must still register the same version.
    #[test]
    fn test_keyed_peers_must_agree_on_a_version() {
        let dialer = PrivateKey::from_seed(42);
        let listener = PrivateKey::from_seed(24);
        let (dialed, listened) = connect_named(
            (key_name(&dialer), dialer),
            (key_name(&listener), listener),
            Suite::Keyed { version: Some(V0) },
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
        let labeled = Suite::Labeled {
            key: dialer.public_key(),
        };
        let mut accepted = vec![Suite::Keyed { version: None }];
        if registered {
            accepted.push(labeled.clone());
        }
        let (dialed, listened) = connect_named(
            (label(), dialer),
            (key_name(&listener), listener),
            Suite::Keyed { version: None },
            accepted,
        );
        if registered {
            dialed.unwrap();
            assert_eq!(listened.unwrap(), labeled);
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
            let (dialer_sink, mut listener_stream) = mocks::Channel::init();
            let (_listener_sink, dialer_stream) = mocks::Channel::init();
            let signer = PrivateKey::from_seed(42);
            let dialed = named_upgrader(key_name(&signer), signer)
                .dial(
                    context,
                    NAMESPACE,
                    MAX_MESSAGE_SIZE,
                    label(),
                    cups::Suite {
                        handshake: Suite::Keyed { version: None },
                        version: None,
                    },
                    dialer_stream,
                    dialer_sink,
                )
                .await;
            assert!(matches!(dialed, Err(Error::UnableToDecode(_))));

            // The dial dropped its sink without a write, so the listener reads nothing.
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

                let dialing = Timeout::new(dialer_handshake, Duration::from_secs(1)).dial(
                    context,
                    NAMESPACE,
                    MAX_MESSAGE_SIZE,
                    listener_signer.public_key(),
                    SakeCupsSuite::keyed(),
                    dialer_stream,
                    CountingSink::new(dialer_sink, sends.clone(), chunk_counts.clone()),
                );
                let (mut dialer_sender, _dialer_receiver) = Box::pin(dialing).await?;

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

                let dialing = Timeout::new(dialer_handshake, Duration::from_secs(1)).dial(
                    context,
                    NAMESPACE,
                    MAX_MESSAGE_SIZE,
                    listener_signer.public_key(),
                    SakeCupsSuite::keyed(),
                    dialer_stream,
                    CountingSink::new(dialer_sink, sends.clone(), chunk_counts.clone()),
                );
                let (mut dialer_sender, _dialer_receiver) = Box::pin(dialing).await?;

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

    /// Checks that the listener bounds the unauthenticated name frame by the size of a name
    /// instead of `max_message_size`.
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
            // unauthenticated name frame to the fixed size of a name.
            let listener_handshake =
                upgrader(listener_signer, sake::Version::V1, cups::Version::V1);
            let max_message_size = 1024 * 1024;

            // Advertise a frame that is one byte larger than the encoded public key and send no
            // payload. Comparing against `max_message_size` alone would accept it.
            dialer_sink
                .send(oversized_handshake_prefix(&peer))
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
                    if n == peer.encode().len() + 1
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
                Names::dialing(&dialer_name, &listener_name),
            );
            let listener_context = listener_handshake.handshake.clone().context(
                listener_handshake.handshake.window(&context),
                NAMESPACE,
                dialer_handshake.name(),
                sake::Version::V1,
                Names::listening(&listener_name, &dialer_name),
            );
            let (_, syn) = dial_start(context.child("dialer"), dialer_context);
            let (_, syn_ack) = listen_start(context.child("listener"), listener_context, syn)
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
