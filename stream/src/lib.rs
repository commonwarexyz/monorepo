//! Exchange messages over arbitrary transport.
//!
//! # Status
//!
//! Stability varies by primitive. See [README](https://github.com/commonwarexyz/monorepo#stability) for details.

#![doc(
    html_logo_url = "https://commonware.xyz/imgs/rustdoc_logo.svg",
    html_favicon_url = "https://commonware.xyz/favicon.ico"
)]

/// Creates a [SAKE signing namespace](struct@crate::sake::Namespace) from a constant byte slice.
/// An empty slice fails to compile. For runtime input, use [`sake::Namespace::new`].
///
/// ```
/// use commonware_stream::sake::Namespace;
///
/// const GOSSIP: Namespace<'_> = Namespace!(b"gossip");
/// assert_eq!(GOSSIP.get(), b"gossip");
/// ```
///
/// ```compile_fail,E0080
/// use commonware_stream::sake::Namespace;
///
/// let _ = Namespace!(b"");
/// ```
#[cfg(not(any(
    commonware_stability_BETA,
    commonware_stability_GAMMA,
    commonware_stability_DELTA,
    commonware_stability_EPSILON,
    commonware_stability_RESERVED
)))] // ALPHA
#[macro_export]
macro_rules! Namespace {
    ($bytes:expr) => {
        const { $crate::sake::Namespace::new($bytes).expect("namespace must not be empty") }
    };
}

commonware_macros::stability_scope!(BETA {
    use commonware_cryptography::{Cipher, Kem, PublicKey, transcript::Transcript};
    use commonware_utils::Array;
    use commonware_runtime::{Clock, IoBufs, Sink, Stream};
    use rand_core::CryptoRng;
    use std::{error::Error, future::Future};

    pub mod cups;
    pub mod sake;
    pub mod utils;

    /// [CUPS](cups::Cups) with cipher `C` running a [SAKE](sake::Sake) handshake between peers
    /// named by `N`.
    pub type SakeCups<N, C> = cups::Cups<sake::Sake<N>, C>;

    /// [Suite](Upgrader::Suite) of [SakeCups]: how the peer is named, which configuration it runs,
    /// and the SAKE and CUPS versions to run with it.
    pub type SakeCupsSuite = cups::Suite<sake::Suite>;

    #[cfg(any(test, feature = "test-utils"))]
    impl SakeCupsSuite {
        /// Returns the suite of a peer named by its key of type `P` that runs the KEM `K` at
        /// `sake` and `cups`, as the entry of [SakeCups::keyed] makes it. No handshake checks
        /// that it holds a signer for the suite, so only tests build a suite this way.
        pub fn keyed<P: PublicKey, K: Kem>(
            kem: K,
            sake: sake::Legacy,
            cups: cups::Version,
        ) -> Self {
            Self::new(sake::Suite::keyed::<P, K>(kem, sake), cups)
        }

        /// Returns the suite of a peer whose name is a label for `key`, authenticated under `key`
        /// with KEM `K` at SAKE V2 with `scheme` and `cups`, as the entry of [SakeCups::named]
        /// makes it. No handshake checks that it holds a signer for the suite, so only tests
        /// build a suite this way.
        pub fn named<P: PublicKey, K: Kem>(
            key: P,
            kem: K,
            scheme: u8,
            cups: cups::Version,
        ) -> Self {
            Self::new(sake::Suite::named(key, kem, scheme), cups)
        }
    }

    impl<N: Array, C: Cipher> SakeCups<N, C> {
        /// Returns the [Entry] of a protocol in which a peer's name is a label for its key of type
        /// `P`, run with the KEM `K` at SAKE V2 with `scheme`, then with records of `cups`.
        /// The KEM value only names its type.
        ///
        /// # Panics
        ///
        /// Panics if the handshake holds no signer of `P` with `K` ([sake::Sake::named]).
        pub fn named<P: PublicKey, K: Kem>(
            &self,
            kem: K,
            scheme: u8,
            cups: cups::Version,
        ) -> cups::Entry<sake::Named<P, K>> {
            self.entry(self.handshake.named(kem, scheme), cups)
        }

        /// Returns the [Entry] of a protocol in which a peer is named by its key of type `P`, run
        /// with the KEM `K` at the legacy SAKE version `sake`, then with records of `cups`. The
        /// KEM value only names its type.
        ///
        /// # Panics
        ///
        /// Panics unless the handshake holds the signer of `P` with `K` whose public key the
        /// local name encodes ([sake::Sake::keyed]).
        pub fn keyed<P: PublicKey, K: Kem>(
            &self,
            kem: K,
            sake: sake::Legacy,
            cups: cups::Version,
        ) -> cups::Entry<sake::Keyed<P, K>> {
            self.entry(self.handshake.keyed(kem, sake), cups)
        }
    }

    /// One entry of the application's protocol registry: a key type, a KEM, and the version or
    /// scheme byte of the handshake (and the record version under [cups]).
    ///
    /// A peer set registers all of its peers under one entry, and gives each peer one
    /// [Key](Self::Key). The entry turns that key into the [Suite](Self::Suite) the network
    /// connects to the peer under. [Entry::peers] binds the peers of a set to one entry, so a
    /// set cannot mix entries. A peer set index is an immutable record, so a key or entry change
    /// takes a new index. A key the node holds serves every entry of its key type and KEM.
    ///
    /// An entry is the only way to make a suite. The handshake entries of this crate come from
    /// a configured handshake ([sake::Sake::named], [sake::Sake::keyed]), which panics when it
    /// holds no key that can run the entry, so a node that creates its entries when it starts
    /// finds out then. [cups::Cups::entry] adds a record version to a handshake entry and checks nothing
    /// more. [SakeCups::named] and [SakeCups::keyed] do both steps. An entry value belongs to
    /// the node whose handshake created it. Nothing checks it where it is used, so an entry
    /// given to a node that lacks it shows as failed handshakes there. Two entries that share a
    /// scheme byte make the registry inconsistent, and nothing detects it.
    ///
    /// # Examples
    ///
    /// ```
    /// use commonware_cryptography::{ChaCha20Poly1305, Signer as _, ed25519};
    /// use commonware_stream::{Entry as _, SakeCups, cups, sake};
    /// use std::time::Duration;
    ///
    /// let signer = ed25519::PrivateKey::from_seed(0);
    /// let key = signer.public_key();
    /// let handshake: SakeCups<ed25519::PublicKey, ChaCha20Poly1305> = SakeCups::new(
    ///     sake::Sake::new(key.clone(), Duration::from_secs(5), Duration::from_secs(10))
    ///         .with(signer, sake::X25519),
    /// );
    ///
    /// // A label for a key, at SAKE V2 with scheme byte 1. Each key has its own suite.
    /// let named = handshake.named::<ed25519::PublicKey, _>(sake::X25519, 1, cups::Version::V1);
    /// let other = ed25519::PrivateKey::from_seed(1).public_key();
    /// assert_eq!(named.suite(&key), named.suite(&key));
    /// assert_ne!(named.suite(&key), named.suite(&other));
    ///
    /// // A name that is the key, at SAKE V1. Every peer has the same suite.
    /// let legacy = handshake.keyed::<ed25519::PublicKey, _>(
    ///     sake::X25519,
    ///     sake::Legacy::V1,
    ///     cups::Version::V1,
    /// );
    /// assert_eq!(legacy.suite(&()), legacy.suite(&()));
    /// assert_ne!(legacy.suite(&()), named.suite(&key));
    /// ```
    pub trait Entry: Clone + Send + Sync + 'static {
        /// Suite a peer set registers for a peer under this entry.
        type Suite;

        /// What a peer set gives each peer besides its name: its public key, or `()` when the
        /// name is the key.
        type Key;

        /// Returns the suite of a peer that a set gives `key` under this entry.
        fn suite(&self, key: &Self::Key) -> Self::Suite;

        /// Binds `peers` to this entry.
        fn peers<T>(&self, peers: T) -> Peers<Self, T> {
            Peers {
                entry: self.clone(),
                peers,
            }
        }
    }

    /// A collection of peers bound to one [Entry], made by [Entry::peers].
    ///
    /// A network that registers peers under entries takes it in place of per-peer suites.
    #[derive(Clone, Debug)]
    pub struct Peers<E, T> {
        entry: E,
        peers: T,
    }

    impl<E, T> Peers<E, T> {
        /// Returns the entry and the peers bound to it.
        pub fn into_parts(self) -> (E, T) {
            (self.entry, self.peers)
        }
    }

    /// What a listener's bouncer answers for the peer that claims to dial: the pairs of suites
    /// a connection with that peer may run under.
    ///
    /// ```text
    ///   pair               the listener completes a handshake in which
    ///   ----------------   --------------------------------------------------------------
    ///   (peer, Some(o))    the peer authenticates under peer and dialed the credential the
    ///                      own suite o names
    ///   (peer, None)       the peer authenticates under peer and dialed any credential the
    ///                      local peer holds
    /// ```
    ///
    /// A dial under any other pair is refused before the listener answers it. The own suite of
    /// a pair must pair with its peer suite ([Upgrader::pairs]). A pair that does not is an
    /// error of the caller, and a listener may panic on it. `P` is what the bouncer returns
    /// for the suite of the peer, and `O` for the own suite.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Admission<P, O = P> {
        /// Admitted pairs, most preferred first. An empty list rejects the claim.
        pub pairs: Vec<(P, Option<O>)>,
    }

    impl<P, O> Admission<P, O> {
        /// Returns an admission of `pairs`.
        pub const fn new(pairs: Vec<(P, Option<O>)>) -> Self {
            Self { pairs }
        }
    }

    /// Accepts the peer under the given suites, whichever credential of the local peer it
    /// dialed.
    impl<P, O> From<Vec<P>> for Admission<P, O> {
        fn from(peer: Vec<P>) -> Self {
            Self::new(peer.into_iter().map(|peer| (peer, None)).collect())
        }
    }

    /// Authenticates a raw connection and upgrades it to an ordered message stream.
    ///
    /// Implementations must authenticate each peer under its suite and bind the supplied
    /// application namespace, both peers' [names](Self::Name) in role order, what both peers
    /// authenticated with, and both message directions to the established session. A name that is
    /// injectively determined by the authenticated credential is bound by committing that
    /// credential. The returned sender and receiver must preserve message boundaries and protect
    /// message integrity. Confidentiality depends on the implementation.
    ///
    /// A successful dial must authenticate the expected peer under the supplied suite. A listen
    /// may succeed only under a suite the bouncer returns for the peer the dialer claims to be,
    /// and returns that peer.
    ///
    /// The local peer may hold several credentials. An own suite is a suite that peers hold for
    /// the local peer, and it names the credential the local peer authenticates with. A dialer may
    /// supply one, and a listener's bouncer admits exact pairs of a peer suite and an own suite,
    /// or leaves the own credential of a pair open ([Admission]). Both report the own suite the
    /// connection uses, so a caller can compare it with the own suites it knows.
    ///
    /// `max_message_size` sets the plaintext message limit for the returned streams. Callers must
    /// supply a limit no greater than [`Self::MAX_SIZE`]. Implementations must reject larger outbound
    /// messages and enforce the limit before allocating for an inbound message. Protocol overhead
    /// does not count toward this limit.
    ///
    /// Callers must enforce a deadline, for example with [utils::Timeout]. Dropping a [Self::dial]
    /// or [Self::listen] future cancels the attempt, and implementations must release the
    /// underlying connection.
    pub trait Upgrader: Clone + Send + Sync + 'static {
        /// Largest plaintext message supported by the established streams, in bytes.
        const MAX_SIZE: u32;

        /// Name identifying a peer. An implementation may use the public key a peer authenticates
        /// with, or a label that its [Suite](Self::Suite) maps to one.
        type Name;

        /// How to connect to one peer, fixed by the caller before any connection.
        ///
        /// A caller learns a peer's suite out of band, for example with the peer's address. The
        /// dialer supplies the suite of the peer it dials. The listener's bouncer returns the
        /// suites accepted from the peer that claims to dial, most preferred first. The listener
        /// authenticates the peer under one of them, preferring the earliest when more than one
        /// applies. Nothing is negotiated on the connection. An upgrader with one way to connect
        /// uses `()`.
        ///
        /// The suite peers hold for the local peer is an own suite of the local peer.
        type Suite;

        /// Error returned when authentication or stream setup fails.
        type Error: Error + Send + Sync + 'static;

        /// Sender returned for a connection using raw stream `I` and sink `O`.
        type Sender<I: Stream, O: Sink>: Sender;

        /// Receiver returned for a connection using raw stream `I` and sink `O`.
        type Receiver<I: Stream, O: Sink>: Receiver;

        /// Returns the name of the local peer.
        ///
        /// The name must remain stable across attempts and clones of this upgrader.
        fn name(&self) -> Self::Name;

        /// Returns whether `own` and `peer` can be the two suites of one connection: a dial to a
        /// peer under `peer` can take `own` as its own suite.
        ///
        /// The answer depends on the two suites alone. It does not say whether the local peer holds
        /// the credential `own` names.
        fn pairs(own: &Self::Suite, peer: &Self::Suite) -> bool;

        /// Authenticates an outbound connection to `peer` under `suite` and returns the own suite
        /// the connection uses.
        ///
        /// `own` names the credential the local peer authenticates with. With `None`, the
        /// implementation chooses it. An own suite must pair with `suite` ([Self::pairs]). A
        /// dial whose own suite names a credential the local peer does not hold fails before
        /// sending anything.
        ///
        /// # Panics
        ///
        /// Implementations may panic if `max_message_size` exceeds [`Self::MAX_SIZE`], or if
        /// `own` does not pair with `suite`.
        #[allow(clippy::type_complexity, clippy::too_many_arguments)]
        fn dial<C, I, O>(
            self,
            context: C,
            namespace: &[u8],
            max_message_size: u32,
            peer: Self::Name,
            suite: Self::Suite,
            own: Option<Self::Suite>,
            stream: I,
            sink: O,
        ) -> impl Future<
            Output = Result<(Self::Suite, Self::Sender<I, O>, Self::Receiver<I, O>), Self::Error>,
        > + Send
        where
            C: Clock + CryptoRng,
            I: Stream,
            O: Sink;

        /// Authenticates an inbound connection accepted by `bouncer` and returns the peer, the
        /// suite it was authenticated under, and the own suite the connection uses, in that
        /// order.
        ///
        /// The bouncer may receive an unverified identity claim before authentication completes.
        /// It returns the suites accepted from that peer, most preferred first, or an empty list
        /// to reject the claim. On success, the listener returns the suite that authenticated the
        /// peer. For a label, that suite determines which key authenticates the claimed name.
        ///
        /// The bouncer returns the pairs it admits ([Admission]). The listener answers with the
        /// credential the dialer dialed if an admitted pair allows it, and refuses the dial
        /// before it answers otherwise. The returned own suite is the own suite of the admitted
        /// pair. If that pair leaves the credential open, the implementation makes a suite that
        /// names the credential it answered with.
        ///
        /// # Panics
        ///
        /// Implementations may panic if `max_message_size` exceeds [`Self::MAX_SIZE`], or if the
        /// own suite of an admitted pair does not pair with its peer suite.
        #[allow(clippy::type_complexity)]
        fn listen<C, I, O, B, F>(
            self,
            context: C,
            namespace: &[u8],
            max_message_size: u32,
            bouncer: B,
            stream: I,
            sink: O,
        ) -> impl Future<
            Output = Result<
                (
                    Self::Name,
                    Self::Suite,
                    Self::Suite,
                    Self::Sender<I, O>,
                    Self::Receiver<I, O>,
                ),
                Self::Error,
            >,
        > + Send
        where
            C: Clock + CryptoRng,
            I: Stream,
            O: Sink,
            B: FnOnce(Self::Name) -> F + Send,
            F: Future<Output = Admission<Self::Suite>> + Send;
    }

    /// Sends ordered, authenticated messages on an established connection.
    ///
    /// Each send preserves its message boundary. After an I/O error or cancellation,
    /// callers must discard the connection because a message may have been partially sent.
    pub trait Sender: Send + 'static {
        /// Error returned when sending a message fails.
        type Error: Error + Send + Sync + 'static;

        /// Sends one message, rejecting messages larger than the connection's limit.
        fn send(
            &mut self,
            message: impl Into<IoBufs> + Send,
        ) -> impl Future<Output = Result<(), Self::Error>> + Send;

        /// Sends messages in order, preserving each message's boundary.
        ///
        /// An empty batch succeeds without sending data.
        fn send_many<I>(&mut self, messages: I) -> impl Future<Output = Result<(), Self::Error>> + Send
        where
            I: IntoIterator + Send,
            I::Item: Into<IoBufs> + Send,
            I::IntoIter: Send,
        {
            async move {
                for message in messages {
                    self.send(message).await?;
                }
                Ok(())
            }
        }
    }

    /// Receives ordered, authenticated messages on an established connection.
    ///
    /// Implementations must bound allocation by the connection's message-size limit.
    /// After an error or cancellation, callers must discard the connection because a
    /// message may have been partially consumed.
    pub trait Receiver: Send + 'static {
        /// Error returned when receiving a message fails.
        type Error: Error + Send + Sync + 'static;

        /// Receives one complete message within the connection's size limit.
        fn recv(&mut self) -> impl Future<Output = Result<IoBufs, Self::Error>> + Send;
    }

    /// Authenticates a raw connection and agrees on a secret [Transcript].
    ///
    /// Let `D` and `L` be what the dialer and the listener authenticate with, as their suites
    /// name it, and let `N_D` and `N_L` be their [names](Self::Name). A successful handshake
    /// returns the same transcript `T` to both peers, where:
    ///
    /// 1. `T` commits to `namespace`, to `D` and `N_D` as dialer, and to `L` and `N_L` as
    ///    listener. When a peer's name is injectively determined by its credential, committing the
    ///    credential binds the name.
    /// 2. `T` is fresh for each handshake and unpredictable to any party other than `D` and `L`.
    /// 3. Each peer returns `T` only after verifying that the other peer holds `T`.
    ///
    /// A dial to `peer` succeeds only if the listener authenticates as `suite` requires. A listen
    /// succeeds only under a suite that `bouncer` returns for the peer the dialer claims to be,
    /// and returns that peer with that suite.
    ///
    /// The local peer may hold several credentials. An own suite is a suite that peers hold for
    /// the local peer, and it names the credential the local peer authenticates with. Both roles
    /// return the own suite the handshake used.
    ///
    /// Implementations must not read from `stream` beyond the final handshake message. Callers
    /// must enforce a deadline. Dropping the returned future cancels the attempt.
    pub trait Handshake: Clone + Send + Sync + 'static {
        /// Name identifying a peer. An implementation may use the public key a peer authenticates
        /// with, or a label that its [Suite](Self::Suite) maps to one.
        type Name: Send;

        /// How to authenticate one peer, fixed by the caller before any connection.
        ///
        /// This is the handshake's part of an [Upgrader::Suite].
        type Suite;

        /// Error returned when authentication fails.
        type Error: Error + Send + Sync + 'static;

        /// Returns the name of the local peer.
        ///
        /// The name must remain stable across attempts and clones of this handshake.
        fn name(&self) -> Self::Name;

        /// Returns whether `own` and `peer` can be the two suites of one connection: a dial to a
        /// peer under `peer` can take `own` as its own suite.
        ///
        /// The answer depends on the two suites alone. It does not say whether the local peer holds
        /// the credential `own` names.
        fn pairs(own: &Self::Suite, peer: &Self::Suite) -> bool;

        /// Authenticates an outbound connection to `peer` under `suite` and returns the own suite
        /// the handshake used and its secret transcript.
        ///
        /// `own` names the credential the local peer authenticates with. With `None`, the
        /// implementation chooses it. An own suite must pair with `suite` ([Self::pairs]). A
        /// dial whose own suite names a credential the local peer does not hold fails before
        /// sending anything.
        ///
        /// # Panics
        ///
        /// Implementations may panic if `own` does not pair with `suite`.
        #[allow(clippy::too_many_arguments)]
        fn dial<E, I, O>(
            self,
            context: E,
            namespace: &[u8],
            peer: Self::Name,
            suite: Self::Suite,
            own: Option<Self::Suite>,
            stream: &mut I,
            sink: &mut O,
        ) -> impl Future<Output = Result<(Self::Suite, Transcript), Self::Error>> + Send
        where
            E: Clock + CryptoRng,
            I: Stream,
            O: Sink;

        /// Authenticates an inbound connection accepted by `bouncer` and returns the peer, the
        /// suite it was authenticated under with the value the bouncer attached to it, the own
        /// suite the handshake used, and the secret transcript, in that order.
        ///
        /// The bouncer may receive an unverified identity claim before authentication completes.
        /// It returns the suites accepted from that peer, most preferred first, or an empty list
        /// to reject the claim. It attaches a value of its choice to each suite, and the handshake
        /// returns the value of the suite it authenticated under.
        ///
        /// On success, the listener returns the suite that authenticated the peer. For a label,
        /// that suite determines which key authenticates the claimed name.
        ///
        /// Each admitted pair ([Admission]) also names the credential the dialer must have
        /// dialed, or leaves it open. The listener answers with the credential the dialer dialed
        /// if an admitted pair allows it, and refuses the dial before it answers otherwise. The
        /// returned own suite is the own suite of the admitted pair. If that pair leaves the
        /// credential open, the implementation makes a suite that names the credential it
        /// answered with.
        ///
        /// # Panics
        ///
        /// Implementations may panic if the own suite of an admitted pair does not pair with its
        /// peer suite ([Self::pairs]).
        #[allow(clippy::type_complexity)]
        fn listen<E, I, O, B, F, T>(
            self,
            context: E,
            namespace: &[u8],
            bouncer: B,
            stream: &mut I,
            sink: &mut O,
        ) -> impl Future<
            Output = Result<(Self::Name, Self::Suite, T, Self::Suite, Transcript), Self::Error>,
        > + Send
        where
            E: Clock + CryptoRng,
            I: Stream,
            O: Sink,
            B: FnOnce(Self::Name) -> F + Send,
            F: Future<Output = Admission<(Self::Suite, T), Self::Suite>> + Send,
            T: Send;
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::utils::{Timeout, TimeoutError};
        use commonware_runtime::{Runner as _, Supervisor as _, deterministic, mocks};
        use commonware_utils::{NZDuration, sync::Mutex};
        use futures::{FutureExt as _, future::Either};
        use std::{
            convert::Infallible,
            future,
            marker::PhantomData,
            rc::Rc,
            sync::{
                Arc,
                atomic::{AtomicBool, Ordering},
            },
            time::Duration,
        };

        struct OpaqueIdentity(PhantomData<Rc<()>>);

        struct Session<I, O> {
            _stream: I,
            _sink: O,
        }

        struct SharedHalf<I, O> {
            _session: Arc<Session<I, O>>,
        }

        impl<I: Stream, O: Sink> Sender for SharedHalf<I, O> {
            type Error = Infallible;

            fn send(
                &mut self,
                _message: impl Into<IoBufs> + Send,
            ) -> impl Future<Output = Result<(), Self::Error>> + Send {
                future::pending()
            }
        }

        impl<I: Stream, O: Sink> Receiver for SharedHalf<I, O> {
            type Error = Infallible;

            fn recv(&mut self) -> impl Future<Output = Result<IoBufs, Self::Error>> + Send {
                future::pending()
            }
        }

        #[derive(Clone, Copy, Debug)]
        enum Outcome {
            Success,
            Error,
            Pending,
        }

        #[derive(Debug, thiserror::Error)]
        #[error("authentication rejected")]
        struct Rejected;

        #[derive(Clone, Debug, PartialEq, Eq)]
        struct HandshakeParameters {
            namespace: Vec<u8>,
            max_message_size: u32,
        }

        #[derive(Clone)]
        struct OpaqueHandshake {
            outcome: Outcome,
            received: Arc<Mutex<Vec<HandshakeParameters>>>,
        }

        impl OpaqueHandshake {
            fn new(outcome: Outcome) -> Self {
                Self {
                    outcome,
                    received: Arc::default(),
                }
            }

            async fn establish<I: Stream, O: Sink>(
                self,
                stream: I,
                sink: O,
            ) -> Result<(SharedHalf<I, O>, SharedHalf<I, O>), Rejected> {
                if matches!(self.outcome, Outcome::Pending) {
                    future::pending::<()>().await;
                }
                if matches!(self.outcome, Outcome::Error) {
                    return Err(Rejected);
                }
                let session = Arc::new(Session {
                    _stream: stream,
                    _sink: sink,
                });
                Ok((
                    SharedHalf {
                        _session: session.clone(),
                    },
                    SharedHalf { _session: session },
                ))
            }
        }

        impl Upgrader for OpaqueHandshake {
            const MAX_SIZE: u32 = u32::MAX;

            type Name = OpaqueIdentity;
            type Suite = OpaqueIdentity;
            type Error = Rejected;
            type Sender<I: Stream, O: Sink> = SharedHalf<I, O>;
            type Receiver<I: Stream, O: Sink> = SharedHalf<I, O>;

            fn name(&self) -> Self::Name {
                OpaqueIdentity(PhantomData)
            }

            fn pairs(_own: &Self::Suite, _peer: &Self::Suite) -> bool {
                true
            }

            fn dial<C, I, O>(
                self,
                _context: C,
                namespace: &[u8],
                max_message_size: u32,
                _peer: Self::Name,
                _suite: Self::Suite,
                _own: Option<Self::Suite>,
                stream: I,
                sink: O,
            ) -> impl Future<
                Output = Result<(Self::Suite, Self::Sender<I, O>, Self::Receiver<I, O>), Self::Error>,
            > + Send
            where
                C: Clock + CryptoRng,
                I: Stream,
                O: Sink,
            {
                self.received.lock().push(HandshakeParameters {
                    namespace: namespace.to_vec(),
                    max_message_size,
                });
                let established = self.establish(stream, sink);
                async move {
                    let (sender, receiver) = established.await?;
                    Ok((OpaqueIdentity(PhantomData), sender, receiver))
                }
            }

            fn listen<C, I, O, B, F>(
                self,
                _context: C,
                namespace: &[u8],
                max_message_size: u32,
                bouncer: B,
                stream: I,
                sink: O,
            ) -> impl Future<
                Output = Result<
                    (
                        Self::Name,
                        Self::Suite,
                        Self::Suite,
                        Self::Sender<I, O>,
                        Self::Receiver<I, O>,
                    ),
                    Self::Error,
                >,
            > + Send
            where
                C: Clock + CryptoRng,
                I: Stream,
                O: Sink,
                B: FnOnce(Self::Name) -> F + Send,
                F: Future<Output = Admission<Self::Suite>> + Send,
            {
                self.received.lock().push(HandshakeParameters {
                    namespace: namespace.to_vec(),
                    max_message_size,
                });
                let accepted = bouncer(self.name());
                async move {
                    if accepted.await.pairs.is_empty() {
                        return Err(Rejected);
                    }
                    let (sender, receiver) = self.establish(stream, sink).await?;
                    Ok((
                        OpaqueIdentity(PhantomData),
                        OpaqueIdentity(PhantomData),
                        OpaqueIdentity(PhantomData),
                        sender,
                        receiver,
                    ))
                }
            }
        }

        /// Checks that [Timeout] dial and listen futures remain Send when the handshake's identity
        /// and suite are not Send and its halves share one session, and that each call forwards its
        /// namespace and maximum message size.
        #[test]
        fn handshake_supports_opaque_identity_and_shared_session() {
            fn assert_send<T: Send>(_: T) {}

            deterministic::Runner::default().start(|context| async move {
                for (namespace, max_message_size) in [
                    (vec![1, 2, 3], 1),
                    (b"configured".to_vec(), OpaqueHandshake::MAX_SIZE),
                ] {
                    let handshake = OpaqueHandshake::new(Outcome::Success);
                    let received = handshake.received.clone();
                    let handshake = Timeout::new(handshake, NZDuration!(Duration::from_secs(1)));
                    let _: OpaqueIdentity = handshake.name();

                    // Reuse one handshake for multiple connections in each direction.
                    for _ in 0..2 {
                        let (sink, stream) = mocks::Channel::init();
                        assert_send(handshake.clone().dial(
                            context.child("dialer"),
                            &namespace,
                            max_message_size,
                            OpaqueIdentity(PhantomData),
                            OpaqueIdentity(PhantomData),
                            None,
                            stream,
                            sink,
                        ));
                        let (sink, stream) = mocks::Channel::init();
                        assert_send(handshake.clone().listen(
                            context.child("listener"),
                            &namespace,
                            max_message_size,
                            |_| async { vec![OpaqueIdentity(PhantomData)].into() },
                            stream,
                            sink,
                        ));
                    }
                    assert_eq!(
                        *received.lock(),
                        vec![HandshakeParameters {
                            namespace,
                            max_message_size,
                        }; 4]
                    );
                }
            });
        }

        /// Starts the handshake deadline at the dial or listen call and releases the connection once
        /// the attempt expires.
        #[test]
        fn handshake_starts_timeout_when_called() {
            for dialer in [false, true] {
                deterministic::Runner::timed(Duration::from_secs(1)).start(|context| async move {
                    let (sink, mut peer_stream) = mocks::Channel::init();
                    let (mut peer_sink, stream) = mocks::Channel::init();
                    let handshake = Timeout::new(
                        OpaqueHandshake::new(Outcome::Pending),
                        NZDuration!(Duration::from_millis(50)),
                    );
                    let attempt = if dialer {
                        Either::Left(
                            handshake
                                .dial(
                                    context.child("handshake"),
                                    b"timeout",
                                    1,
                                    OpaqueIdentity(PhantomData),
                                    OpaqueIdentity(PhantomData),
                                    None,
                                    stream,
                                    sink,
                                )
                                .map(|result| result.map(|(_, sender, receiver)| (sender, receiver))),
                        )
                    } else {
                        Either::Right(
                            handshake
                                .listen(
                                    context.child("handshake"),
                                    b"timeout",
                                    1,
                                    |_| async { vec![OpaqueIdentity(PhantomData)].into() },
                                    stream,
                                    sink,
                                )
                                .map(|result| result.map(|(_, _, _, sender, receiver)| (sender, receiver))),
                        )
                    };
                    let mut attempt = Box::pin(attempt);

                    // An unpolled attempt expires relative to the method call.
                    context.sleep(Duration::from_millis(100)).await;
                    assert!(matches!(
                        futures::poll!(attempt.as_mut()),
                        std::task::Poll::Ready(Err(TimeoutError::Timeout))
                    ));
                    drop(attempt);
                    assert!(peer_sink.send(&b"x"[..]).await.is_err());
                    assert!(peer_stream.recv(1).await.is_err());
                });
            }
        }

        #[test]
        fn timeout_preserves_results_and_releases_connections() {
            for dialer in [false, true] {
                for outcome in [Outcome::Success, Outcome::Error, Outcome::Pending] {
                    // The expired case polls the attempt only after its deadline has passed.
                    for (duration, expired) in [
                        (Duration::from_nanos(1), false),
                        (Duration::from_millis(50), false),
                        (Duration::from_nanos(1), true),
                    ] {
                        deterministic::Runner::timed(Duration::from_secs(1)).start(
                            |context| async move {
                                let (sink, mut peer_stream) = mocks::Channel::init();
                                let (mut peer_sink, stream) = mocks::Channel::init();
                                let handshake =
                                    Timeout::new(OpaqueHandshake::new(outcome), NZDuration!(duration));
                                let start = context.current();
                                let result = if dialer {
                                    let attempt = handshake.dial(
                                        context.child("handshake"),
                                        b"timeout",
                                        1,
                                        OpaqueIdentity(PhantomData),
                                        OpaqueIdentity(PhantomData),
                                        None,
                                        stream,
                                        sink,
                                    );
                                    if expired {
                                        context.sleep(duration).await;
                                    }
                                    attempt.await.map(|(_, sender, receiver)| (sender, receiver))
                                } else {
                                    let attempt = handshake.listen(
                                        context.child("handshake"),
                                        b"timeout",
                                        1,
                                        |_| async { vec![OpaqueIdentity(PhantomData)].into() },
                                        stream,
                                        sink,
                                    );
                                    if expired {
                                        context.sleep(duration).await;
                                    }
                                    attempt
                                        .await
                                        .map(|(_, _, _, sender, receiver)| (sender, receiver))
                                };
                                match outcome {
                                    Outcome::Success => assert!(result.is_ok()),
                                    Outcome::Error => assert!(matches!(
                                        result,
                                        Err(TimeoutError::Upgrade(Rejected))
                                    )),
                                    Outcome::Pending => {
                                        assert!(matches!(result, Err(TimeoutError::Timeout)));
                                        let elapsed = context.current().duration_since(start).unwrap();
                                        assert!(
                                            elapsed >= duration
                                                && elapsed < duration + Duration::from_millis(1)
                                        );
                                    }
                                }
                                drop(result);
                                assert!(peer_sink.send(&b"x"[..]).await.is_err());
                                assert!(peer_stream.recv(1).await.is_err());
                            },
                        );
                    }
                }
            }
        }

        #[test]
        fn timeout_cancels_pending_admission() {
            struct Admission(Arc<AtomicBool>);
            impl Drop for Admission {
                fn drop(&mut self) {
                    self.0.store(true, Ordering::Relaxed);
                }
            }

            for cancel in [false, true] {
                deterministic::Runner::timed(Duration::from_secs(1)).start(|context| async move {
                    let (sink, mut peer_stream) = mocks::Channel::init();
                    let (mut peer_sink, stream) = mocks::Channel::init();
                    let dropped = Arc::new(AtomicBool::new(false));
                    let admission = Admission(dropped.clone());
                    let handshake = Timeout::new(
                        OpaqueHandshake::new(Outcome::Success),
                        NZDuration!(Duration::from_millis(50)),
                    );
                    let mut attempt = Box::pin(handshake.listen(
                        context,
                        b"timeout",
                        1,
                        |_| async move {
                            future::pending::<()>().await;
                            drop(admission);
                            vec![OpaqueIdentity(PhantomData)].into()
                        },
                        stream,
                        sink,
                    ));
                    assert!(futures::poll!(attempt.as_mut()).is_pending());
                    assert!(!dropped.load(Ordering::Relaxed));
                    if cancel {
                        drop(attempt);
                    } else {
                        assert!(matches!(attempt.await, Err(TimeoutError::Timeout)));
                    }
                    assert!(dropped.load(Ordering::Relaxed));
                    assert!(peer_sink.send(&b"x"[..]).await.is_err());
                    assert!(peer_stream.recv(1).await.is_err());
                });
            }
        }
    }
});
