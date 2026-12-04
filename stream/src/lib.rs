//! Exchange messages over arbitrary transport.
//!
//! # Status
//!
//! Stability varies by primitive. See [README](https://github.com/commonwarexyz/monorepo#stability) for details.

#![doc(
    html_logo_url = "https://commonware.xyz/imgs/rustdoc_logo.svg",
    html_favicon_url = "https://commonware.xyz/favicon.ico"
)]

commonware_macros::stability_scope!(BETA {
    use commonware_cryptography::{Signer, transcript::Transcript};
    use commonware_runtime::{Clock, IoBufs, Sink, Stream};
    use commonware_utils::vec::NonEmptyVec;
    use rand_core::CryptoRng;
    use std::{error::Error, future::Future};

    pub mod cups;
    pub mod sake;
    pub mod utils;

    /// [CUPS](cups::Cups) with cipher `C` running a [SAKE](sake::Sake) handshake with KEM `K`
    /// between peers named by `N`.
    pub type SakeCups<S, C, K = sake::X25519, N = <S as Signer>::PublicKey> =
        cups::Cups<sake::Sake<S, K, N>, C>;

    /// [Suite](Upgrader::Suite) of [SakeCups] for a peer that holds a key of type `P`: how the
    /// peer is named, and the SAKE and CUPS versions to run with it.
    pub type SakeCupsSuite<P> = cups::Suite<sake::Suite<P>>;

    impl<P> SakeCupsSuite<P> {
        /// Returns the suite of a peer named by the key it holds. It names no versions.
        pub const fn keyed() -> Self {
            Self {
                handshake: sake::Suite::Keyed { version: None },
                version: None,
            }
        }

        /// Returns the suite of a peer whose name is a label for `key`. It names no CUPS version.
        pub const fn labeled(key: P) -> Self {
            Self {
                handshake: sake::Suite::Labeled { key },
                version: None,
            }
        }
    }

    /// Authenticates a raw connection and upgrades it to an ordered message stream.
    ///
    /// Implementations must authenticate each peer under its suite and bind the supplied
    /// application namespace, what both peers authenticated with, and both message directions to
    /// the established session. The returned sender and receiver must preserve message boundaries
    /// and protect message integrity. Confidentiality depends on the implementation.
    ///
    /// A successful dial must authenticate the expected peer under the supplied suite. A listen
    /// may succeed only under a suite the bouncer returns for the peer the dialer claims to be,
    /// and returns that peer.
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
        /// dialer supplies the suite of the peer it dials. The listener's bouncer returns every
        /// suite it accepts from the peer that claims to dial, and the listener recognizes which
        /// one the dialer used. Nothing is negotiated on the connection. An upgrader with one way
        /// to connect uses `()`.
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

        /// Authenticates an outbound connection to `peer` under `suite`.
        ///
        /// # Panics
        ///
        /// Implementations may panic if `max_message_size` exceeds [`Self::MAX_SIZE`].
        #[allow(clippy::type_complexity, clippy::too_many_arguments)]
        fn dial<C, I, O>(
            self,
            context: C,
            namespace: &[u8],
            max_message_size: u32,
            peer: Self::Name,
            suite: Self::Suite,
            stream: I,
            sink: O,
        ) -> impl Future<Output = Result<(Self::Sender<I, O>, Self::Receiver<I, O>), Self::Error>> + Send
        where
            C: Clock + CryptoRng,
            I: Stream,
            O: Sink;

        /// Authenticates an inbound connection accepted by `bouncer` and returns the peer with the
        /// suite it was authenticated under.
        ///
        /// The bouncer may receive an unverified identity claim before authentication completes.
        /// It returns the suites accepted from that peer, most preferred first, or `None` to reject
        /// the claim. Authentication continues under the one the dialer used. Only a successful
        /// listen authenticates the peer, and only as the returned suite defines. A name that is a
        /// label is proven no further than the suite registered for it.
        ///
        /// # Panics
        ///
        /// Implementations may panic if `max_message_size` exceeds [`Self::MAX_SIZE`].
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
            F: Future<Output = Option<NonEmptyVec<Self::Suite>>> + Send;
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
    /// name it. A successful handshake returns the same transcript `T` to both peers, where:
    ///
    /// 1. `T` commits to `namespace`, to `D` as dialer, and to `L` as listener.
    /// 2. `T` is fresh for each handshake and unpredictable to any party other than `D` and `L`.
    /// 3. Each peer returns `T` only after verifying that the other peer holds `T`.
    ///
    /// A dial to `peer` succeeds only if the listener authenticates as `suite` requires. A listen
    /// succeeds only under a suite that `bouncer` returns for the peer the dialer claims to be,
    /// and returns that peer with that suite.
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

        /// Authenticates an outbound connection to `peer` under `suite` and returns its secret
        /// transcript.
        fn dial<E, I, O>(
            self,
            context: E,
            namespace: &[u8],
            peer: Self::Name,
            suite: Self::Suite,
            stream: &mut I,
            sink: &mut O,
        ) -> impl Future<Output = Result<Transcript, Self::Error>> + Send
        where
            E: Clock + CryptoRng,
            I: Stream,
            O: Sink;

        /// Authenticates an inbound connection accepted by `bouncer` and returns the peer, the
        /// suite it was authenticated under with the value the bouncer attached to it, and the
        /// secret transcript.
        ///
        /// The bouncer may receive an unverified identity claim before authentication completes.
        /// It returns the suites accepted from that peer, most preferred first, or `None` to reject
        /// the claim. It attaches a value of its choice to each suite, and the handshake returns
        /// the value of the suite it authenticated under.
        ///
        /// Authentication continues under the suite the dialer used. If the handshake cannot tell
        /// two accepted suites apart, it returns the more preferred one. Only a successful
        /// handshake authenticates the peer, and only as the returned suite defines. A name that
        /// is a label is proven no further than the suite registered for it.
        #[allow(clippy::type_complexity)]
        fn listen<E, I, O, B, F, T>(
            self,
            context: E,
            namespace: &[u8],
            bouncer: B,
            stream: &mut I,
            sink: &mut O,
        ) -> impl Future<Output = Result<(Self::Name, Self::Suite, T, Transcript), Self::Error>> + Send
        where
            E: Clock + CryptoRng,
            I: Stream,
            O: Sink,
            B: FnOnce(Self::Name) -> F + Send,
            F: Future<Output = Option<NonEmptyVec<(Self::Suite, T)>>> + Send,
            T: Send;
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::utils::{Timeout, TimeoutError};
        use commonware_runtime::{Runner as _, Supervisor as _, deterministic, mocks};
        use commonware_utils::sync::Mutex;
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

            fn dial<C, I, O>(
                self,
                _context: C,
                namespace: &[u8],
                max_message_size: u32,
                _peer: Self::Name,
                _suite: Self::Suite,
                stream: I,
                sink: O,
            ) -> impl Future<Output = Result<(Self::Sender<I, O>, Self::Receiver<I, O>), Self::Error>> + Send
            where
                C: Clock + CryptoRng,
                I: Stream,
                O: Sink,
            {
                self.received.lock().push(HandshakeParameters {
                    namespace: namespace.to_vec(),
                    max_message_size,
                });
                self.establish(stream, sink)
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
                F: Future<Output = Option<NonEmptyVec<Self::Suite>>> + Send,
            {
                self.received.lock().push(HandshakeParameters {
                    namespace: namespace.to_vec(),
                    max_message_size,
                });
                let accepted = bouncer(self.name());
                async move {
                    if accepted.await.is_none() {
                        return Err(Rejected);
                    }
                    let (sender, receiver) = self.establish(stream, sink).await?;
                    Ok((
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
                    let handshake = Timeout::new(handshake, Duration::from_secs(1));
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
                            stream,
                            sink,
                        ));
                        let (sink, stream) = mocks::Channel::init();
                        assert_send(handshake.clone().listen(
                            context.child("listener"),
                            &namespace,
                            max_message_size,
                            |_| async { Some(NonEmptyVec::new(OpaqueIdentity(PhantomData))) },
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
                    let handshake =
                        Timeout::new(OpaqueHandshake::new(Outcome::Pending), Duration::from_millis(50));
                    let attempt = if dialer {
                        Either::Left(handshake.dial(
                            context.child("handshake"),
                            b"timeout",
                            1,
                            OpaqueIdentity(PhantomData),
                            OpaqueIdentity(PhantomData),
                            stream,
                            sink,
                        ))
                    } else {
                        Either::Right(
                            handshake
                                .listen(
                                    context.child("handshake"),
                                    b"timeout",
                                    1,
                                    |_| async { Some(NonEmptyVec::new(OpaqueIdentity(PhantomData))) },
                                    stream,
                                    sink,
                                )
                                .map(|result| result.map(|(_, _, sender, receiver)| (sender, receiver))),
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
                    for duration in [Duration::ZERO, Duration::from_millis(50)] {
                        deterministic::Runner::timed(Duration::from_secs(1)).start(
                            |context| async move {
                                let (sink, mut peer_stream) = mocks::Channel::init();
                                let (mut peer_sink, stream) = mocks::Channel::init();
                                let handshake = Timeout::new(OpaqueHandshake::new(outcome), duration);
                                let start = context.current();
                                let result = if dialer {
                                    handshake
                                        .dial(
                                            context.child("handshake"),
                                            b"timeout",
                                            1,
                                            OpaqueIdentity(PhantomData),
                                            OpaqueIdentity(PhantomData),
                                            stream,
                                            sink,
                                        )
                                        .await
                                } else {
                                    handshake
                                        .listen(
                                            context.child("handshake"),
                                            b"timeout",
                                            1,
                                            |_| async { Some(NonEmptyVec::new(OpaqueIdentity(PhantomData))) },
                                            stream,
                                            sink,
                                        )
                                        .await
                                        .map(|(_, _, sender, receiver)| (sender, receiver))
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
                    let handshake =
                        Timeout::new(OpaqueHandshake::new(Outcome::Success), Duration::from_millis(50));
                    let mut attempt = Box::pin(handshake.listen(
                        context,
                        b"timeout",
                        1,
                        |_| async move {
                            future::pending::<()>().await;
                            drop(admission);
                            Some(NonEmptyVec::new(OpaqueIdentity(PhantomData)))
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
