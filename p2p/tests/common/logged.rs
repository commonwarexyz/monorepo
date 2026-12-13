//! An upgrader that logs every dial, bouncer answer, connection, close and failure of the peers
//! that share its log, with the suites of both ends, in the order they happened. Run under
//! discovery, it also logs every address record it signs or verifies. A test may hold a dial
//! before its handshake starts ([Gates]), or delay a dial on its way to the listener ([relay]).
//!
//! A test includes it with `#[path = "common/logged.rs"] mod logged;`, apart from the helpers
//! in `common/mod.rs`, as every test that includes a module must use all of it.

use commonware_macros::select;
use commonware_p2p::authenticated::discovery::Records;
use commonware_runtime::{
    Clock, Handle, IoBuf, IoBufs, Listener as _, Network as _, Sink, Spawner as _, Stream,
    Supervisor as _, deterministic,
};
use commonware_stream::{Admission, Sender as StreamSender, Upgrader};
use commonware_utils::{Array, sync::Mutex};
use rand_core::CryptoRng;
use std::{
    future::Future,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

/// Which end of a connection the local peer is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Dialer,
    Listener,
}

/// A connection as one end sees it: the local peer, the peer, the end the local peer is, the
/// suite the peer authenticated under, and the own suite the local peer authenticated under.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Link<N, S> {
    pub local: N,
    pub peer: N,
    pub role: Role,
    pub suite: S,
    pub own: S,
}

/// What a [Logged] upgrader saw, in the order it happened across every peer sharing the log.
#[derive(Clone, Debug)]
pub enum Event<N, S> {
    /// `local` started a dial of `peer` under the peer suite `suite`, with the own suite `own`
    /// or the choice of the handshake.
    Dial {
        local: N,
        peer: N,
        suite: S,
        own: Option<S>,
    },

    /// The bouncer of `local` answered a claim of `peer` with `admission`.
    Answer {
        local: N,
        peer: N,
        admission: Admission<S>,
    },

    /// A handshake completed and the connection opened.
    Open(Link<N, S>),

    /// The sending half of an open connection was dropped.
    Close(Link<N, S>),

    /// A dial or a listen of `local` failed with `error`, the `Debug` output of the error. A
    /// dial knows `peer`, `suite` and `own`. A listen knows `peer` once its bouncer read a
    /// claim.
    Fail {
        local: N,
        role: Role,
        peer: Option<N>,
        suite: Option<S>,
        own: Option<S>,
        error: String,
    },

    /// `local` signed its address record under the own suite `own`, or found it holds no key
    /// for it (`held` is false).
    Signed { local: N, own: S, held: bool },

    /// `local` checked a record of `name` under `suite`, or under the key `name` is if `None`.
    Verified {
        local: N,
        name: N,
        suite: Option<S>,
        valid: bool,
    },
}

/// Shared log of [Logged] upgraders.
pub type Journal<N, S> = Arc<Mutex<Vec<Event<N, S>>>>;

/// Namespace and message limit of the last handshake a [Logged] upgrader ran, so that a test can
/// dial a node from outside its network.
pub type Session = Arc<Mutex<Option<(Vec<u8>, u32)>>>;

/// Dials that [Logged] upgraders hold before their handshake starts.
///
/// A dial has its reservation and its connection when it is held, and it sends nothing until its
/// gate opens:
///
/// ```text
///   test                    dialer of local
///   hold(local, peer)
///                           reserves, connects, logs Event::Dial, waits
///   sees Event::Dial
///   changes peer sets
///   opens the gate  ----->  runs the handshake
/// ```
#[derive(Clone)]
pub struct Gates<N>(Arc<Mutex<Vec<Held<N>>>>);

/// A held dial: its dialer, the peer it dials, and the gate that releases it.
type Held<N> = (N, N, Arc<AtomicBool>);

impl<N> Default for Gates<N> {
    fn default() -> Self {
        Self(Arc::default())
    }
}

impl<N: PartialEq> Gates<N> {
    /// Holds the next dial of `local` to `peer` until the returned gate is opened.
    pub fn hold(&self, local: N, peer: N) -> Arc<AtomicBool> {
        let gate = Arc::new(AtomicBool::new(false));
        self.0.lock().push((local, peer, gate.clone()));
        gate
    }

    /// Takes the gate held for the next dial of `local` to `peer`, if any.
    fn take(&self, local: &N, peer: &N) -> Option<Arc<AtomicBool>> {
        let mut gates = self.0.lock();
        let index = gates.iter().position(|(l, p, _)| l == local && p == peer)?;
        Some(gates.remove(index).2)
    }
}

/// Sending half of a connection of a [Logged] upgrader. It logs [Event::Close] when dropped.
pub struct Noted<N: Clone, S: Clone, T> {
    inner: T,
    link: Link<N, S>,
    journal: Journal<N, S>,
}

impl<N: Clone, S: Clone, T> Drop for Noted<N, S, T> {
    fn drop(&mut self) {
        self.journal.lock().push(Event::Close(self.link.clone()));
    }
}

impl<N, S, T: StreamSender> StreamSender for Noted<N, S, T>
where
    N: Clone + Send + Sync + 'static,
    S: Clone + Send + Sync + 'static,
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

/// Upgrader that logs to `journal` every dial it starts, every answer of its bouncer, every
/// connection it opens and closes, and every dial or listen that fails, with the suites of both
/// ends. It holds a dial that `gates` holds, and stores in `session` the namespace and limit of
/// each handshake it runs.
#[derive(Clone)]
pub struct Logged<U: Upgrader> {
    pub inner: U,
    pub journal: Journal<U::Name, U::Suite>,
    pub gates: Gates<U::Name>,
    pub session: Session,
}

impl<U: Upgrader> Logged<U>
where
    U::Name: Clone,
    U::Suite: Clone,
{
    /// Logs that `link` opened and watches its sending half.
    fn open<T>(&self, link: Link<U::Name, U::Suite>, inner: T) -> Noted<U::Name, U::Suite, T> {
        self.journal.lock().push(Event::Open(link.clone()));
        Noted {
            inner,
            link,
            journal: self.journal.clone(),
        }
    }
}

impl<U: Upgrader> Upgrader for Logged<U>
where
    U::Name: Clone + PartialEq + Send + Sync + 'static,
    U::Suite: Clone + Send + Sync + 'static,
{
    const MAX_SIZE: u32 = U::MAX_SIZE;

    type Name = U::Name;
    type Suite = U::Suite;
    type Error = U::Error;
    type Sender<I: Stream, O: Sink> = Noted<U::Name, U::Suite, U::Sender<I, O>>;
    type Receiver<I: Stream, O: Sink> = U::Receiver<I, O>;

    fn name(&self) -> U::Name {
        self.inner.name()
    }

    fn pairs(own: &U::Suite, peer: &U::Suite) -> bool {
        U::pairs(own, peer)
    }

    async fn dial<C, I, O>(
        self,
        context: C,
        namespace: &[u8],
        max_message_size: u32,
        peer: U::Name,
        suite: U::Suite,
        own: Option<U::Suite>,
        stream: I,
        sink: O,
    ) -> Result<(U::Suite, Self::Sender<I, O>, Self::Receiver<I, O>), U::Error>
    where
        C: Clock + CryptoRng,
        I: Stream,
        O: Sink,
    {
        // Log the dial, wait for its gate if it is held, and run it.
        let local = self.inner.name();
        *self.session.lock() = Some((namespace.to_vec(), max_message_size));
        self.journal.lock().push(Event::Dial {
            local: local.clone(),
            peer: peer.clone(),
            suite: suite.clone(),
            own: own.clone(),
        });
        if let Some(gate) = self.gates.take(&local, &peer) {
            while !gate.load(Ordering::Acquire) {
                context.sleep(Duration::from_millis(1)).await;
            }
        }
        let result = self
            .inner
            .clone()
            .dial(
                context,
                namespace,
                max_message_size,
                peer.clone(),
                suite.clone(),
                own.clone(),
                stream,
                sink,
            )
            .await;

        // Log how it ended.
        match result {
            Ok((used, sender, receiver)) => {
                let link = Link {
                    local,
                    peer,
                    role: Role::Dialer,
                    suite,
                    own: used.clone(),
                };
                Ok((used, self.open(link, sender), receiver))
            }
            Err(error) => {
                self.journal.lock().push(Event::Fail {
                    local,
                    role: Role::Dialer,
                    peer: Some(peer),
                    suite: Some(suite),
                    own,
                    error: format!("{error:?}"),
                });
                Err(error)
            }
        }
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
            U::Name,
            U::Suite,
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
        B: FnOnce(U::Name) -> F + Send,
        F: Future<Output = Admission<U::Suite>> + Send,
    {
        // Log the claim the bouncer reads and its answer.
        let local = self.inner.name();
        *self.session.lock() = Some((namespace.to_vec(), max_message_size));
        let claimed = Arc::new(Mutex::new(None));
        let logged = {
            let (local, claimed, journal) = (local.clone(), claimed.clone(), self.journal.clone());
            move |peer: U::Name| {
                *claimed.lock() = Some(peer.clone());
                let answer = bouncer(peer.clone());
                async move {
                    let admission = answer.await;
                    journal.lock().push(Event::Answer {
                        local,
                        peer,
                        admission: admission.clone(),
                    });
                    admission
                }
            }
        };

        // Run the handshake and log how it ended.
        let result = self
            .inner
            .clone()
            .listen(context, namespace, max_message_size, logged, stream, sink)
            .await;
        match result {
            Ok((peer, suite, own, sender, receiver)) => {
                let link = Link {
                    local,
                    peer: peer.clone(),
                    role: Role::Listener,
                    suite: suite.clone(),
                    own: own.clone(),
                };
                Ok((peer, suite, own, self.open(link, sender), receiver))
            }
            Err(error) => {
                let peer = claimed.lock().take();
                self.journal.lock().push(Event::Fail {
                    local,
                    role: Role::Listener,
                    peer,
                    suite: None,
                    own: None,
                    error: format!("{error:?}"),
                });
                Err(error)
            }
        }
    }
}

/// Signs and verifies discovery address records with `inner`, and logs each signature as
/// [Event::Signed] and each check as [Event::Verified].
impl<U> Records<U::Name, U::Suite> for Logged<U>
where
    U: Upgrader + Records<U::Name, U::Suite>,
    U::Name: Array,
    U::Suite: Clone + Send + Sync + 'static,
{
    fn max_signature_size(&self) -> usize {
        self.inner.max_signature_size()
    }

    fn sign(&self, own: &U::Suite, namespace: &[u8], message: &[u8]) -> Option<IoBuf> {
        let signature = self.inner.sign(own, namespace, message);
        self.journal.lock().push(Event::Signed {
            local: self.inner.name(),
            own: own.clone(),
            held: signature.is_some(),
        });
        signature
    }

    fn verify(
        &self,
        name: &U::Name,
        suite: &U::Suite,
        namespace: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> bool {
        let valid = self
            .inner
            .verify(name, suite, namespace, message, signature);
        self.journal.lock().push(Event::Verified {
            local: self.inner.name(),
            name: name.clone(),
            suite: Some(suite.clone()),
            valid,
        });
        valid
    }

    fn scheme(&self, suite: &U::Suite) -> Option<u8> {
        self.inner.scheme(suite)
    }

    fn keyed_signature_size(&self) -> Option<usize> {
        self.inner.keyed_signature_size()
    }

    fn verify_keyed(
        &self,
        name: &U::Name,
        namespace: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> bool {
        let valid = self.inner.verify_keyed(name, namespace, message, signature);
        self.journal.lock().push(Event::Verified {
            local: self.inner.name(),
            name: name.clone(),
            suite: None,
            valid,
        });
        valid
    }
}

/// Copies bytes from `from` to `to` until either end closes.
async fn pump(mut from: impl Stream, mut to: impl Sink) {
    loop {
        // Take what is buffered at once, or wait for one byte.
        let len = from.peek(usize::MAX).len().max(1);
        let Ok(bytes) = from.recv(len).await else {
            return;
        };
        if to.send(bytes).await.is_err() {
            return;
        }
    }
}

/// Listens on `listen` and relays each connection to `target`. The relay opens its connection
/// to `target` only after a delay, taken from `delays` in turn, so a listener at `target` sees
/// a dial that long after its dialer opened it:
///
/// ```text
///   dialer  --- opens --->  relay  --- waits, then opens --->  target
///           <-------------- bytes both ways ---------------->
/// ```
///
/// A connection that closes at one end closes at the other.
pub fn relay(
    context: deterministic::Context,
    listen: SocketAddr,
    target: SocketAddr,
    delays: Vec<Duration>,
) -> Handle<()> {
    context.spawn(move |context| async move {
        let mut listener = context.bind(listen).await.expect("relay must bind");
        for delay in delays.into_iter().cycle() {
            let Ok((_, sink, stream)) = listener.accept().await else {
                return;
            };
            context.child("relayed").spawn(move |context| async move {
                context.sleep(delay).await;
                let Ok((far_sink, far_stream)) = context.dial(target).await else {
                    return;
                };
                select! {
                    _ = pump(stream, far_sink) => {},
                    _ = pump(far_stream, sink) => {},
                }
            });
        }
    })
}
