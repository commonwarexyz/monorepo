use crate::{Admission, Upgrader};
use commonware_macros::select;
use commonware_runtime::{Clock, Sink, Stream};
use commonware_utils::NonZeroDuration;
use rand_core::CryptoRng;
use std::future::Future;
use thiserror::Error;

/// Errors returned by [Timeout].
#[derive(Debug, Error)]
pub enum TimeoutError<E> {
    #[error("handshake failed: {0}")]
    Upgrade(#[source] E),
    #[error("handshake timed out")]
    Timeout,
}

/// Applies a deadline to each [Upgrader] attempt.
///
/// The deadline starts when [`Upgrader::dial`] or [`Upgrader::listen`] is called.
/// It covers the entire attempt, including the listener's peer admission check.
/// Expiration drops the attempt and releases its connection.
///
/// # Examples
///
/// ```
/// use commonware_cryptography::{Blake3, ChaCha20Poly1305, Signer as _, ed25519::PrivateKey};
/// use commonware_parallel::Sequential;
/// use commonware_stream::{
///     SakeCups,
///     sake::{self, Identity, Sake},
///     utils::Timeout,
/// };
/// use commonware_utils::NZDuration;
/// use std::time::Duration;
///
/// let signer = PrivateKey::from_seed(0);
/// let upgrader = Timeout::new(
///     SakeCups::<_, ChaCha20Poly1305>::new(
///         Sake::new(
///             Identity::new(signer.public_key()).with::<Blake3>(signer, sake::X25519),
///             Duration::from_secs(5),
///             Duration::from_secs(10),
///             Sequential,
///         ),
///     ),
///     NZDuration!(Duration::from_secs(5)),
/// );
/// ```
#[derive(Clone)]
pub struct Timeout<U> {
    upgrader: U,
    timeout: NonZeroDuration,
}

impl<U> Timeout<U> {
    /// Wraps `upgrader` with a deadline for each connection attempt.
    pub const fn new(upgrader: U, timeout: NonZeroDuration) -> Self {
        Self { upgrader, timeout }
    }
}

impl<U: Upgrader> Upgrader for Timeout<U> {
    const MAX_SIZE: u32 = U::MAX_SIZE;

    type Name = U::Name;
    type Suite = U::Suite;
    type Error = TimeoutError<U::Error>;
    type Sender<I: Stream, O: Sink> = U::Sender<I, O>;
    type Receiver<I: Stream, O: Sink> = U::Receiver<I, O>;

    fn name(&self) -> Self::Name {
        self.upgrader.name()
    }

    fn pairs(own: &Self::Suite, peer: &Self::Suite) -> bool {
        U::pairs(own, peer)
    }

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
        O: Sink,
    {
        // Construct the attempt before wrapping it so it can consume a non-Send peer or suite.
        let timeout = context.sleep(self.timeout.get());
        let attempt = self.upgrader.dial(
            context,
            namespace,
            max_message_size,
            peer,
            suite,
            own,
            stream,
            sink,
        );
        async move {
            select! {
                result = attempt => result.map_err(TimeoutError::Upgrade),
                _ = timeout => Err(TimeoutError::Timeout),
            }
        }
    }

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
        F: Future<Output = Admission<Self::Suite>> + Send,
    {
        let timeout = context.sleep(self.timeout.get());
        let attempt =
            self.upgrader
                .listen(context, namespace, max_message_size, bouncer, stream, sink);
        async move {
            select! {
                result = attempt => result.map_err(TimeoutError::Upgrade),
                _ = timeout => Err(TimeoutError::Timeout),
            }
        }
    }
}
