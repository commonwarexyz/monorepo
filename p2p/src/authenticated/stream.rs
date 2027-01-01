//! Connection upgrades shared by the dialer and listener actors.

#[cfg(test)]
use commonware_cryptography::{Blake3, ChaCha20Poly1305, Signer};
#[cfg(test)]
use commonware_parallel::Sequential;
use commonware_runtime::{Clock, Sink, Stream};
use commonware_stream::{Admission, Upgrader};
#[cfg(test)]
use commonware_stream::{
    SakeCups,
    sake::{self, Identity, Sake},
};
use rand_core::CryptoRng;
use std::future::Future;
#[cfg(test)]
use std::time::Duration;

/// Reuses an [Upgrader] with a fixed namespace and plaintext message limit.
///
/// Clones the upgrader for each connection attempt.
pub(crate) struct Config<U: Upgrader> {
    upgrader: U,
    namespace: Vec<u8>,
    max_message_size: u32,
}

impl<U: Upgrader> Config<U> {
    /// Configures the namespace and plaintext message limit for every connection.
    ///
    /// # Panics
    ///
    /// Panics if `max_message_size` exceeds [`Upgrader::MAX_SIZE`].
    pub(crate) fn new(upgrader: U, namespace: impl Into<Vec<u8>>, max_message_size: u32) -> Self {
        assert!(
            max_message_size <= U::MAX_SIZE,
            "maximum message size exceeds stream limit"
        );
        Self {
            upgrader,
            namespace: namespace.into(),
            max_message_size,
        }
    }

    /// Authenticates an outbound connection to `peer` under `suite` with the own suite `own`,
    /// or with the one the upgrader chooses if `own` is `None`.
    ///
    /// Returns the own suite the connection uses.
    #[allow(clippy::type_complexity, clippy::too_many_arguments)]
    pub(crate) fn dial<C, I, O>(
        &self,
        context: C,
        peer: U::Name,
        suite: U::Suite,
        own: Option<U::Suite>,
        stream: I,
        sink: O,
    ) -> impl Future<Output = Result<(U::Suite, U::Sender<I, O>, U::Receiver<I, O>), U::Error>> + Send
    where
        C: Clock + CryptoRng,
        I: Stream,
        O: Sink,
    {
        self.upgrader.clone().dial(
            context,
            &self.namespace,
            self.max_message_size,
            peer,
            suite,
            own,
            stream,
            sink,
        )
    }

    /// Authenticates an inbound connection under one of the pairs `bouncer` admits for the
    /// peer, and refuses a dial under any other pair before it answers.
    ///
    /// Returns the peer, the suite it was authenticated under, and the own suite the connection
    /// uses. The bouncer may receive an unverified identity claim. Only a successful handshake
    /// authenticates the returned peer.
    #[allow(clippy::type_complexity)]
    pub(crate) fn listen<C, I, O, B, F>(
        &self,
        context: C,
        bouncer: B,
        stream: I,
        sink: O,
    ) -> impl Future<
        Output = Result<
            (
                U::Name,
                U::Suite,
                U::Suite,
                U::Sender<I, O>,
                U::Receiver<I, O>,
            ),
            U::Error,
        >,
    > + Send
    where
        C: Clock + CryptoRng,
        I: Stream,
        O: Sink,
        B: FnOnce(U::Name) -> F + Send,
        F: Future<Output = Admission<U::Suite>> + Send,
    {
        self.upgrader.clone().listen(
            context,
            &self.namespace,
            self.max_message_size,
            bouncer,
            stream,
            sink,
        )
    }
}

/// Builds the single-key transport used by the discovery and lookup tests.
#[cfg(test)]
pub(super) fn test_upgrader<S: Signer>(
    signer: S,
    synchrony_bound: Duration,
    max_handshake_age: Duration,
) -> SakeCups<S::PublicKey, ChaCha20Poly1305> {
    let identity = Identity::new(signer.public_key()).with::<Blake3>(signer, sake::X25519);
    SakeCups::new(Sake::new(
        identity,
        synchrony_bound,
        max_handshake_age,
        Sequential,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_cryptography::ed25519::{PrivateKey, PublicKey};
    use commonware_runtime::{Runner as _, Spawner as _, Supervisor as _, deterministic, mocks};
    use commonware_stream::{SakeCupsSuite, cups};

    const NAMESPACE: &[u8] = b"test_namespace";
    const LIMIT: u32 = 1024;

    fn upgrader(seed: u64) -> SakeCups<PublicKey, ChaCha20Poly1305> {
        test_upgrader(
            PrivateKey::from_seed(seed),
            Duration::from_secs(5),
            Duration::from_secs(10),
        )
    }

    #[test]
    fn test_max_message_size_within_limit() {
        for max_message_size in [0, SakeCups::<PublicKey, ChaCha20Poly1305>::MAX_SIZE] {
            Config::new(upgrader(0), NAMESPACE, max_message_size);
        }
    }

    #[test]
    #[should_panic(expected = "maximum message size exceeds stream limit")]
    fn test_max_message_size_above_limit() {
        Config::new(
            upgrader(0),
            NAMESPACE,
            SakeCups::<PublicKey, ChaCha20Poly1305>::MAX_SIZE + 1,
        );
    }

    /// Dials through the config to a listener configured with the namespace and limit directly.
    /// The connection completes and the limit holds only if the config forwards both.
    #[test]
    fn test_dial_forwards_namespace_and_limit() {
        deterministic::Runner::default()
            .start(|context| async move {
                let (dialer_sink, listener_stream) = mocks::Channel::init();
                let (listener_sink, dialer_stream) = mocks::Channel::init();
                let config = Config::new(upgrader(0), NAMESPACE, LIMIT);
                let listener = upgrader(1);
                let listener_key = listener.name();

                // Listen with the bare upgrader while dialing through the config.
                let listen = context.child("listener").spawn(move |context| {
                    listener.listen(
                        context,
                        NAMESPACE,
                        LIMIT,
                        |_| async move {
                            vec![SakeCupsSuite::keyed::<PublicKey, _, Blake3>(
                                sake::X25519,
                                sake::KeyedVersion::V1,
                                cups::Version::V1,
                            )]
                            .into()
                        },
                        listener_stream,
                        listener_sink,
                    )
                });
                let (_, mut sender, _) = config
                    .dial(
                        context.child("dialer"),
                        listener_key.clone(),
                        SakeCupsSuite::keyed::<PublicKey, _, Blake3>(
                            sake::X25519,
                            sake::KeyedVersion::V1,
                            cups::Version::V1,
                        ),
                        None,
                        dialer_stream,
                        dialer_sink,
                    )
                    .await?;
                let (_, _, _, _, mut receiver) = listen.await??;

                // A message at the forwarded limit reaches the listener.
                sender.send(vec![0; LIMIT as usize]).await?;
                assert_eq!(receiver.recv().await?.len(), LIMIT as usize);

                // A message above it is refused before sending.
                assert!(matches!(
                    sender.send(vec![0; LIMIT as usize + 1]).await,
                    Err(cups::Error::SendTooLarge(_))
                ));
                Ok::<_, Box<dyn std::error::Error>>(())
            })
            .unwrap();
    }
}
