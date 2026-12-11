//! Mock implementations for testing.

use crate::{
    BlockedSubscription, Blocker, Receiver, Recipients, SendError, Sender, utils::limited::unique,
};
use commonware_actor::Feedback;
use commonware_cryptography::PublicKey;
use commonware_runtime::{
    IoBuf, IoBufs, Metrics as RuntimeMetrics, Name, Supervisor,
    telemetry::metrics::{Metric, Registered},
};
use commonware_utils::{NZUsize, channel::ring};
use core::future;
use std::{convert::Infallible, marker::PhantomData, num::NonZeroUsize, sync::Arc};

/// Metrics implementation that registers nothing.
#[derive(Clone, Copy, Debug, Default)]
pub struct Metrics;

impl Supervisor for Metrics {
    fn name(&self) -> Name {
        Name::default()
    }

    fn child(&self, _label: &'static str) -> Self {
        Self
    }

    fn with_attribute(self, _key: &'static str, _value: impl std::fmt::Display) -> Self {
        self
    }
}

impl RuntimeMetrics for Metrics {
    fn register<N: Into<String>, H: Into<String>, M: Metric>(
        &self,
        _name: N,
        _help: H,
        metric: M,
    ) -> Registered<M> {
        Registered::detached(metric)
    }

    fn encode(&self) -> String {
        String::new()
    }
}

/// Sender that accepts messages without delivering them.
///
/// The sender retains a static peer set so that [`Recipients::All`] can be
/// expanded consistently with the [`crate::Sender`] contract.
#[derive(Clone, Debug, Default)]
pub struct InertSender<P> {
    peers: Arc<[P]>,
}

/// Receiver that never yields a message.
#[derive(Debug, Default)]
pub struct InertReceiver<P> {
    _phantom: PhantomData<P>,
}

impl<P: PublicKey> Sender for InertSender<P> {
    type PublicKey = P;

    fn try_send(
        &mut self,
        recipients: Recipients<Self::PublicKey>,
        _: impl Into<IoBufs> + Send,
        _: bool,
    ) -> Result<Vec<Self::PublicKey>, SendError> {
        Ok(match recipients {
            Recipients::All => self.peers.iter().cloned().collect(),
            Recipients::Some(recipients) => unique(recipients),
            Recipients::One(recipient) => vec![recipient],
        })
    }
}

impl<P: PublicKey> Receiver for InertReceiver<P> {
    type Error = Infallible;
    type PublicKey = P;

    async fn recv(&mut self) -> Result<(P, IoBuf), Self::Error> {
        future::pending().await
    }

    fn capacity(&self) -> NonZeroUsize {
        NonZeroUsize::MIN
    }
}

/// Construct an inert point-to-point channel over a static peer set.
pub fn inert_channel<P: PublicKey>(peers: impl AsRef<[P]>) -> (InertSender<P>, InertReceiver<P>) {
    (
        InertSender {
            peers: unique(peers.as_ref().to_vec()).into(),
        },
        InertReceiver {
            _phantom: PhantomData,
        },
    )
}

/// Blocker that accepts every request without blocking anyone.
#[derive(Clone, Debug)]
pub struct NoopBlocker<P> {
    _phantom: PhantomData<P>,
}

impl<P> Default for NoopBlocker<P> {
    fn default() -> Self {
        Self {
            _phantom: PhantomData,
        }
    }
}

impl<P: PublicKey> Blocker for NoopBlocker<P> {
    type PublicKey = P;

    fn block(&mut self, _peer: P) -> Feedback {
        Feedback::Ok
    }

    fn blocked(&mut self) -> BlockedSubscription<P> {
        let (_, receiver) = ring::channel(NZUsize!(1));
        receiver
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_cryptography::{Signer, ed25519::PrivateKey};
    use commonware_math::algebra::Random;
    use commonware_utils::test_rng;

    #[test]
    fn inert_sender_expands_all_recipients() {
        let mut rng = test_rng();
        let peers = vec![
            PrivateKey::random(&mut rng).public_key(),
            PrivateKey::random(&mut rng).public_key(),
            PrivateKey::random(&mut rng).public_key(),
        ];

        // Repeated peers are returned once, in first-occurrence order
        let (mut sender, _) = inert_channel([peers.clone(), peers.clone()].concat());
        let sent = sender.send(Recipients::All, b"hello".to_vec(), false);
        assert_eq!(sent, peers);
        let repeated = vec![peers[1].clone(), peers[0].clone(), peers[1].clone()];
        let sent = sender.send(Recipients::Some(repeated), b"hello".to_vec(), false);
        assert_eq!(sent, vec![peers[1].clone(), peers[0].clone()]);
    }
}
