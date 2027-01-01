//! Mock implementations for testing.

use crate::{BlockedSubscription, Blocker, CheckedSender, LimitedSender, Receiver, Recipients};
use commonware_actor::{Feedback, Unreliable};
use commonware_runtime::{
    IoBuf, IoBufs, Metrics as RuntimeMetrics, Name, Supervisor,
    telemetry::metrics::{Metric, Registered},
};
use commonware_utils::{Array, NZUsize, channel::ring};
use core::future;
use std::{
    convert::Infallible, marker::PhantomData, num::NonZeroUsize, sync::Arc, time::SystemTime,
};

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
/// Broadcasts use a static peer set.
#[derive(Clone, Debug)]
pub struct InertSender<N> {
    peers: Arc<[N]>,
}

impl<N> Default for InertSender<N> {
    fn default() -> Self {
        Self {
            peers: Arc::from([]),
        }
    }
}

/// Checked sender returned by [`InertSender`].
#[derive(Debug)]
pub struct InertCheckedSender<N> {
    recipients: Vec<N>,
}

/// Receiver that never yields a message.
#[derive(Debug)]
pub struct InertReceiver<N> {
    _phantom: PhantomData<N>,
}

impl<N> Default for InertReceiver<N> {
    fn default() -> Self {
        Self {
            _phantom: PhantomData,
        }
    }
}

impl<N: Array> LimitedSender for InertSender<N> {
    type Name = N;
    type Checked<'a>
        = InertCheckedSender<N>
    where
        Self: 'a;

    fn check(
        &mut self,
        recipients: Recipients<Self::Name>,
    ) -> Result<Self::Checked<'_>, SystemTime> {
        Ok(InertCheckedSender {
            recipients: match recipients {
                Recipients::All | Recipients::AllBut(_) => self
                    .peers
                    .iter()
                    .filter(|peer| recipients.contains(peer))
                    .cloned()
                    .collect(),
                Recipients::Some(recipients) => recipients,
                Recipients::One(recipient) => vec![recipient],
            },
        })
    }
}

impl<N: Array> CheckedSender for InertCheckedSender<N> {
    type Name = N;

    fn recipients(&self) -> Vec<Self::Name> {
        self.recipients.clone()
    }

    fn send(self, _: impl Into<IoBufs> + Send, _: bool) -> Unreliable<Feedback> {
        Unreliable::new(Feedback::Ok)
    }
}

impl<N: Array> Receiver for InertReceiver<N> {
    type Error = Infallible;
    type Name = N;

    async fn recv(&mut self) -> Result<(N, IoBuf), Self::Error> {
        future::pending().await
    }

    fn capacity(&self) -> NonZeroUsize {
        NonZeroUsize::MIN
    }
}

/// Construct an inert point-to-point channel over a static peer set.
pub fn inert_channel<N: Array>(peers: impl AsRef<[N]>) -> (InertSender<N>, InertReceiver<N>) {
    (
        InertSender {
            peers: Arc::from(peers.as_ref()),
        },
        InertReceiver {
            _phantom: PhantomData,
        },
    )
}

/// Blocker that accepts every request without blocking anyone.
#[derive(Clone, Debug)]
pub struct NoopBlocker<N> {
    _phantom: PhantomData<N>,
}

impl<N> Default for NoopBlocker<N> {
    fn default() -> Self {
        Self {
            _phantom: PhantomData,
        }
    }
}

impl<N: Array> Blocker for NoopBlocker<N> {
    type Name = N;

    fn block(&mut self, _peer: N) -> Feedback {
        Feedback::Ok
    }

    fn blocked(&mut self) -> BlockedSubscription<N> {
        let (_, receiver) = ring::channel(NZUsize!(1));
        receiver
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Sender;
    use commonware_cryptography::{Signer, ed25519::PrivateKey};
    use commonware_math::algebra::Random;
    use commonware_utils::test_rng;

    #[derive(Clone)]
    struct RejectingSender<N: Array> {
        peer: N,
    }

    impl<N: Array> LimitedSender for RejectingSender<N> {
        type Name = N;
        type Checked<'a>
            = Self
        where
            Self: 'a;

        fn check(
            &mut self,
            _recipients: Recipients<Self::Name>,
        ) -> Result<Self::Checked<'_>, SystemTime> {
            Ok(self.clone())
        }
    }

    impl<N: Array> CheckedSender for RejectingSender<N> {
        type Name = N;

        fn recipients(&self) -> Vec<Self::Name> {
            vec![self.peer.clone()]
        }

        fn send(self, _message: impl Into<IoBufs> + Send, _priority: bool) -> Unreliable<Feedback> {
            Unreliable::Rejected
        }
    }

    #[test]
    fn inert_sender_expands_all_recipients() {
        let mut rng = test_rng();
        let peers = vec![
            PrivateKey::random(&mut rng).public_key(),
            PrivateKey::random(&mut rng).public_key(),
            PrivateKey::random(&mut rng).public_key(),
        ];

        let (mut sender, _) = inert_channel(peers.as_slice());
        let sent = sender.send(Recipients::All, b"hello".to_vec(), false);
        assert_eq!(sent, peers);
    }

    #[test]
    fn sender_returns_no_recipients_when_checked_send_rejects() {
        let mut rng = test_rng();
        let peer = PrivateKey::random(&mut rng).public_key();
        let mut sender = RejectingSender { peer: peer.clone() };

        let sent = Sender::send(&mut sender, Recipients::One(peer), b"hello".to_vec(), false);

        assert!(sent.is_empty());
    }
}
