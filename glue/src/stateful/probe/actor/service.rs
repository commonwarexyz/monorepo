use crate::stateful::probe::{mailbox::Message, wire};
use commonware_actor::mailbox::Receiver as ActorReceiver;
use commonware_codec::{Encode, ReadExt as _};
use commonware_consensus::simplex::{
    marshal::{
        Identifier,
        core::{Mailbox as MarshalMailbox, Variant},
    },
    scheme::CertificateVerifier,
    types::Finalization,
};
use commonware_macros::select_loop;
use commonware_p2p::{Blocker, Receiver, Recipients, Sender};
use commonware_runtime::{Clock, ContextCell, Metrics, Spawner};
use commonware_utils::{Array, channel::fallible::OneshotExt};
use futures::future::{self, Either};
use rand_core::CryptoRng;
use tracing::debug;

/// The service phase of [`Probe`](super::Probe).
///
/// Answers each peer `Request` with the attached marshal's latest finalization, if any, and never
/// issues requests. See the [module documentation](crate::stateful::probe#lifecycle) for when it
/// starts.
pub(super) struct Service<E, S, V, N, B>
where
    E: Spawner + CryptoRng + Clock + Metrics,
    S: CertificateVerifier<V::Commitment>,
    V: Variant,
    N: Array,
    B: Blocker<Name = N>,
{
    pub(super) context: ContextCell<E>,
    pub(super) mailbox: ActorReceiver<Message<S, V, N>>,
    pub(super) marshal: MarshalMailbox<S, V, N>,
    pub(super) blocker: B,
    pub(super) floor: Option<Finalization<S, V::Commitment>>,
}

impl<E, S, V, N, B> Service<E, S, V, N, B>
where
    E: Spawner + CryptoRng + Clock + Metrics,
    S: CertificateVerifier<V::Commitment>,
    V: Variant,
    N: Array,
    B: Blocker<Name = N>,
{
    /// Runs the service loop until the actor stops or the network receiver closes.
    pub(super) async fn run(
        mut self,
        sender: &mut impl Sender<Name = N>,
        receiver: &mut impl Receiver<Name = N>,
    ) {
        let mut mailbox_drained = false;
        select_loop! {
            self.context,
            on_start => {
                let mailbox_message = if mailbox_drained {
                    Either::Left(future::pending())
                } else {
                    Either::Right(self.mailbox.recv())
                };
            },
            on_stopped => {
                debug!("shutdown signal received");
            },
            Some(message) = mailbox_message else {
                mailbox_drained = true;
                continue;
            } => match message {
                // Serve the selected floor, if any. Without one, dropping `response` closes the
                // subscription.
                Message::Subscribe { response } => {
                    if let Some(ref floor) = self.floor {
                        response.send_lossy(floor.clone());
                    }
                }
                Message::Attach { .. } => {}
            },
            Ok((peer, mut message)) = receiver.recv() else {
                debug!("network receiver closed, shutting down");
                return;
            } => {
                let tag = match wire::Tag::read(&mut message) {
                    Ok(tag) => tag,
                    Err(err) => {
                        commonware_p2p::block!(self.blocker, peer, ?err, "tag decode failed");
                        continue;
                    }
                };
                if tag != wire::Tag::Request {
                    continue;
                }
                let Some((height, _)) = self.marshal.get_info(Identifier::Latest).await else {
                    continue;
                };
                let Some(finalization) = self.marshal.get_finalization(height).await else {
                    continue;
                };
                sender.send(
                    Recipients::One(peer),
                    wire::Message::<S, V>::Response(finalization).encode(),
                    false,
                );
            },
        }
    }
}
