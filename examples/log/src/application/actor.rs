use super::{
    Config, Scheme,
    ingress::{Mailbox, Message},
    reporter::Reporter,
};
use commonware_actor::mailbox::{self, Receiver};
use commonware_cryptography::Hasher;
use commonware_formatting::hex;
use commonware_runtime::{ContextCell, Handle, Metrics, Spawner, spawn_cell};
use rand_core::Rng;
use tracing::info;

/// Application actor.
pub struct Application<R: Rng + Spawner + Metrics, H: Hasher> {
    context: ContextCell<R>,
    mailbox: Receiver<Message<H::Digest>>,
}

impl<R: Rng + Spawner + Metrics, H: Hasher> Application<R, H> {
    /// Create a new application actor.
    pub fn new(
        context: R,
        config: Config,
    ) -> (Self, Scheme, Reporter<H::Digest>, Mailbox<H::Digest>) {
        let (sender, receiver) = mailbox::new(context.child("mailbox"), config.mailbox_size);
        let mailbox = Mailbox::new(sender);
        let reporter = Reporter::new();
        (
            Self {
                context: ContextCell::new(context),
                mailbox: receiver,
            },
            config.scheme,
            reporter,
            mailbox,
        )
    }

    /// Run the application actor.
    pub fn start(mut self) -> Handle<()> {
        spawn_cell!(self.context, self.run())
    }

    async fn run(mut self) {
        while let Some(message) = self.mailbox.recv().await {
            match message {
                Message::Propose { response } => {
                    if response.is_closed() {
                        continue;
                    }

                    // Generate a random message (secret to us)
                    let mut msg = vec![0; 16];
                    self.context.fill_bytes(&mut msg);

                    // Hash the message
                    let digest = H::hash(&[&msg]);
                    info!(msg = hex(&msg), payload = ?digest, "proposed");

                    // Send digest to consensus
                    let _ = response.send(digest);
                }
                Message::Verify { response } => {
                    // Digests are already verified by consensus, so we don't need to check they are valid.
                    //
                    // If we linked payloads to their parent, we would verify
                    // the parent included in the payload matches the provided context.
                    let _ = response.send(true);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_cryptography::sha256::{Digest, Sha256};
    use commonware_runtime::{Runner as _, Supervisor as _, deterministic};
    use commonware_utils::{NZUsize, channel::oneshot};

    #[test]
    fn abandoned_proposal_does_not_consume_randomness() {
        fn first_live_proposal(abandon: bool) -> Digest {
            deterministic::Runner::seeded(11).start(|context| async move {
                // Queue both requests before polling the application.
                let (sender, mailbox) = mailbox::new(context.child("mailbox"), NZUsize!(2));
                let propose = || {
                    let (response, receiver) = oneshot::channel();
                    assert!(sender.enqueue(Message::Propose { response }).accepted());
                    receiver
                };
                if abandon {
                    drop(propose());
                }
                let live = propose();
                drop(sender);

                // A canceled request must leave the first draw for the live proposal.
                let application = Application::<_, Sha256> {
                    context: ContextCell::new(context),
                    mailbox,
                };
                application.run().await;
                live.await.unwrap()
            })
        }

        assert_eq!(first_live_proposal(true), first_live_proposal(false));
    }
}
