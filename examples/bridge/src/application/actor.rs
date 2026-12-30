use super::{
    Config,
    ingress::{Mailbox, Message},
};
use crate::{
    CertificateVerifier, Scheme,
    types::{
        block::BlockFormat,
        inbound::{self, Inbound},
        outbound::Outbound,
    },
};
use commonware_actor::mailbox::{self, Receiver as ActorReceiver};
use commonware_codec::{DecodeExt, Encode};
use commonware_consensus::{Viewable, simplex::types::Activity};
use commonware_cryptography::{
    Hasher,
    bls12381::primitives::variant::{MinSig, Variant},
};
use commonware_macros::select;
use commonware_parallel::Sequential;
use commonware_runtime::{Clock, Metrics, Spawner};
use commonware_stream::{Receiver, Sender};
use commonware_utils::futures::Pool;
use rand::RngExt as _;
use rand_core::CryptoRng;
use std::time::Duration;
use tracing::{debug, info};

/// Application actor.
pub struct Application<E: CryptoRng + Spawner + Metrics, H: Hasher, S: Sender, R: Receiver> {
    context: E,
    indexer: (S, R),
    this_network: <MinSig as Variant>::Public,
    other_network: CertificateVerifier,
    mailbox: ActorReceiver<Message<H::Digest>>,
}

impl<E: CryptoRng + Spawner + Metrics, H: Hasher, S: Sender, R: Receiver> Application<E, H, S, R> {
    /// Create a new application actor.
    pub fn new(context: E, config: Config<S, R>) -> (Self, Scheme, Mailbox<H::Digest>) {
        let (sender, mailbox) = mailbox::new(context.child("mailbox"), config.mailbox_size);
        let this_network = *config.this_network.identity();
        (
            Self {
                context,
                indexer: config.indexer,
                this_network,
                other_network: config.other_network,
                mailbox,
            },
            config.this_network,
            Mailbox::new(sender),
        )
    }

    /// Run the application actor.
    pub async fn run(mut self)
    where
        E: Clock,
    {
        let (mut indexer_sender, mut indexer_receiver) = self.indexer;
        let mut retries = Pool::default();
        let mut retried = false;
        loop {
            // Let a due lookup run under continuous traffic. After a retry,
            // give a queued request the next turn on the ordered connection.
            let message = if retried && let Ok(message) = self.mailbox.try_recv() {
                retried = false;
                message
            } else {
                select! {
                    retry = retries.next_completed() => {
                        retried = true;
                        let Some(message) = retry else { continue };
                        message
                    },
                    message = self.mailbox.recv() => {
                        retried = false;
                        let Some(message) = message else { break };
                        message
                    },
                }
            };
            match message {
                Message::Propose { round, response } => {
                    // Consensus dropped the receiver, so nothing uses this proposal.
                    if response.is_closed() {
                        continue;
                    }

                    // Either propose a random message (prefix=0) or include a consensus certificate (prefix=1)
                    let block = match self.context.random_bool(0.5) {
                        true => {
                            // Generate a random message
                            BlockFormat::<H::Digest>::Random(self.context.random())
                        }
                        false => {
                            // Fetch a certificate from the indexer for the other network
                            let msg =
                                Inbound::GetFinalization::<H::Digest>(inbound::GetFinalization {
                                    network: *self.other_network.identity(),
                                })
                                .encode();
                            indexer_sender
                                .send(msg)
                                .await
                                .expect("failed to send finalization to indexer");
                            let result = indexer_receiver
                                .recv()
                                .await
                                .expect("failed to receive from indexer");
                            let msg = Outbound::<H::Digest>::decode(result)
                                .expect("failed to decode result");
                            let finalization = match msg {
                                Outbound::Success(_) => {
                                    debug!("no finalization found");
                                    continue;
                                }
                                Outbound::Finalization(f) => f,
                                _ => panic!("unexpected response"),
                            };

                            // Drain the ordered reply before abandoning this exchange.
                            if response.is_closed() {
                                continue;
                            }

                            // Verify certificate
                            assert!(
                                finalization.verify(
                                    &mut self.context,
                                    &self.other_network,
                                    &Sequential
                                ),
                                "indexer is corrupt"
                            );

                            // Use certificate as message
                            BlockFormat::Bridge(finalization)
                        }
                    };

                    // Hash the message
                    let digest = H::hash(&[&block.encode()]);
                    info!(?block, payload = ?digest, "proposed");

                    // Publish to indexer
                    let msg = Inbound::PutBlock::<H::Digest>(inbound::PutBlock {
                        network: self.this_network,
                        block,
                    })
                    .encode();
                    indexer_sender
                        .send(msg)
                        .await
                        .expect("failed to send block to indexer");
                    let result = indexer_receiver
                        .recv()
                        .await
                        .expect("failed to receive from indexer");
                    let msg =
                        Outbound::<H::Digest>::decode(result).expect("failed to decode result");
                    let Outbound::Success(success) = msg else {
                        panic!("unexpected response");
                    };
                    debug!(?round, success, "block published");
                    if !success {
                        continue;
                    }

                    // Send digest to consensus once we confirm indexer has underlying data
                    let _ = response.send(digest);
                }
                Message::Verify {
                    payload,
                    mut response,
                } => {
                    // Consensus dropped the receiver, so nothing uses this verdict.
                    if response.is_closed() {
                        continue;
                    }

                    // Fetch payload from indexer
                    let msg = Inbound::GetBlock(inbound::GetBlock {
                        network: self.this_network,
                        digest: payload,
                    })
                    .encode();
                    indexer_sender
                        .send(msg)
                        .await
                        .expect("failed to send block to indexer");
                    let result = indexer_receiver
                        .recv()
                        .await
                        .expect("failed to receive from indexer");
                    let msg =
                        Outbound::<H::Digest>::decode(result).expect("failed to decode result");
                    if response.is_closed() {
                        continue;
                    }
                    let block = match msg {
                        Outbound::Block(b) => b,
                        Outbound::Success(false) => {
                            // The upload can follow this lookup. Keep serving other
                            // requests while the original verification waits.
                            let delay = self.context.sleep(Duration::from_millis(100));
                            retries.push(async move {
                                select! {
                                    _ = response.closed() => None,
                                    _ = delay => Some(Message::Verify { payload, response }),
                                }
                            });
                            continue;
                        }
                        _ => panic!("unexpected response"),
                    };

                    match block {
                        BlockFormat::Random(_) => {
                            let _ = response.send(true);
                        }
                        BlockFormat::Bridge(finalization) => {
                            let result = finalization.verify(
                                &mut self.context,
                                &self.other_network,
                                &Sequential,
                            );
                            let _ = response.send(result);
                        }
                    }
                }
                Message::Report { activity } => {
                    let view = activity.view();
                    match activity {
                        Activity::Notarization(notarization) => {
                            info!(%view, payload = ?notarization.proposal.payload, signature = ?notarization.certificate, "notarized");
                        }
                        Activity::Finalization(finalization) => {
                            info!(%view, payload = ?finalization.proposal.payload, signature = ?finalization.certificate, "finalized");

                            // Post finalization
                            let msg =
                                Inbound::PutFinalization::<H::Digest>(inbound::PutFinalization {
                                    network: self.this_network,
                                    finalization,
                                })
                                .encode();
                            indexer_sender
                                .send(msg)
                                .await
                                .expect("failed to send finalization to indexer");
                            let result = indexer_receiver
                                .recv()
                                .await
                                .expect("failed to receive from indexer");
                            let message = Outbound::<H::Digest>::decode(result)
                                .expect("failed to decode result");
                            let Outbound::Success(success) = message else {
                                panic!("unexpected response");
                            };
                            debug!(%view, success, "finalization posted");
                        }
                        Activity::Nullification(nullification) => {
                            info!(%view, signature = ?nullification.certificate, "nullified");
                        }
                        _ => {}
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_consensus::{
        simplex::{
            scheme::bls12381_threshold::standard,
            types::{Finalization, Finalize, Proposal},
        },
        types::{Epoch, Round, View},
    };
    use commonware_cryptography::sha256::{Digest, Sha256};
    use commonware_runtime::{IoBufs, Runner, Supervisor as _, deterministic};
    use commonware_utils::{
        NZUsize,
        channel::{mpsc, oneshot},
        iter::NonEmpty,
    };
    use std::convert::Infallible;

    struct Requests(mpsc::UnboundedSender<Inbound<Digest>>);
    struct Replies(mpsc::UnboundedReceiver<Outbound<Digest>>);

    impl Sender for Requests {
        type Error = Infallible;

        async fn send(&mut self, message: impl Into<IoBufs> + Send) -> Result<(), Self::Error> {
            assert!(
                self.0
                    .send(Inbound::decode(message.into()).unwrap())
                    .is_ok()
            );
            Ok(())
        }
    }

    impl Receiver for Replies {
        type Error = Infallible;

        async fn recv(&mut self) -> Result<IoBufs, Self::Error> {
            Ok(self.0.recv().await.unwrap().encode().into())
        }
    }

    /// A late upload must reach the original verification on the same indexer connection.
    #[test]
    fn missing_block_can_arrive_after_verification_starts() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|mut context| async move {
            // One in-memory indexer serves the same request before and after upload.
            let mut indexer = Indexer::start(&mut context);
            let block = BlockFormat::<Digest>::Random(42);
            let payload = Sha256::hash(&[&block.encode()]);
            let (response, mut verdict) = oneshot::channel();
            assert!(
                indexer
                    .mailbox
                    .enqueue(Message::Verify { payload, response })
                    .accepted()
            );
            assert!(matches!(indexer.next().await, Inbound::GetBlock(q) if q.digest == payload));
            indexer.answer(Outbound::Success(false));
            context.sleep(Duration::from_millis(1)).await;
            assert_eq!(verdict.try_recv(), Err(oneshot::error::TryRecvError::Empty));

            // No second verification is dispatched.
            assert!(matches!(indexer.next().await, Inbound::GetBlock(q) if q.digest == payload));
            indexer.answer(Outbound::Block(block));
            assert!(verdict.await.unwrap());
        });
    }

    /// New arrivals cannot starve a verification after its block becomes available.
    #[test]
    fn a_busy_mailbox_allows_a_due_retry() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|mut context| async move {
            // Start a retry, then keep one fresh request queued at each reply.
            let mut indexer = Indexer::start(&mut context);
            let block = BlockFormat::<Digest>::Random(42);
            let payload = Sha256::hash(&[&block.encode()]);
            let (response, verdict) = oneshot::channel();
            assert!(
                indexer
                    .mailbox
                    .enqueue(Message::Verify { payload, response })
                    .accepted()
            );
            assert!(matches!(indexer.next().await, Inbound::GetBlock(q) if q.digest == payload));
            indexer.answer(Outbound::Success(false));
            context.sleep(Duration::from_millis(1)).await;

            // Hold the connection until the first retry is due.
            let fresh = BlockFormat::<Digest>::Random(7);
            let other = Sha256::hash(&[&fresh.encode()]);
            let send = |indexer: &mut Indexer| {
                let (response, verdict) = oneshot::channel();
                assert!(
                    indexer
                        .mailbox
                        .enqueue(Message::Verify {
                            payload: other,
                            response
                        })
                        .accepted()
                );
                verdict
            };
            let first = send(&mut indexer);
            assert!(matches!(indexer.next().await, Inbound::GetBlock(q) if q.digest == other));
            context.sleep(Duration::from_millis(200)).await;
            let _second = send(&mut indexer);
            indexer.answer(Outbound::Block(fresh));
            assert!(first.await.unwrap());
            assert!(matches!(indexer.next().await, Inbound::GetBlock(q) if q.digest == payload));
            indexer.answer(Outbound::Block(block));
            assert!(verdict.await.unwrap());
        });
    }

    /// Canceling a proposal lets the next lookup use the connection after the outstanding reply.
    #[test]
    fn canceled_proposal_drains_the_reply_without_uploading() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|mut context| async move {
            // Cancel during the first proposal that asks for a certificate.
            let mut indexer = Indexer::start(&mut context);
            let round = Round::new(Epoch::zero(), View::new(1));
            loop {
                let (response, request) = oneshot::channel();
                assert!(
                    indexer
                        .mailbox
                        .enqueue(Message::Propose { round, response })
                        .accepted()
                );
                match indexer.next().await {
                    Inbound::GetFinalization(_) => {
                        drop(request);
                        break;
                    }
                    Inbound::PutBlock(_) => {
                        indexer.answer(Outbound::Success(true));
                        request.await.unwrap();
                    }
                    _ => unreachable!(),
                }
            }

            // The next exchange belongs to the live verification.
            let (response, verdict) = oneshot::channel();
            let block = BlockFormat::<Digest>::Random(7);
            let payload = Sha256::hash(&[&block.encode()]);
            assert!(
                indexer
                    .mailbox
                    .enqueue(Message::Verify { payload, response })
                    .accepted()
            );
            let proposal = Proposal::new(round, View::zero(), payload);
            let votes = indexer
                .schemes
                .iter()
                .map(|s| Finalize::sign(s, proposal.clone()).unwrap());
            let proof = Finalization::from_owned_finalizes(
                &indexer.schemes[0],
                NonEmpty::try_new(votes).unwrap(),
                &Sequential,
            )
            .unwrap();
            indexer.answer(Outbound::Finalization(proof));
            assert!(matches!(indexer.next().await, Inbound::GetBlock(q) if q.digest == payload));
            indexer.answer(Outbound::Block(block));
            assert!(verdict.await.unwrap());
        });
    }

    struct Indexer {
        mailbox: mailbox::Sender<Message<Digest>>,
        requests: mpsc::UnboundedReceiver<Inbound<Digest>>,
        replies: mpsc::UnboundedSender<Outbound<Digest>>,
        schemes: Vec<Scheme>,
    }

    impl Indexer {
        fn start(context: &mut deterministic::Context) -> Self {
            // Bind the mock connection to the network that signs the returned finalization.
            let namespace = b"bridge";
            let schemes = standard::fixture::<MinSig, _>(context, namespace, 4).schemes;
            let key = *schemes[0].identity();
            let (sender, requests) = mpsc::unbounded_channel();
            let (replies, receiver) = mpsc::unbounded_channel();
            let (mailbox, inbound) = mailbox::new(context.child("mailbox"), NZUsize!(4));
            let app = Application::<_, Sha256, _, _> {
                context: context.child("application"),
                indexer: (Requests(sender), Replies(receiver)),
                this_network: key,
                other_network: CertificateVerifier::new(namespace, key),
                mailbox: inbound,
            };
            context.child("actor").spawn(move |_| app.run());
            Self {
                mailbox,
                requests,
                replies,
                schemes,
            }
        }

        async fn next(&mut self) -> Inbound<Digest> {
            self.requests.recv().await.unwrap()
        }

        fn answer(&self, response: Outbound<Digest>) {
            assert!(self.replies.send(response).is_ok());
        }
    }
}
