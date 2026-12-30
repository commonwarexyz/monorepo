use super::super::{Finalized, Input, Report, TestInbox};
use bytes::Bytes;
use commonware_actor::Feedback;
use commonware_broadcast::buffered;
use commonware_codec::Encode as _;
use commonware_consensus::{
    Reporter,
    marshal::Ledger,
    multimmit::{
        config::Protocol,
        marshal::{self, Bridge, Key, MarshalProgress, SchemeVerifier, Update},
        mocks::{Committee, Fixture as _, MlDsa, MockBody, cluster::start_network},
        types::{
            Anchor, CertificateId, ChainProposal, DigestedLeader, Extension, LeaderBlock, Position,
            TipRecord, TransactionBlock, TransactionBlockHeader, ViewMessage, VoteBody,
            genesis_history,
        },
    },
    types::{Height, OutputIndex, Round, View},
};
use commonware_cryptography::{Digested, Digestible as _, Sha256, sha256::Digest};
use commonware_p2p::utils::mocks::inert_channel;
use commonware_parallel::Sequential;
use commonware_resolver::{Consumer as _, Delivery, Fetch, Resolver};
use commonware_runtime::{Clock as _, Supervisor as _, buffer::paged::CacheRef, deterministic};
use commonware_utils::{Acknowledgement as _, NZU16, NZUsize, test_rng, vec::NonEmptyVec};
use std::{collections::BTreeMap, num::NonZeroUsize, sync::Arc, time::Duration};

#[derive(Clone)]
pub(super) struct LiveLedger(marshal::Mailbox<Sha256, MlDsa, MockBody>);

impl LiveLedger {
    pub(super) async fn progress(&self) -> MarshalProgress<Digest> {
        self.0.progress().await.unwrap()
    }

    pub(super) async fn wait_acknowledged(&self, index: OutputIndex) {
        let mut progress = self.progress().await;
        while progress.acknowledged < index {
            progress = self.0.subscribe_progress(progress).await.unwrap();
        }
        assert_eq!(progress.acknowledged, index);
    }

    // Marshal persists a floor separately from the application acknowledgement.
    pub(super) async fn wait_floor(
        &self,
        context: &deterministic::Context,
        tip: OutputIndex,
    ) -> CertificateId<Digest> {
        loop {
            if let Some((index, floor)) = self.0.floor_at(tip).await.unwrap()
                && index == tip
            {
                return floor.anchor().id::<Sha256>();
            }
            context.sleep(Duration::from_millis(1)).await;
        }
    }

    pub(super) async fn wait_pruned(&self, id: CertificateId<Digest>) {
        let mut progress = self.progress().await;
        while progress.floor != Some(id) {
            progress = self.0.subscribe_progress(progress).await.unwrap();
        }
    }
}

impl Ledger for LiveLedger {
    type Block = Input;
    type Error = marshal::Error;

    async fn prune(&self, below: OutputIndex) -> Result<(), Self::Error> {
        self.0.prune(below).await
    }

    fn ack_window(&self) -> NonZeroUsize {
        self.0.ack_window()
    }
}

#[derive(Clone)]
struct Application(TestInbox);

impl Reporter for Application {
    type Activity = Update<TransactionBlock<Sha256, MockBody>>;

    fn report(&mut self, update: Self::Activity) -> Feedback {
        match update {
            Update::Block {
                index,
                block,
                acknowledgement,
            } => {
                let input = Input {
                    height: Height::new(index.get()),
                    amount: block.body().0,
                };
                let digest = input.digest();
                self.0.report(Report::Finalized(Finalized {
                    index,
                    block: Digested::precomputed(input, digest),
                    acknowledgement,
                }))
            }
            Update::Boundary {
                acknowledgement, ..
            } => {
                acknowledgement.acknowledge();
                Feedback::Ok
            }
        }
    }
}

/// Answers the native marshal's proof and history requests with the fixture's signed views.
#[derive(Clone)]
struct Proofs {
    bridge: Bridge<Sha256, MlDsa, MockBody>,
    entries: Arc<BTreeMap<Key<Digest>, Bytes>>,
}

impl Resolver for Proofs {
    type Key = Key<Digest>;
    type Subscriber = ();

    fn fetch<F: Into<Fetch<Self::Key>> + Send>(&mut self, fetch: F) -> Feedback {
        let Fetch { key, span, .. } = fetch.into();
        if let Some(value) = self.entries.get(&key) {
            drop(self.bridge.deliver(
                Delivery {
                    key,
                    subscribers: NonEmptyVec::new(((), span)),
                },
                value.clone(),
            ));
        }
        Feedback::Ok
    }

    fn fetch_all<F: Into<Fetch<Self::Key>> + Send>(
        &mut self,
        keys: impl IntoIterator<Item = F>,
    ) -> Feedback {
        for key in keys {
            self.fetch(key);
        }
        Feedback::Ok
    }

    fn retain(&mut self, _: impl Fn(&Self::Key, &()) -> bool + Send + 'static) -> Feedback {
        Feedback::Ok
    }
}

pub(super) async fn start(
    context: &deterministic::Context,
    next: &Committee<MlDsa>,
    active: &Protocol<Digest>,
    witness: &Bytes,
    inbox: TestInbox,
) -> LiveLedger {
    let context = context.child("live_marshal");
    let genesis = active.genesis();
    let codec = active.codec_config();
    let tips = genesis.tips();
    let opening = TipRecord::at_tips(genesis_history::<Sha256>(genesis), tips.to_vec()).unwrap();
    let opening_history = opening.commitment::<Sha256>();
    let next_record = TipRecord::at_tips(opening_history, tips.to_vec()).unwrap();
    let next_history = next_record.commitment::<Sha256>();
    let tip = tips[0];
    let body = MockBody(5);
    let header = TransactionBlockHeader::new(
        genesis.epoch(),
        tip.chain(),
        tip.height().next(),
        tip.digest(),
        body.digest(),
    )
    .unwrap();
    let block = TransactionBlock::<Sha256, _>::new(header, body).unwrap();
    let (signers, verifier) = MlDsa::committee(
        &mut commonware_utils::TestRng::new(active.genesis().epoch().get()),
        active.parameters(),
        &next.network_keys,
    );
    let leader = |view, parent, history, payloads: &[Digest]| {
        let proposals = tips
            .iter()
            .enumerate()
            .map(|(i, &tip)| {
                ChainProposal::new(
                    tip.chain(),
                    Anchor::Tip(tip),
                    if i == 0 { payloads.to_vec() } else { vec![] },
                    codec.pipeline_depth(),
                )
                .unwrap()
            })
            .collect();
        LeaderBlock::with_predecessor(
            Round::new(genesis.epoch(), View::new(view)),
            parent,
            active.predecessor(),
            history,
            proposals,
            codec,
        )
        .unwrap()
    };
    let vote = |leader: &LeaderBlock<MlDsa, Digest>, position| {
        let mut positions = vec![Position::new(0); codec.chains()];
        positions[0] = Position::new(position);
        VoteBody::for_leader(
            DigestedLeader::new::<Sha256>(leader),
            positions,
            vec![Extension::empty(); codec.chains()],
            codec,
        )
        .unwrap()
    };
    let certify = |leader, votes: &[_]| {
        verifier
            .assemble_lqc::<_, Sha256, _>(&mut test_rng(), leader, votes, &Sequential)
            .unwrap()
    };
    let opening_leader = leader(1, genesis.vqc(), opening_history, &[]);
    let opening_vote = vote(&opening_leader, 0);
    let opening_votes: Vec<_> = signers
        .iter()
        .take(codec.view_quorum())
        .map(|signer| signer.sign_vote(opening_vote.clone()).unwrap())
        .collect();
    let first = certify(opening_leader.clone(), &opening_votes);
    assert_eq!(&first.encode(), witness);
    let messages: Vec<_> = opening_votes.into_iter().map(ViewMessage::Vote).collect();
    let parent = verifier
        .assemble_vqc::<_, Sha256, _>(&mut test_rng(), opening_leader, &messages, &Sequential)
        .unwrap();

    let second_leader = leader(
        2,
        parent.id::<Sha256>(),
        next_history,
        &[block.body().digest()],
    );
    let second_vote = vote(&second_leader, 1);
    let votes: Vec<_> = signers
        .iter()
        .take(codec.view_quorum())
        .map(|signer| signer.sign_vote(second_vote.clone()).unwrap())
        .collect();
    let second = certify(second_leader, &votes);
    let ids = [first.id::<Sha256>(), second.id::<Sha256>()];
    let entries = Arc::new(BTreeMap::from([
        (Key::Lqc { id: ids[0] }, first.encode()),
        (Key::Lqc { id: ids[1] }, second.encode()),
        // A records response uses tag zero followed by the records, newest first.
        (
            Key::Records {
                before: next_history,
            },
            (0u8, vec![next_record]).encode(),
        ),
    ]));

    // Bodies are staged locally. The broadcast buffer has no peers supplying data.
    let oracle = start_network(&context, next.identities.clone(), 4096).await;
    let local = next.identities[0].clone();
    let (broadcast, buffer) = buffered::Engine::new(
        context.child("broadcast"),
        buffered::Config {
            name: local.clone(),
            mailbox_size: NZUsize!(16),
            deque_size: 16,
            priority: false,
            codec_config: (),
            peer_provider: oracle.manager(),
            blocker: oracle.control(local),
            strategy: Sequential,
        },
    );
    let _broadcast = broadcast.start(inert_channel(&next.identities));
    let mut limits = marshal::Limits::for_block_bytes(NZUsize!(4096));
    limits.max_pending_acks = NZUsize!(16);
    limits.write_buffer = NZUsize!(4096);
    limits.replay_buffer = NZUsize!(4096);
    let config = marshal::Config::new(
        active,
        "rotation_live".into(),
        CacheRef::new(NZU16!(1024), NZUsize!(8)),
        (),
    )
    .with_limits(limits);
    let (service, bridge) =
        marshal::open::<_, Sha256, MlDsa, MockBody, _>(context.child("service"), config, buffer)
            .await
            .unwrap();
    let (mailbox, _task) = service.start(
        Proofs { bridge, entries },
        SchemeVerifier::new(context.child("verifier"), verifier, Sequential),
        Application(inbox),
    );
    let ledger = LiveLedger(mailbox);
    assert_eq!(
        ledger.progress().await.acknowledged.get(),
        active.start_index()
    );
    ledger.0.put_block(block).await.unwrap();
    for id in ids {
        ledger.0.fetch_certificate(id).await.unwrap();
    }
    ledger
}
