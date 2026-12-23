use super::{QUOTA, connect, digest, network, runner};
use commonware_consensus::{
    aggregation::{
        History,
        driver::{Archive, Driver, Reader},
        scheme::{Scheme, fn_dsa, ml_dsa},
        types::Certificate,
    },
    types::{Epoch, Height},
};
use commonware_cryptography::{certificate::mocks::Fixture, ed25519::PublicKey, sha256::Digest};
use commonware_cryptography_fn_dsa::FnDsa512;
use commonware_cryptography_ml_dsa::MlDsa65;
use commonware_macros::select;
use commonware_parallel::Sequential;
use commonware_runtime::{
    Runner as _, Supervisor as _,
    deterministic::{Context, Runner},
};
use commonware_storage::metadata::{self, Metadata};
use commonware_utils::{NZDuration, NZUsize, sequence::U64, sync::RwLock};
use futures::{future::join_all, stream};
use std::{collections::BTreeMap, future::ready, pin::pin, sync::Arc, time::Duration};

const NAMESPACE: &[u8] = b"_COMMONWARE_CONSENSUS_AGGREGATION_ROTATION_TEST";

struct Store<S: Scheme<Digest>> {
    metadata: Metadata<Context, U64, Certificate<S, Digest>>,
    reader: StoreReader<S>,
}

#[derive(Clone)]
struct StoreReader<S: Scheme<Digest>> {
    proofs: Arc<RwLock<BTreeMap<U64, Certificate<S, Digest>>>>,
}

impl<S: Scheme<Digest>> Reader<S, Digest> for StoreReader<S> {
    type Error = metadata::Error;

    async fn get(&self, height: Height) -> Result<Option<Certificate<S, Digest>>, Self::Error> {
        Ok(self.proofs.read().get(&U64::from(height)).cloned())
    }
}

impl<S: Scheme<Digest>> Archive<S, Digest> for Store<S> {
    type Error = metadata::Error;
    type Reader = StoreReader<S>;

    fn reader(&self) -> Self::Reader {
        self.reader.clone()
    }

    async fn commit(mut self, proofs: Vec<Certificate<S, Digest>>) -> Result<Self, Self::Error> {
        for proof in &proofs {
            assert!(
                self.metadata
                    .put(proof.item.height.into(), proof.clone())
                    .is_none()
            );
        }
        self.metadata = self.metadata.sync().await?;
        self.reader.proofs.write().extend(
            proofs
                .into_iter()
                .map(|proof| (U64::from(proof.item.height), proof)),
        );
        Ok(self)
    }
}

async fn open<S: Scheme<Digest>>(
    context: &Context,
    epoch: Epoch,
    node: usize,
    verifier: &S,
) -> Store<S> {
    let metadata = Metadata::<_, U64, Certificate<S, Digest>>::init(
        context
            .child("archive")
            .with_attribute("epoch", epoch)
            .with_attribute("node", node),
        metadata::Config {
            partition: format!("rotation-{epoch}-{node}"),
            codec_config: verifier.certificate_codec_config(),
        },
    )
    .await
    .unwrap();
    let proofs = metadata
        .keys()
        .map(|key| (key.clone(), metadata.get(key).unwrap().clone()))
        .collect();
    Store {
        metadata,
        reader: StoreReader {
            proofs: Arc::new(RwLock::new(proofs)),
        },
    }
}

async fn collect<S: Scheme<Digest, Name = PublicKey>>(
    context: &Context,
    epoch: Epoch,
    first: Height,
    committee: &Fixture<S>,
    release: impl Future<Output = ()>,
) {
    let context = context.child("epoch").with_attribute("number", epoch);
    let peers = &committee.participants[..3];
    let oracle = network(&context, peers).await;
    let mut nodes = Vec::new();
    for (index, peer) in peers.iter().enumerate() {
        let control = oracle.control(peer.clone());
        let mut driver = Driver {
            context: context.child("node").with_attribute("index", index),
            votes: control.register(0, QUOTA).await.unwrap(),
            requests: control.register(1, QUOTA).await.unwrap(),
            proofs: control.register(2, QUOTA).await.unwrap(),
            budget: None,
            replicas: Default::default(),
            blocker: control,
            retry: NZDuration!(Duration::from_millis(20)),
            strategy: Sequential,
        };
        let store = open(&context, epoch, index, &committee.verifier).await;
        let mut history = History::new(
            epoch,
            first..=first.next(),
            NZUsize!(2),
            &committee.schemes[index],
        );
        nodes.push(async move {
            let store = driver
                .drive(
                    &mut history,
                    store,
                    |height| Some(digest(height.get())),
                    stream::pending(),
                    History::complete,
                )
                .await
                .unwrap();
            let reader = store.reader();
            for height in [first, first.next()] {
                let proof = reader.get(height).await.unwrap().unwrap();
                assert_eq!(proof.item.digest, digest(height.get()));
            }
        });
    }

    // Every driver sends its first votes before the links open. Keep polling
    // retries while the next epoch collects and commits its own proofs.
    let mut collection = pin!(join_all(nodes));
    assert!(futures::poll!(collection.as_mut()).is_pending());
    select! {
        _ = collection.as_mut() => panic!("a disconnected committee completed"),
        _ = release => {},
    }
    connect(&oracle, peers, peers).await;
    collection.await;
}

async fn replay<S: Scheme<Digest>>(
    context: &mut Context,
    epoch: Epoch,
    first: Height,
    verifier: &S,
) -> Store<S> {
    let store = open(context, epoch, 0, verifier).await;
    let mut history = History::new(epoch, first..=first.next(), NZUsize!(1), verifier);
    let reader = store.reader();
    for height in [first, first.next()] {
        let proof = reader.get(height).await.unwrap().unwrap();
        assert_eq!(proof.item.epoch, epoch);
        assert_eq!(proof.item.height, height);
        assert_eq!(proof.item.digest, digest(height.get()));
        history
            .certificate(context, proof.clone(), &Sequential)
            .unwrap();
        assert!(history.durable(&proof.item));
    }
    assert!(history.complete());
    store
}

#[test]
fn rotate_while_the_old_committee_still_needs_votes() {
    let ((old, new, rekeyed), state) = runner().start_and_recover(|mut context| async move {
        let old = ml_dsa::fixture::<MlDsa65, _>(&mut context, NAMESPACE, 4);
        let new = fn_dsa::fixture::<FnDsa512, _>(&mut context, NAMESPACE, 4);
        let rekeyed = fn_dsa::fixture::<FnDsa512, _>(&mut context, NAMESPACE, 4);
        assert!(
            old.participants
                .iter()
                .all(|p| !new.participants.contains(p))
        );

        let later = Box::pin(collect(
            &context,
            Epoch::new(2),
            Height::new(4),
            &new,
            ready(()),
        ));
        collect(&context, Epoch::new(1), Height::new(2), &old, later).await;
        collect(&context, Epoch::new(3), Height::new(6), &rekeyed, ready(())).await;
        (old.verifier, new.verifier, rekeyed.verifier)
    });

    Runner::from(state).start(|mut context| async move {
        // The trusted range selects both the decoder and the verification keys.
        replay(&mut context, Epoch::new(1), Height::new(2), &old).await;
        let store = replay(&mut context, Epoch::new(2), Height::new(4), &new).await;
        replay(&mut context, Epoch::new(3), Height::new(6), &rekeyed).await;

        let mut proof = store.reader().get(Height::new(4)).await.unwrap().unwrap();
        // A genuine proof cannot fill another epoch or another slot.
        for (epoch, height) in [
            (Epoch::new(3), Height::new(4)),
            (Epoch::new(2), Height::new(5)),
        ] {
            let mut wrong = History::new(epoch, height..=height, NZUsize!(1), &new);
            wrong
                .certificate(&mut context, proof.clone(), &Sequential)
                .unwrap();
            assert!(wrong.missing().eq([height]));
        }
        assert!(!proof.verify(&mut context, &rekeyed, &Sequential));
        proof.item.epoch = Epoch::new(3);
        assert!(!proof.verify(&mut context, &new, &Sequential));
        proof.item.epoch = Epoch::new(2);
        proof.item.height = Height::new(5);
        assert!(!proof.verify(&mut context, &new, &Sequential));
    });
}
