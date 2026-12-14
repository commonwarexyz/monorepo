mod committee;

use super::*;
use crate::stateful::tests::mocks::TestBlock as Executed;
use commonware_codec::Encode as _;
use commonware_consensus::{
    Heightable as _,
    aggregation::{scheme::bls12381_threshold, types::Ack},
    multimmit::{
        epoch::Error,
        marshal::handoff::{Delivery, Handoff},
    },
};
use commonware_cryptography::{
    Digestible as _, Sha256, bls12381::primitives::variant::MinSig, sha256::Digest,
};
use commonware_parallel::Sequential;
use commonware_runtime::{
    Runner as _, Supervisor as _,
    deterministic::{Context, Runner},
};
use commonware_utils::{non_empty, test_rng};

type Reader = bls12381_threshold::CertificateVerifier<MinSig>;

const CLOSING: Epoch = Epoch::new(7);
const NS: &[u8] = b"_COMMONWARE_GLUE_CHECKPOINT_HANDOFF_TEST";

fn base() -> (Authority<Reader>, (Executed, Bytes)) {
    let f = bls12381_threshold::fixture::<MinSig, _>(&mut test_rng(), NS, 4);
    let block = Executed::new(0, 10);
    let item = Item {
        epoch: Epoch::new(5),
        height: block.height(),
        digest: block.digest(),
    };
    let votes = f
        .schemes
        .iter()
        .map(|s| Ack::sign(s, item.clone()).unwrap())
        .collect::<Vec<_>>();
    let proof = Certificate::from_acks(&f.verifier, non_empty![@&votes], &Sequential).unwrap();
    (
        Authority {
            epoch: item.epoch,
            heights: block.height()..=block.height(),
            interval: NonZeroU64::MIN,
            verifier: Reader::new(NS, *f.verifier.identity()),
        },
        (block, proof.encode()),
    )
}

async fn open(context: Context) -> Pin<Context, Executed> {
    Pin::open(context, "execution-7".into(), CLOSING, (), 1024)
        .await
        .unwrap()
}

#[test]
fn disjoint_successor_recovers_an_older_checkpoint_and_the_selected_empty_boundary() {
    let fixture = committee::Fixture::new();
    let (authority, pair) = base();
    let ((mut epochs, pair), recovery) =
        Runner::default().start_and_recover(|mut context| async move {
            let pins = open(context.child("pins")).await;
            let candidate = &fixture.candidate;
            assert!(matches!(
                fixture.open(|c| pins.holds(c, |_, _| unreachable!())),
                Err(Error::Missing)
            ));
            let pins = pins
                .certified(
                    candidate,
                    pair.clone(),
                    |_, _| None,
                    &authority,
                    &mut context,
                    &Sequential,
                )
                .await
                .unwrap();
            assert!(pins.get().is_none());
            let pins = pins
                .certified(
                    candidate,
                    pair.clone(),
                    |_, _| Some(OutputIndex::zero()),
                    &authority,
                    &mut context,
                    &Sequential,
                )
                .await
                .unwrap();
            assert_eq!(pins.get(), Some(&(pair.0.clone(), Some(pair.1.clone()))));
            assert!(!pins.holds(candidate, |_, _| Some(OutputIndex::new(1))));
            let (next, selected) = fixture
                .open(|c| {
                    pins.holds(c, |block, held| {
                        assert_eq!(block, &pair.0);
                        assert_eq!(held.id(), candidate.id());
                        Some(OutputIndex::zero())
                    })
                })
                .unwrap();
            let mut epochs = fixture.registry();
            epochs.register(next.config, next.verifier).unwrap();
            let handoff = Handoff::open::<Sha256, _, _>(
                context.child("boundary"),
                "chain",
                selected,
                OutputIndex::zero(),
                |_| async { unreachable!() },
            )
            .await
            .unwrap();
            assert!(matches!(handoff.pending(), Some(Delivery::End { .. })));
            (epochs, pair)
        });

    Runner::from(recovery).start(|context| async move {
        let pins = open(context.child("pins")).await;
        let proofs =
            Handoff::<_, Digest>::proofs(context.child("proofs"), "chain", CLOSING, 1 << 20)
                .await
                .unwrap()
                .unwrap();
        let candidate = epochs
            .close(proofs.0, &mut test_rng(), &Sequential)
            .unwrap()
            .finish()
            .unwrap();
        assert_eq!(pins.get(), Some(&(pair.0.clone(), Some(pair.1.clone()))));
        assert!(!pins.holds(&candidate, |_, _| None));
        assert!(pins.holds(&candidate, |_, _| Some(OutputIndex::zero())));
        let selected = epochs
            .select(proofs.1, &mut test_rng(), &Sequential)
            .unwrap();
        assert_eq!(selected.candidate().id(), candidate.id());
        let handoff = Handoff::open::<Sha256, _, _>(
            context.child("boundary"),
            "chain",
            selected,
            OutputIndex::zero(),
            |_| async { unreachable!() },
        )
        .await
        .unwrap();
        let end = handoff.pending().unwrap();
        let handoff = handoff.acknowledge(end).await.unwrap();
        epochs.activate(Epoch::new(8), &handoff).unwrap();
        assert_eq!(pins.get(), Some(&(pair.0.clone(), Some(pair.1.clone()))));
    });
}

#[test]
fn invalid_offers_cannot_reserve_a_candidate() {
    Runner::default().start(|mut context| async move {
        let fixture = committee::Fixture::new();
        let candidate = &fixture.candidate;
        let (mut authority, pair) = base();
        let mut pins = open(context.child("pins")).await;
        let mut altered = pair.clone();
        altered.0 = Executed::new(0, 11);
        for offer in [
            altered,
            (pair.0.clone(), Bytes::new()),
            (pair.0.clone(), Bytes::from(vec![0; 1025])),
        ] {
            pins = pins
                .certified(
                    candidate,
                    offer,
                    |_, _| unreachable!(),
                    &authority,
                    &mut context,
                    &Sequential,
                )
                .await
                .unwrap();
            assert!(pins.get().is_none());
        }
        authority.epoch = Epoch::new(6);
        pins = pins
            .certified(
                candidate,
                pair.clone(),
                |_, _| unreachable!(),
                &authority,
                &mut context,
                &Sequential,
            )
            .await
            .unwrap();
        assert!(pins.get().is_none());
        authority.epoch = Epoch::new(5);
        pins = pins
            .certified(
                candidate,
                pair.clone(),
                |_, _| Some(OutputIndex::new(1)),
                &authority,
                &mut context,
                &Sequential,
            )
            .await
            .unwrap();
        assert!(pins.get().is_none());
        pins = pins
            .certified(
                candidate,
                pair.clone(),
                |_, _| Some(OutputIndex::zero()),
                &authority,
                &mut context,
                &Sequential,
            )
            .await
            .unwrap();
        assert_eq!(pins.get(), Some(&(pair.0.clone(), Some(pair.1.clone()))));
    });
}

#[test]
fn before_the_first_checkpoint_genesis_requires_full_replay_custody() {
    let (_, recovery) = Runner::default().start_and_recover(|context| async move {
        let fixture = committee::Fixture::new();
        let pins = open(context).await;
        let genesis = Executed::new(0, 4);
        let pins = pins
            .genesis(&fixture.candidate, genesis.clone(), |_, _| None)
            .await
            .unwrap();
        assert!(pins.get().is_none());
        let pins = pins
            .genesis(
                &fixture.candidate,
                genesis,
                |_, _| Some(OutputIndex::zero()),
            )
            .await
            .unwrap();
        assert!(pins.get().unwrap().1.is_none());
    });
    Runner::from(recovery).start(|context| async move {
        let fixture = committee::Fixture::new();
        let pins = open(context).await;
        assert!(matches!(
            fixture.open(|c| pins.holds(c, |_, _| None)),
            Err(Error::Missing)
        ));
        fixture
            .open(|c| {
                pins.holds(c, |base, _| {
                    assert_eq!(base, &Executed::new(0, 4));
                    Some(OutputIndex::zero())
                })
            })
            .unwrap();
        pins.destroy().await.unwrap();
    });
}
