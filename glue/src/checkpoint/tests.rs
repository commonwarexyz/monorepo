pub(crate) mod committee;

use super::*;
use crate::stateful::tests::mocks::TestBlock as Executed;
use commonware_codec::Encode as _;
use commonware_consensus::{
    Heightable as _,
    aggregation::{scheme::bls12381_threshold, types::Ack},
    multimmit::{
        epoch::Error,
        marshal::handoff::{Delivery, Handoff},
        types::ChainId,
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

fn checkpoint(block: Executed) -> (Authority<Reader>, (Executed, Bytes)) {
    checkpoint_at(Epoch::new(5), block)
}

fn checkpoint_at(epoch: Epoch, block: Executed) -> (Authority<Reader>, (Executed, Bytes)) {
    signed_checkpoint(epoch, block.height(), block)
}

fn signed_checkpoint(
    epoch: Epoch,
    index: Height,
    block: Executed,
) -> (Authority<Reader>, (Executed, Bytes)) {
    let f = bls12381_threshold::fixture::<MinSig, _>(&mut test_rng(), NS, 4);
    let item = Item {
        epoch,
        height: index,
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
    let (authority, pair) = checkpoint(Executed::new(0, 10));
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
        let (mut authority, pair) = checkpoint(Executed::new(0, 10));
        let len = pair.1.len();
        let small = Pin::open(context.child("small"), "small".into(), CLOSING, (), len - 1)
            .await
            .unwrap()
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
        assert!(small.get().is_none());

        let open_exact = |ctx| Pin::<_, Executed>::open(ctx, "exact".into(), CLOSING, (), len);
        let mut pins = open_exact(context.child("pins")).await.unwrap();
        let mut altered = pair.clone();
        altered.0 = Executed::new(0, 11);
        for offer in [altered, (pair.0.clone(), Bytes::new())] {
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
        drop(pins);
        let reopened = open_exact(context.child("reopened")).await.unwrap();
        assert_eq!(reopened.get(), Some(&(pair.0, Some(pair.1))));
    });
}

#[test]
fn before_the_first_checkpoint_genesis_requires_full_replay_custody() {
    let (_, recovery) = Runner::default().start_and_recover(|context| async move {
        let fixture = committee::Fixture::new();
        let pins = open(context).await;
        let genesis = Executed::new(0, 4);
        let mut pins = pins
            .genesis(&fixture.candidate, genesis.clone(), |_, _| None)
            .await
            .unwrap();
        assert!(pins.get().is_none());
        // Full custody cannot make a later block or another epoch's candidate eligible.
        let foreign =
            committee::candidate(&fixture.next, fixture.next.config.genesis().tips().to_vec());
        assert_ne!(foreign.epoch(), CLOSING);
        for (candidate, offer) in [
            (&fixture.candidate, Executed::new(1, 4)),
            (&foreign, genesis.clone()),
        ] {
            pins = pins
                .genesis(candidate, offer, |_, _| Some(OutputIndex::zero()))
                .await
                .unwrap();
            assert!(pins.get().is_none());
        }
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

#[test]
fn only_eligible_offers_can_set_the_first_pin() {
    Runner::default().start(|mut context| async move {
        let fixture = committee::Fixture::new();
        let old = &fixture.old;
        let mut tips = old.config.genesis().tips().to_vec();
        tips[0] = old
            .transaction_header(ChainId::new(0), Digest::from([11; 32]))
            .block_ref::<Sha256>();
        let candidate = committee::candidate(old, tips);
        let base = Executed::new(0, 10);
        let (newer_authority, newer) = checkpoint(Executed::child(&base, 11));
        let (base_authority, base) = checkpoint(base);
        let mut pins = open(context.child("pins")).await;
        let empty = Pin::open(context.child("empty"), "control".into(), CLOSING, (), 1024)
            .await
            .unwrap();
        let mut certify =
            async |pins: Pin<Context, Executed>, pair, authority: &Authority<Reader>| {
                pins.certified(
                    &candidate,
                    pair,
                    |_, _| Some(OutputIndex::zero()),
                    authority,
                    &mut context,
                    &Sequential,
                )
                .await
                .unwrap()
            };

        for authority in [
            Authority {
                heights: base_authority.heights.clone(),
                verifier: newer_authority.verifier.clone(),
                ..newer_authority
            },
            Authority {
                interval: NonZeroU64::new(2).unwrap(),
                heights: newer_authority.heights.clone(),
                verifier: newer_authority.verifier.clone(),
                ..newer_authority
            },
            Authority {
                heights: newer_authority.heights.clone(),
                verifier: Reader::new(
                    b"_COMMONWARE_GLUE_CHECKPOINT_WRONG_AUTHORITY_TEST",
                    *newer_authority.verifier.identity(),
                ),
                ..newer_authority
            },
        ] {
            pins = certify(pins, newer.clone(), &authority).await;
            assert!(pins.get().is_none());
        }

        // The same offer can pin the newer base under the correct authority.
        let empty = certify(empty, newer.clone(), &newer_authority).await;
        assert_eq!(empty.get(), Some(&(newer.0.clone(), Some(newer.1.clone()))));

        let pins = certify(pins, base.clone(), &base_authority).await;
        let pins = certify(pins, newer, &newer_authority).await;
        assert_eq!(pins.get(), Some(&(base.0, Some(base.1))));
    });
}

#[test]
fn a_checkpoint_can_cover_the_last_frozen_block_but_not_a_payment_tail() {
    Runner::default().start(|mut context| async move {
        let fixture = committee::Fixture::new();
        let old = &fixture.old;
        let mut tips = old.config.genesis().tips().to_vec();
        for tip in &mut tips[..3] {
            *tip = old
                .transaction_header(tip.chain(), Digest::from([11; 32]))
                .block_ref::<Sha256>();
        }
        let frozen = committee::candidate(old, tips);
        let payment = committee::Fixture::with_candidate(2, true).candidate;
        assert_eq!((frozen.through(), frozen.tail_len()), (3, 0));
        assert_eq!((payment.through(), payment.tail_len()), (3, 1));

        let block = Executed::new(3, 13);
        let (mut authority, pair) = signed_checkpoint(CLOSING, Height::new(1), block.clone());
        authority.interval = NonZeroU64::new(2).unwrap();
        let pins = open(context.child("pins")).await;
        let pins = pins
            .certified(
                &payment,
                pair.clone(),
                |_, _| Some(OutputIndex::zero()),
                &authority,
                &mut context,
                &Sequential,
            )
            .await
            .unwrap();
        assert!(pins.get().is_none());
        let pins = pins
            .certified(
                &frozen,
                pair,
                |_, _| Some(OutputIndex::zero()),
                &authority,
                &mut context,
                &Sequential,
            )
            .await
            .unwrap();
        assert_eq!(pins.get().map(|(base, _)| base), Some(&block));
        assert!(pins.holds(&frozen, |_, _| Some(OutputIndex::zero())));
        assert!(!pins.holds(&payment, |_, _| Some(OutputIndex::zero())));
    });
}

#[test]
fn offers_outside_the_closing_epoch_or_frozen_prefix_cannot_pin() {
    Runner::default().start(|mut context| async move {
        let fixture = committee::Fixture::new();
        let old = &fixture.old;
        let mut tips = old.config.genesis().tips().to_vec();
        tips[0] = old
            .transaction_header(ChainId::new(0), Digest::from([11; 32]))
            .block_ref::<Sha256>();
        let candidate = committee::candidate(old, tips);
        assert_eq!((candidate.through(), candidate.tail_len()), (1, 0));
        let foreign =
            committee::candidate(&fixture.next, fixture.next.config.genesis().tips().to_vec());
        assert_ne!(foreign.epoch(), CLOSING);
        let (candidate, foreign): (&Candidate<Digest>, &Candidate<Digest>) = (&candidate, &foreign);

        let base = Executed::new(0, 10);
        let last = Executed::child(&base, 11);
        let beyond = Executed::child(&last, 12);
        let mut pins = open(context.child("pins")).await;
        let control = Pin::open(
            context.child("control"),
            "control".into(),
            CLOSING,
            (),
            1024,
        )
        .await
        .unwrap();
        let mut certify =
            async |pins: Pin<Context, Executed>,
                   candidate: &Candidate<Digest>,
                   (authority, pair): (Authority<Reader>, (Executed, Bytes))| {
                pins.certified(
                    candidate,
                    pair,
                    |_, _| Some(OutputIndex::zero()),
                    &authority,
                    &mut context,
                    &Sequential,
                )
                .await
                .unwrap()
            };

        // Each offer carries a valid proof and full custody.
        for (candidate, offer) in [
            (foreign, checkpoint(base.clone())),
            (candidate, checkpoint_at(CLOSING.next(), base.clone())),
            (candidate, checkpoint(beyond)),
        ] {
            pins = certify(pins, candidate, offer).await;
            assert!(pins.get().is_none());
        }

        // The closing committee can certify the base.
        let control = certify(control, candidate, checkpoint_at(CLOSING, base.clone())).await;
        assert_eq!(control.get().map(|(block, _)| block), Some(&base));

        // The last frozen block can be the base.
        let pins = certify(pins, candidate, checkpoint(last.clone())).await;
        assert_eq!(pins.get().map(|(block, _)| block), Some(&last));
        assert!(pins.holds(candidate, |_, _| Some(OutputIndex::zero())));
        // The pin does not cover a shorter frozen prefix or another epoch's candidate.
        assert!(!pins.holds(&fixture.candidate, |_, _| unreachable!()));
        assert!(!control.holds(foreign, |_, _| unreachable!()));
    });
}
