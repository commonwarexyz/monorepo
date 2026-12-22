//! Recover a contiguous batch of execution summaries after a crash.
//!
//! Each summary needs its own signature, as in Battleware's progress uploader.
//! The small batch fits in metadata. A long-running uploader can use a height-indexed
//! archive and keep the same confirmation order.

use commonware_consensus::{
    aggregation::{
        History,
        scheme::bls12381_threshold::{self, CertificateVerifier},
        types::{Ack, Certificate, Item},
    },
    types::{Epoch, Height},
};
use commonware_cryptography::{
    Hasher as _, Sha256, bls12381::primitives::variant::MinSig, ed25519::PublicKey, sha256::Digest,
};
use commonware_parallel::Sequential;
use commonware_runtime::{Runner as _, Supervisor as _, deterministic};
use commonware_storage::metadata::{Config, Metadata};
use commonware_utils::{non_empty, sequence::U64, test_rng};
use std::num::NonZeroUsize;

type Scheme = bls12381_threshold::Scheme<PublicKey, MinSig>;
type Proof = Certificate<Scheme, Digest>;

const NAMESPACE: &[u8] = b"_COMMONWARE_CONSENSUS_AGGREGATION_SUMMARIES";
const EPOCH: Epoch = Epoch::new(1);

fn batch(scheme: &Scheme, width: usize) -> History<Scheme, Digest> {
    History::new(
        EPOCH,
        Height::new(1)..=Height::new(3),
        NonZeroUsize::new(width).unwrap(),
        scheme,
    )
}

async fn archive(
    context: &deterministic::Context,
    partition: &'static str,
) -> Metadata<deterministic::Context, U64, Proof> {
    Metadata::init(
        context.child(partition),
        Config {
            partition: partition.into(),
            codec_config: (),
        },
    )
    .await
    .unwrap()
}

#[test]
fn reports_invalid_matching_vote_when_quorum_triggers_verification() {
    let mut rng = test_rng();
    let committee = bls12381_threshold::fixture::<MinSig, _>(&mut rng, NAMESPACE, 4);
    let mut history = batch(&committee.schemes[0], 1);
    let item = Item {
        epoch: EPOCH,
        height: Height::new(1),
        digest: Sha256::hash(&[b"progress 1"]),
    };
    assert!(history.local(item.height, item.digest, &Sequential));

    let mut invalid_vote = Ack::sign(
        &committee.schemes[1],
        Item {
            digest: Sha256::hash(&[b"different progress"]),
            ..item.clone()
        },
    )
    .unwrap();
    invalid_vote.item = item.clone();
    let invalid_signer = invalid_vote.attestation.signer;
    let invalid = history
        .ack(
            &mut rng,
            &committee.participants[1],
            invalid_vote,
            &Sequential,
        )
        .unwrap();
    assert!(invalid.is_empty());
    assert!(history.pending().next().is_none());

    let vote = Ack::sign(&committee.schemes[2], item.clone()).unwrap();
    let invalid = history
        .ack(&mut rng, &committee.participants[2], vote, &Sequential)
        .unwrap();
    assert_eq!(invalid, [invalid_signer]);
    assert!(history.pending().next().is_none());

    let vote = Ack::sign(&committee.schemes[1], item.clone()).unwrap();
    let invalid = history
        .ack(&mut rng, &committee.participants[1], vote, &Sequential)
        .unwrap();
    assert!(invalid.is_empty());
    assert!(history.pending().map(|proof| &proof.item).eq([&item]));
}

#[test]
fn repair_a_missing_summary_after_restarting_with_a_smaller_window() {
    let summaries: [&[u8]; 3] = [b"progress 1", b"progress 2", b"progress 3"];
    let (verifier, checkpoint) =
        deterministic::Runner::default().start_and_recover(|mut context| async move {
            let committee = bls12381_threshold::fixture::<MinSig, _>(&mut context, NAMESPACE, 4);
            let mut history = batch(&committee.schemes[0], 3);
            let mut local = archive(&context, "local").await;
            let mut remote = archive(&context, "remote").await;
            for (index, summary) in summaries.iter().enumerate() {
                let item = Item {
                    epoch: EPOCH,
                    height: Height::new(index as u64 + 1),
                    digest: Sha256::hash(&[summary]),
                };
                history.local(item.height, item.digest, &Sequential);
                if index == 0 {
                    // Only a peer receives a quorum for the first summary.
                    let votes = committee
                        .schemes
                        .iter()
                        .map(|s| Ack::sign(s, item.clone()).unwrap())
                        .collect::<Vec<_>>();
                    let proof = Certificate::from_acks(
                        &committee.verifier,
                        non_empty![@&votes],
                        &Sequential,
                    )
                    .unwrap();
                    remote.put(U64::new(item.height.get()), proof);
                    continue;
                }
                for peer in 1..=2 {
                    let vote = Ack::sign(&committee.schemes[peer], item.clone()).unwrap();
                    let invalid = history
                        .ack(
                            &mut context,
                            &committee.participants[peer],
                            vote,
                            &Sequential,
                        )
                        .unwrap();
                    assert!(invalid.is_empty());
                }
            }
            assert_eq!(history.own().count(), 1);
            // Crash after syncing the other two proofs but before confirming the writes.
            for proof in history.pending() {
                local.put(U64::new(proof.item.height.get()), proof.clone());
            }
            remote.sync().await.unwrap();
            let local = local.sync().await.unwrap();
            assert!(local.get(&U64::new(1)).is_none());
            assert!(!history.complete());
            committee.verifier
        });

    let (identity, checkpoint) =
        deterministic::Runner::from(checkpoint).start_and_recover(|mut context| async move {
            // Reopen with a narrower window. Heights 2 and 3 are initially out of range.
            let mut history = batch(&verifier, 1);
            let mut local = archive(&context, "local").await;
            let remote = archive(&context, "remote").await;

            // A valid proof for height 2 cannot repair height 1.
            let later = local.get(&U64::new(2)).unwrap();
            history
                .certificate(&mut context, later.clone(), &Sequential)
                .unwrap();
            assert!(!history.durable(&later.item));
            assert!(history.missing().eq([Height::new(1)]));

            for expected in 1..=3 {
                let height = history.first().unwrap();
                assert_eq!(height, Height::new(expected));
                let key = U64::new(height.get());
                let stored = local.get(&key);
                let proof = stored.unwrap_or_else(|| remote.get(&key).unwrap());
                assert_eq!(proof.item.height, height);
                history
                    .certificate(&mut context, proof.clone(), &Sequential)
                    .unwrap();
                let recovered = history.pending().next().unwrap().clone();
                if stored.is_none() {
                    local = local.put_sync(key, recovered.clone()).await.unwrap();
                }
                assert!(history.durable(&recovered.item));
            }
            assert!(history.complete());

            *verifier.identity()
        });

    // After collection stops, a new reader needs only the local archive and group key.
    deterministic::Runner::from(checkpoint).start(|mut context| async move {
        let archive = archive(&context, "local").await;
        let reader = CertificateVerifier::new(NAMESPACE, identity);
        for (index, summary) in summaries.iter().enumerate() {
            let height = index as u64 + 1;
            let proof = archive.get(&U64::new(height)).unwrap();
            assert_eq!(proof.item.epoch, EPOCH);
            assert_eq!(proof.item.height, Height::new(height));
            assert_eq!(proof.item.digest, Sha256::hash(&[summary]));
            assert!(proof.verify(&mut context, &reader, &Sequential));
        }
    });
}
