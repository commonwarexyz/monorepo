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
use commonware_utils::{non_empty, sequence::U64};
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

async fn archive(context: deterministic::Context) -> Metadata<deterministic::Context, U64, Proof> {
    Metadata::init(
        context,
        Config {
            partition: "summaries-1".into(),
            codec_config: (),
        },
    )
    .await
    .unwrap()
}

#[test]
fn repair_a_missing_summary_after_restarting_with_a_smaller_window() {
    let summaries: [&[u8]; 3] = [b"progress 1", b"progress 2", b"progress 3"];
    let ((verifier, missing), checkpoint) =
        deterministic::Runner::default().start_and_recover(|mut context| async move {
            let committee = bls12381_threshold::fixture::<MinSig, _>(&mut context, NAMESPACE, 4);
            let mut history = batch(&committee.schemes[0], 3);
            let mut archive = archive(context.child("archive")).await;
            let mut missing = None;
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
                    missing = Some(
                        Certificate::from_acks(
                            &committee.verifier,
                            non_empty![@&votes],
                            &Sequential,
                        )
                        .unwrap(),
                    );
                    continue;
                }
                for peer in 1..=2 {
                    let vote = Ack::sign(&committee.schemes[peer], item.clone()).unwrap();
                    history
                        .ack(
                            &mut context,
                            &committee.participants[peer],
                            vote,
                            &Sequential,
                        )
                        .unwrap();
                }
            }
            assert_eq!(history.own().count(), 1);
            // Crash after syncing the other two proofs but before confirming the writes.
            for proof in history.pending() {
                archive.put(U64::new(proof.item.height.get()), proof.clone());
            }
            let archive = archive.sync().await.unwrap();
            assert!(archive.get(&U64::new(1)).is_none());
            assert!(!history.complete());
            (committee.verifier, missing.unwrap())
        });

    deterministic::Runner::from(checkpoint).start(|mut context| async move {
        // Reopen with a narrower window. Heights 2 and 3 are initially out of range.
        let mut history = batch(&verifier, 1);
        let mut archive = archive(context.child("archive")).await;
        let mut peer = Some(missing);
        while let Some(height) = history.first() {
            let key = U64::new(height.get());
            if let Some(proof) = archive.get(&key) {
                assert_eq!(proof.item.height, height);
                history
                    .certificate(&mut context, proof.clone(), &Sequential)
                    .unwrap();
                assert!(history.durable(&proof.item));
                continue;
            }
            assert!(history.missing().eq([Height::new(1)]));
            history
                .certificate(&mut context, peer.take().unwrap(), &Sequential)
                .unwrap();
            let recovered = history.pending().next().unwrap().clone();
            archive = archive.put_sync(key, recovered.clone()).await.unwrap();
            assert!(history.durable(&recovered.item));
        }
        assert!(history.complete());

        // The recipient only needs the group key. Check the exact summary at each height.
        let reader = CertificateVerifier::new(NAMESPACE, *verifier.identity());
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
