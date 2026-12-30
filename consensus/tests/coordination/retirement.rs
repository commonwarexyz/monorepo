use super::{
    Digest, Driver, EPOCH, EXACT, Vote, archive, bls12381_threshold, connect, digest, network,
    proof, proof_at, runner,
};
use commonware_codec::Encode as _;
use commonware_consensus::{
    aggregation::{
        History,
        driver::{Archive, CoverageError, Reader, verify_range},
        scheme::{Scheme, bls12381_multisig},
        types::Certificate,
    },
    types::{Epoch, Height},
};
use commonware_cryptography::bls12381::primitives::variant::MinSig;
use commonware_macros::select;
use commonware_p2p::{Recipients, Sender as _};
use commonware_parallel::Sequential;
use commonware_runtime::{
    Runner as _,
    deterministic::{Context, Runner},
};
use commonware_utils::{NZUsize, non_empty};
use std::{
    pin::pin,
    sync::atomic::{AtomicUsize, Ordering},
};

#[test]
fn recover_from_a_replica_after_the_signers_leave() {
    let first = || Height::new(1)..=Height::new(2);
    let later = || Height::new(3)..=Height::new(4);
    let next = Epoch::new(8);
    let ((verifier, peers, vote), state) = runner().start_and_recover(|mut context| async move {
        let committee = bls12381_threshold::fixture::<MinSig, _>(&mut context, EXACT, 4);
        let successor = bls12381_threshold::fixture::<MinSig, _>(&mut context, EXACT, 4);
        let peers = successor.participants[..3].to_vec();
        assert!(
            peers
                .iter()
                .all(|peer| !committee.participants.contains(peer))
        );

        // The same key serves two epochs. A later proof cannot fill the gap at 3.
        let one = proof(&committee, 1);
        let vote = Vote::sign(&committee.schemes[0], one.item.clone()).unwrap();
        let replica = archive(&context, 0)
            .await
            .commit(vec![one, proof(&committee, 2)])
            .await;
        let partial = archive(&context, 3)
            .await
            .commit(vec![proof_at(&committee, next, 4)])
            .await;
        let check = async |rng: &mut _, second: &super::Archive| {
            for (archive, epoch, range) in
                non_empty![(&replica, EPOCH, first()), (second, next, later())]
            {
                verify_range(rng, archive, epoch, range, &committee.verifier, &Sequential).await?;
            }
            Ok::<_, CoverageError<_>>(())
        };
        assert!(matches!(
            check(&mut context, &partial).await,
            Err(CoverageError::Missing(h)) if h == Height::new(3)
        ));
        let complete = partial.commit(vec![proof_at(&committee, next, 3)]).await;
        check(&mut context, &complete).await.unwrap();

        // No signing key survives the handoff.
        (committee.verifier, peers, vote)
    });

    Runner::from(state).start(|mut context| async move {
        let oracle = network(&context, &peers).await;
        connect(&oracle, &peers, &peers).await;
        let server = Driver::open(&context, &oracle, &peers, 0).await;
        let mut client = Driver::open(&context, &oracle, &peers, 1).await;
        let mut attacker = Driver::open(&context, &oracle, &peers, 2).await;
        client.driver.replicas = [peers[0].clone(), peers[2].clone()].try_into().unwrap();

        // A replica cannot cast a genuine vote on the old signer's behalf.
        attacker
            .driver
            .votes
            .0
            .send(Recipients::One(peers[1].clone()), vote.encode(), false);
        let mut serve = History::new(EPOCH, first(), NZUsize!(1), &verifier);
        let mut recover = History::new(EPOCH, first(), NZUsize!(1), &verifier);
        let recovered = select! {
            _ = server.drive(&mut serve, |_| None, |_| false) => panic!("replica stopped"),
            client = client.drive(&mut recover, |_| None, History::complete) => client,
        };
        assert!(
            oracle
                .blocked()
                .await
                .unwrap()
                .contains(&(peers[1].clone(), peers[2].clone()))
        );
        verify_range(
            &mut context,
            &recovered.archive,
            EPOCH,
            first(),
            &verifier,
            &Sequential,
        )
        .await
        .unwrap();
        let second = archive(&context, 3).await;
        verify_range(&mut context, &second, next, later(), &verifier, &Sequential)
            .await
            .unwrap();
    });
}

#[test]
fn coverage_requires_the_scheduled_range_and_verifier() {
    runner().start(|mut context| async move {
        let committee = bls12381_threshold::fixture::<MinSig, _>(&mut context, EXACT, 4);
        let other = bls12381_threshold::fixture::<MinSig, _>(&mut context, EXACT, 4);
        let mut forged = proof(&committee, 2);
        forged.item.digest = digest(99);
        let archive = archive(&context, 0).await.commit(vec![proof(&committee, 1), forged]).await;
        let one = Height::new(1);
        let two = Height::new(2);
        // A ready reader must yield even when the assignment spans one height.
        {
            let mut scan = pin!(verify_range(
                &mut context,
                &archive,
                EPOCH,
                one..=one,
                &committee.verifier,
                &Sequential,
            ));
            assert!(futures::poll!(scan.as_mut()).is_pending());
            scan.await.unwrap();
        }
        let mut check = async |epoch, range, verifier: &super::Scheme| {
            verify_range(&mut context, &archive, epoch, range, verifier, &Sequential).await
        };
        assert!(matches!(check(EPOCH, two..=one, &committee.verifier).await, Err(CoverageError::Empty)));
        for (epoch, range, verifier, expected) in [
            (Epoch::new(8), one..=one, &committee.verifier, one),
            (EPOCH, one..=one, &other.verifier, one),
            (EPOCH, one..=two, &committee.verifier, two),
        ] {
            assert!(matches!(check(epoch, range, verifier).await, Err(CoverageError::Invalid(h)) if h == expected));
        }
    });
}

#[test]
fn coverage_reports_a_bad_signature_before_a_later_gap() {
    runner().start(|mut context| async move {
        let committee = bls12381_threshold::fixture::<MinSig, _>(&mut context, EXACT, 4);
        let mut proofs: Vec<_> = (1..=11).map(|h| proof(&committee, h)).collect();
        proofs[9].item.digest = digest(99);
        proofs[10].item.digest = digest(99);
        let archive = archive(&context, 0).await.commit(proofs).await;
        // Starting at 1 puts both bad proofs in the partial group before the gap.
        // Starting at 4 puts them in the first full group.
        for start in [1, 4] {
            let result = verify_range(
                &mut context,
                &archive,
                EPOCH,
                Height::new(start)..=Height::new(12),
                &committee.verifier,
                &Sequential,
            )
            .await;
            assert!(matches!(result, Err(CoverageError::Invalid(h)) if h == Height::new(10)));
        }
    });
}

#[derive(Clone, Copy, Debug, thiserror::Error)]
#[error("archive read failed")]
struct ReadError;

// Each proof occupies one height starting at 1. Reads past the slice fail.
#[derive(Clone)]
struct ArchiveRead<'a, S: Scheme<Digest>> {
    proofs: &'a [Certificate<S, Digest>],
    reads: &'a AtomicUsize,
}

impl<S: Scheme<Digest>> Reader<S, Digest> for ArchiveRead<'_, S> {
    type Error = ReadError;

    async fn get(&self, height: Height) -> Result<Option<Certificate<S, Digest>>, Self::Error> {
        let index = self.reads.fetch_add(1, Ordering::Relaxed);
        assert_eq!(height, Height::new(index as u64 + 1));
        self.proofs.get(index).cloned().map(Some).ok_or(ReadError)
    }
}

impl<S: Scheme<Digest>> Archive<S, Digest> for ArchiveRead<'_, S> {
    type Error = ReadError;
    type Reader = Self;

    fn reader(&self) -> Self::Reader {
        self.clone()
    }

    async fn commit(self, _: Vec<Certificate<S, Digest>>) -> Result<Self, Self::Error> {
        unreachable!()
    }
}

async fn scan<S: Scheme<Digest>>(
    context: &mut Context,
    verifier: &S,
    proofs: &[Certificate<S, Digest>],
    last: u64,
) -> (Result<(), CoverageError<ReadError>>, usize) {
    let reads = AtomicUsize::new(0);
    let archive = ArchiveRead {
        proofs,
        reads: &reads,
    };
    let result = verify_range(
        context,
        &archive,
        EPOCH,
        Height::new(1)..=Height::new(last),
        verifier,
        &Sequential,
    )
    .await;
    (result, reads.load(Ordering::Relaxed))
}

#[test]
fn coverage_checks_the_position_and_reports_the_first_error_in_a_batch() {
    runner().start(|mut context| async move {
        let committee = bls12381_threshold::fixture::<MinSig, _>(&mut context, EXACT, 4);
        let verifier = &committee.verifier;
        let mut first = proof(&committee, 1);
        for misplaced in [first.clone(), proof_at(&committee, Epoch::new(8), 2)] {
            assert!(matches!(
                scan(&mut context, verifier, &[first.clone(), misplaced], 2).await,
                (Err(CoverageError::Invalid(h)), 2) if h == Height::new(2)
            ));
        }
        assert!(matches!(
            scan(&mut context, verifier, std::slice::from_ref(&first), 2).await,
            (Err(CoverageError::Storage(h, ReadError)), 2) if h == Height::new(2)
        ));
        first.item.digest = digest(99);
        assert!(matches!(
            scan(&mut context, verifier, &[first], 2).await,
            (Err(CoverageError::Invalid(h)), 2) if h == Height::new(1)
        ));
    });
}

#[test]
fn coverage_reads_one_threshold_batch_before_rejecting_the_first_proof() {
    runner().start(|mut context| async move {
        let committee = bls12381_threshold::fixture::<MinSig, _>(&mut context, EXACT, 4);
        let mut proofs: Vec<_> = (1..=9).map(|h| proof(&committee, h)).collect();
        proofs[0].item.digest = digest(99);
        assert!(matches!(
            scan(&mut context, &committee.verifier, &proofs, 9).await,
            (Err(CoverageError::Invalid(h)), 8) if h == Height::new(1)
        ));
    });
}

#[test]
fn coverage_stops_at_the_first_multisig_error_without_reading_ahead() {
    runner().start(|mut context| async move {
        let committee = bls12381_multisig::fixture::<MinSig, _>(&mut context, EXACT, 4);
        let verifier = &committee.verifier;
        let misplaced = proof_at(&committee, EPOCH, 2);
        let mut forged = proof_at(&committee, EPOCH, 1);
        forged.item.digest = digest(99);
        for invalid in [misplaced, forged] {
            assert!(matches!(
                scan(&mut context, verifier, &[invalid], 2).await,
                (Err(CoverageError::Invalid(h)), 1) if h == Height::new(1)
            ));
        }
        assert!(matches!(
            scan(&mut context, verifier, &[], 2).await,
            (Err(CoverageError::Storage(h, ReadError)), 1) if h == Height::new(1)
        ));
    });
}
