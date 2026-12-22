//! Exercise scheduler transitions without relying on worker timing.

use crate::{
    multimmit::{
        actors::verifier::{
            Message,
            scheduler::{Dispatch, Lane, Scheduler},
        },
        machine::{
            Generation, Issued, JobId, Observation, VerificationItem, VerificationTicket, VerifyJob,
        },
        mocks::{Committee, Mock},
        types::{Artifact, ChainId},
    },
    types::{Epoch, Participant, Round, View},
};
use commonware_cryptography::{Sha256, sha256::Digest};
use commonware_utils::NZUsize;
use std::{sync::Arc, time::SystemTime};
use tracing::Span;

fn message(id: u64, artifact: &Artifact<Mock, Digest>, count: u32) -> Message<Mock, Digest> {
    let artifact_id = artifact.id::<Sha256>();
    let artifact = Arc::new(artifact.clone());
    let job = JobId::new(id);
    let items = (0..count)
        .map(|index| {
            let ticket = VerificationTicket::new(job, artifact_id, Observation::new(id, index));
            VerificationItem::new(ticket, Arc::clone(&artifact), Vec::new())
        })
        .collect();
    Message {
        issued_at: SystemTime::UNIX_EPOCH,
        span: Span::none(),
        round: Round::new(Epoch::new(11), View::new(1)),
        job: VerifyJob::new(Issued::new(job, Generation::new(0)), items),
    }
}

#[test]
fn admission_counts_queued_and_running_jobs_once() {
    let committee = Committee::<Mock>::builder(11, 6).build();
    let block = committee.signed_block(ChainId::new(0), Digest([1; 32]));
    let share = Artifact::DaVote(committee.da_vote(Participant::new(0), block.header().clone()));
    let bulk = Artifact::TransactionBlock(block);
    let vote = Artifact::NoVote(committee.novote(Participant::new(0), View::new(1)));
    let proposal = Artifact::LeaderBlock(committee.leader_block(View::new(1)));

    // Only a job of at most one batch may run on the caller's task.
    for (count, inline) in [(1, true), (64, true), (65, false)] {
        let admitted = Scheduler::new(NZUsize!(1)).admit(message(1, &share, count));
        assert_eq!(matches!(admitted, Some(Dispatch::Inline(_))), inline);
        assert_eq!(matches!(admitted, Some(Dispatch::Queued)), !inline);
    }

    let mut scheduler = Scheduler::new(NZUsize!(3));
    assert!(matches!(
        scheduler.admit(message(2, &bulk, 1)),
        Some(Dispatch::Queued)
    ));
    assert!(matches!(
        scheduler.admit(message(3, &vote, 1)),
        Some(Dispatch::Queued)
    ));
    assert!(matches!(
        scheduler.admit(message(4, &proposal, 1)),
        Some(Dispatch::Immediate(_))
    ));
    assert!(!scheduler.has_capacity());
    assert_eq!(scheduler.next_batch().unwrap().0, Lane::Vote);
    assert_eq!(scheduler.next_batch().unwrap().0, Lane::Bulk);
    assert!(scheduler.admit(message(5, &proposal, 1)).is_none());
    scheduler.complete(None, 1);
    assert!(scheduler.has_capacity());
    scheduler.complete(Some(Lane::Bulk), 1);
    scheduler.complete(Some(Lane::Vote), 1);
    assert!(scheduler.next_batch().is_none());
}

#[test]
fn vote_backlog_unlocks_a_second_batch_without_splitting_jobs() {
    let committee = Committee::<Mock>::builder(11, 6).build();
    let vote = Artifact::NoVote(committee.novote(Participant::new(0), View::new(1)));
    let mut scheduler = Scheduler::new(NZUsize!(5));
    scheduler.admit(message(1, &vote, 1)).unwrap();
    let first = scheduler.next_batch().unwrap();
    scheduler.admit(message(2, &vote, 31)).unwrap();
    assert!(scheduler.next_batch().is_none());
    scheduler.admit(message(3, &vote, 1)).unwrap();
    let (lane, second) = scheduler.next_batch().unwrap();
    assert_eq!(lane, Lane::Vote);
    assert_eq!(second.len(), 2);
    assert_eq!(second[0].job.issued().id(), JobId::new(2));
    assert_eq!(second[1].job.issued().id(), JobId::new(3));

    scheduler.admit(message(4, &vote, 65)).unwrap();
    scheduler.admit(message(5, &vote, 1)).unwrap();
    assert!(!scheduler.has_capacity());
    assert!(scheduler.next_batch().is_none());
    scheduler.complete(Some(lane), second.len());
    let (lane, large) = scheduler.next_batch().unwrap();
    assert_eq!(large.len(), 1);
    assert_eq!(large[0].job.items().len(), 65);
    scheduler.complete(Some(first.0), first.1.len());
    assert!(scheduler.next_batch().is_none());
    scheduler.complete(Some(lane), large.len());
    let (_, last) = scheduler.next_batch().unwrap();
    assert_eq!(last[0].job.issued().id(), JobId::new(5));
}

#[test]
fn bulk_bursts_require_a_full_batch_of_backlog() {
    let committee = Committee::<Mock>::builder(11, 6).build();
    let block =
        Artifact::TransactionBlock(committee.signed_block(ChainId::new(0), Digest([1; 32])));
    let mut scheduler = Scheduler::new(NZUsize!(6));
    for id in 1..=2 {
        scheduler.admit(message(id, &block, 1)).unwrap();
        assert_eq!(scheduler.next_batch().unwrap().0, Lane::Bulk);
    }
    scheduler.admit(message(3, &block, 63)).unwrap();
    assert!(scheduler.next_batch().is_none());
    scheduler.admit(message(4, &block, 1)).unwrap();
    let (lane, batch) = scheduler.next_batch().unwrap();
    assert_eq!(lane, Lane::Bulk);
    assert_eq!(batch.len(), 2);
    scheduler.admit(message(5, &block, 64)).unwrap();
    assert_eq!(scheduler.next_batch().unwrap().0, Lane::Bulk);
    scheduler.admit(message(6, &block, 64)).unwrap();
    assert!(scheduler.next_batch().is_none());
    scheduler.complete(Some(lane), batch.len());
    assert_eq!(scheduler.next_batch().unwrap().0, Lane::Bulk);
}
