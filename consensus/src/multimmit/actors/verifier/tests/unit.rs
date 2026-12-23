//! White-box tests of the verifier internals.

use crate::{
    Epochable as _,
    multimmit::{
        actors::{
            util::{Tether, WorkerPanicked},
            verifier::{
                Config, Fatal, Mailbox, Message, Verifier,
                actor::{Event, deliver},
                scheduler::Lane,
                verify,
                votes::VerifiedVotes,
            },
            voter::{self, Endpoints},
        },
        machine::{
            Generation, Issued, JobId, Observation, VerificationItem, VerificationTicket, VerifyJob,
        },
        mocks::{Committee, FnDsa},
        types::{Artifact, ChainId, NoVote, SignedTransactionBlock},
    },
    types::{Participant, Round, View},
};
use commonware_cryptography::{Hasher, Sha256, ed25519};
use commonware_parallel::Sequential;
use commonware_runtime::{Clock as _, Metrics as _, Runner as _, Supervisor as _, deterministic};
use commonware_utils::{sync::Mutex, test_rng};
use std::{num::NonZeroUsize, sync::Arc, time::Duration};
use tracing::{Span, info_span};
use tracing_subscriber::prelude::*;

type Digest = <Sha256 as Hasher>::Digest;

type TestVerifier = Verifier<deterministic::Context, Sha256, FnDsa, Sequential, Sequential>;

fn verifier(
    context: deterministic::Context,
    committee: &Committee<FnDsa>,
) -> (TestVerifier, Mailbox<FnDsa, Digest>) {
    Verifier::new(
        context,
        Config {
            scheme: committee.verifier.clone(),
            strategy: Sequential,
            critical_strategy: Sequential,
            mailbox_size: NonZeroUsize::new(4).unwrap(),
            tether: Tether::default(),
        },
    )
}

fn job(id: u64, artifacts: Vec<Artifact<FnDsa, Digest>>) -> VerifyJob<FnDsa, Digest> {
    let job = JobId::new(id);
    let items = artifacts
        .into_iter()
        .enumerate()
        .map(|(index, artifact)| {
            let ticket = VerificationTicket::new(
                job,
                artifact.id::<Sha256>(),
                Observation::new(id, index as u32),
            );
            VerificationItem::new(ticket, Arc::new(artifact), Vec::new())
        })
        .collect();
    VerifyJob::new(Issued::new(job, Generation::new(0)), items)
}

async fn assert_coalesced(
    context: deterministic::Context,
    committee: &Committee<FnDsa>,
    lane: Lane,
    cases: [(VerifyJob<FnDsa, Digest>, &[bool]); 2],
) {
    let (mut verifier, mailbox) = verifier(context.child("batcher"), committee);
    let round = Round::new(committee.config.epoch(), View::new(1));
    // Enqueue both before the first turn so the scheduler must pool them.
    for (job, _) in &cases {
        assert!(
            mailbox
                .verify(Span::none(), round, job.clone(), context.current())
                .accepted()
        );
    }
    let voter_context = context.child("voter");
    let (voter, mut inbox) = voter::Mailbox::<ed25519::PublicKey, FnDsa, Digest>::new(
        &voter_context,
        &context,
        NonZeroUsize::new(cases.len()).unwrap(),
        NonZeroUsize::new(cases.len()).unwrap(),
    );
    let completions = voter.into_endpoints().completions;
    let first = verifier.next().await.unwrap();
    verifier.handle(first, &completions).unwrap();
    let event = verifier.next().await.unwrap();
    let Event::Completed((actual_lane, batch)) = &event else {
        panic!("expected one coalesced batch");
    };
    assert_eq!(*actual_lane, Some(lane));
    assert_eq!(batch.len(), cases.len());
    verifier.handle(event, &completions).unwrap();
    let mut rng = test_rng();
    for (job, expected) in cases {
        let completion = inbox.completions.try_recv().unwrap().completion;
        assert_eq!(
            completion,
            verify::<Sha256, _>(&job, &mut rng, &committee.verifier, &Sequential)
        );
        let valid = completion
            .verdicts()
            .iter()
            .map(|v| v.valid())
            .collect::<Vec<_>>();
        assert_eq!(valid, expected);
    }
}

#[test]
fn coalesced_votes_preserve_tickets_and_attribute_invalid_signatures() {
    deterministic::Runner::default().start(|context| async move {
        let committee = Committee::<FnDsa>::builder(40, 6).build();
        let round = Round::new(committee.config.epoch(), View::new(1));
        let vote =
            |signer| Artifact::NoVote(committee.novote(Participant::new(signer), round.view()));
        let forged = |signer| {
            // Keep the signature decodable, but bind it to the wrong view.
            let other = committee.novote(Participant::new(signer), View::new(2));
            Artifact::NoVote(NoVote::new(round, other.attestation().clone()).unwrap())
        };
        assert_coalesced(
            context,
            &committee,
            Lane::Vote,
            [
                (job(7, vec![vote(0), forged(1)]), &[true, false]),
                (
                    job(8, vec![forged(2), vote(3), vote(4)]),
                    &[false, true, true],
                ),
            ],
        )
        .await;
    });
}

#[test]
fn coalesced_bulk_skips_structural_da_votes_without_shifting_verdicts() {
    deterministic::Runner::default().start(|context| async move {
        let committee = Committee::<FnDsa>::builder(40, 6).build();
        let chain = ChainId::new(0);
        let valid = committee.signed_block(chain, Sha256::hash(&[b"valid"]));
        let forged = SignedTransactionBlock::new(
            committee.transaction_header(chain, Sha256::hash(&[b"other"])),
            valid.attestation().clone(),
        );
        let da = |signer| {
            Artifact::DaVote(committee.da_vote(Participant::new(signer), valid.header().clone()))
        };
        let first = job(7, vec![da(0), Artifact::TransactionBlock(forged)]);
        let second = job(8, vec![Artifact::TransactionBlock(valid.clone()), da(1)]);
        assert_coalesced(
            context,
            &committee,
            Lane::Bulk,
            [(first, &[true, false]), (second, &[true, true])],
        )
        .await;
    });
}

/// Records the parent span name of every verifier worker span.
#[derive(Clone, Default)]
struct VerificationSpans(Arc<Mutex<Vec<Option<&'static str>>>>);

impl<S> tracing_subscriber::Layer<S> for VerificationSpans
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
{
    fn on_new_span(
        &self,
        attrs: &tracing::span::Attributes<'_>,
        id: &tracing::span::Id,
        ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        if attrs.metadata().name() == "multimmit.batcher.verify" {
            self.0.lock().push(
                ctx.span(id)
                    .unwrap()
                    .parent()
                    .map(|span| span.metadata().name()),
            );
        }
    }
}

#[test]
fn verification_dispatch_wait_is_observed_when_first_polled() {
    deterministic::Runner::default().start(|context| async move {
        let committee = Committee::<FnDsa>::builder(40, 6).build();
        let (mut verifier, _) = verifier(context.child("batcher"), &committee);
        let artifact = Artifact::Vqc(committee.vqc(View::new(1)));
        let job = job(0, vec![artifact]);
        let verification = verifier.verification(
            Sequential,
            Message {
                issued_at: context.current(),
                span: Span::none(),
                round: Round::new(committee.config.epoch(), View::new(1)),
                job,
            },
        );

        // Submission waits for the first poll, so the wait before it counts as dispatch time.
        context.sleep(Duration::from_millis(125)).await;
        assert!(
            context
                .encode()
                .contains("verification_dispatch_wait_count 0\n")
        );

        // Polling submits the job, so dispatch covers the whole wait.
        let (_, result) = verification.await;
        assert!(
            result
                .unwrap()
                .verdicts()
                .iter()
                .all(|verdict| verdict.valid())
        );
        let encoded = context.encode();
        assert!(
            encoded.contains("verification_dispatch_wait_count 1\n"),
            "{encoded}"
        );
        assert!(
            encoded.contains("verification_dispatch_wait_sum 0.125\n"),
            "{encoded}"
        );
    });
}

#[test]
fn verification_trace_levels_preserve_round_prerequisites() {
    for level in [tracing::Level::INFO, tracing::Level::DEBUG] {
        let spans = VerificationSpans::default();
        let subscriber = tracing_subscriber::registry()
            .with(spans.clone())
            .with(tracing_subscriber::filter::LevelFilter::from_level(level));
        tracing::subscriber::with_default(subscriber, || {
            deterministic::Runner::default().start(|context| async move {
                let committee = Committee::<FnDsa>::builder(40, 6).build();
                let (mut verifier, _) = verifier(context.child("batcher"), &committee);
                let proposal = committee.leader_block(View::new(1));
                let bulk = Artifact::TransactionBlock(
                    committee.signed_block(ChainId::new(0), Sha256::hash(&[b"bulk"])),
                );
                let cases = vec![
                    vec![bulk.clone()],
                    vec![Artifact::LeaderBlock(proposal.clone())],
                    vec![Artifact::Vote(
                        committee.vote(Participant::new(0), &proposal),
                    )],
                    vec![Artifact::Vqc(committee.vqc(View::new(1)))],
                    vec![Artifact::Lqc(committee.lqc(View::new(1)))],
                    vec![
                        bulk,
                        Artifact::NoVote(committee.novote(Participant::new(0), View::new(1))),
                    ],
                ];

                // Only the bulk job in case zero traces below info level. Every worker span is a
                // child of the round span, and each completion hands the round span back.
                let root = info_span!(parent: None, "test.round");
                for (index, artifacts) in cases.into_iter().enumerate() {
                    let job = job(index as u64, artifacts);
                    let before = spans.0.lock().len();
                    let (completion_parent, result) = verifier
                        .verification(
                            Sequential,
                            Message {
                                issued_at: context.current(),
                                span: root.clone(),
                                round: Round::new(committee.config.epoch(), View::new(1)),
                                job,
                            },
                        )
                        .await;
                    assert!(
                        result
                            .unwrap()
                            .verdicts()
                            .iter()
                            .all(|verdict| verdict.valid())
                    );
                    assert_eq!(completion_parent.id(), root.id());
                    let recorded = spans.0.lock();
                    let visible = index != 0 || level == tracing::Level::DEBUG;
                    assert_eq!(
                        recorded.len() - before,
                        usize::from(visible),
                        "case {index} at {level} must record a worker span exactly when visible"
                    );
                    if visible {
                        assert_eq!(recorded.last(), Some(&Some("test.round")));
                    }
                }
            });
        });
    }
}

#[test]
fn verified_votes_keep_one_vote_and_novote_per_signer_in_a_window() {
    let committee = Committee::<FnDsa>::builder(7, 6).build();
    let vote = |view: u64, signer: usize| {
        Arc::new(Artifact::<FnDsa, Digest>::Vote(committee.vote(
            Participant::from_usize(signer),
            &committee.leader_block(View::new(view)),
        )))
    };
    let novote = |view: u64, signer: usize| {
        Arc::new(Artifact::<FnDsa, Digest>::NoVote(
            committee.novote(Participant::from_usize(signer), View::new(view)),
        ))
    };
    let mut cache = VerifiedVotes::<FnDsa, Digest>::new(6);

    // A verified future vote cannot move the local retention window.
    cache.advance(View::new(5));
    cache.record(&vote(22, 0));
    assert!(cache.known(View::new(22)).is_empty());

    // One signer sends more copies of its messages than the view has places. It keeps the first
    // of each kind, and every other signer still finds its own place.
    let first = vote(5, 5);
    cache.record(&first);
    for _ in 0..12 {
        cache.record(&vote(5, 5));
        cache.record(&novote(5, 5));
    }
    for signer in 0..5 {
        cache.record(&vote(5, signer));
    }
    let known = cache.known(View::new(5));
    assert_eq!(known.len(), 7);
    assert!(known.iter().any(|held| Arc::ptr_eq(held, &first)));
    assert!(cache.known(View::new(6)).is_empty());

    // A late completion from a future view must not evict current entries either.
    cache.record(&vote(22, 1));
    assert_eq!(cache.known(View::new(5)).len(), 7);

    // Sixteen views of local progress keep view 5. One more view evicts it.
    cache.advance(View::new(21));
    cache.record(&vote(21, 0));
    assert_eq!(cache.known(View::new(5)).len(), 7);
    cache.advance(View::new(22));
    cache.advance(View::new(5));
    cache.record(&vote(5, 0));
    assert!(cache.known(View::new(5)).is_empty());
    assert_eq!(cache.known(View::new(21)).len(), 1);
}

#[test]
fn a_panicked_worker_is_fatal() {
    deterministic::Runner::default().start(|context| async move {
        let voter_context = context.child("voter");
        let (voter, _inbox) = voter::Mailbox::<ed25519::PublicKey, FnDsa, Digest>::new(
            &voter_context,
            &context,
            NonZeroUsize::MIN,
            NonZeroUsize::MIN,
        );
        let Endpoints { completions, .. } = voter.into_endpoints();
        assert!(matches!(
            deliver(&completions, (Span::none(), Err(WorkerPanicked))),
            Err(Fatal::WorkerPanicked(_))
        ));
    });
}
