//! Structured certificate transcripts with real signatures and adversarial composition.

use crate::{
    multimmit::{
        fuzz::ByteSchedule,
        mocks::{Committee, Fixture, FnDsa, MlDsa},
        scheme::Verified,
        types::{
            Artifact, DigestedLeader, Extension, LeaderBlock, Lqc, PathLimits, Position,
            ViewMessage, Vote, VoteBody, Vqc,
        },
    },
    types::{Participant, View},
};
use commonware_cryptography::{Hasher, Sha256, sha256::Digest};
use commonware_cryptography_fn_dsa::FnDsa1024;
use commonware_parallel::Sequential;
use commonware_utils::{TestRng, test_rng};
use std::collections::BTreeSet;

fn committee<S: Fixture>() -> Committee<S> {
    Committee::builder(914, 6)
        .limits(PathLimits::new(2, 2))
        .build()
}

thread_local! {
    // Reuse one committee per parameter set across fuzz inputs on this thread.
    static ML_DSA_65: Committee<MlDsa> = committee();
    static FN_DSA_512: Committee<FnDsa> = committee();
    static FN_DSA_1024: Committee<FnDsa<FnDsa1024>> = committee();
}

/// Runs the campaigns selected by the first input byte.
pub(crate) fn exercise(input: &[u8]) {
    let selector = input.first().copied().unwrap_or(0);
    if selector % 8 == 7 {
        crate::multimmit::epoch::fuzz::exercise(input);
        return;
    }
    match selector % 2 {
        0 => FN_DSA_512.with(|committee| campaign(committee, input)),
        _ => FN_DSA_1024.with(|committee| campaign(committee, input)),
    }

    // Replay a subset under ML-DSA as well, so every existing corpus entry keeps exercising its
    // original suite.
    if selector % 8 == 6 {
        ML_DSA_65.with(|committee| campaign(committee, input));
    }
}

/// A generated view message with the facts the oracle tracks about it.
///
/// The oracle records these facts at generation, independently of compact tally reconstruction
/// and signature verification. Identity, context, and designation are separate quorum conditions.
#[derive(Clone)]
struct Term<S: Fixture> {
    message: ViewMessage<S, Digest>,
    identity: usize,
    designated: bool,
    same_round: bool,
    authentic: bool,
}

/// Returns whether the oracle expects a V-QC over `terms` to assemble.
fn acceptable<S: Fixture>(terms: &[Term<S>], quorum: usize, designation: usize, n: usize) -> bool {
    let identities: BTreeSet<_> = terms.iter().map(|term| term.identity).collect();
    (quorum..=n).contains(&terms.len())
        && identities.len() == terms.len()
        && terms.iter().filter(|term| term.designated).count() >= designation
        && terms.iter().all(|term| term.same_round && term.authentic)
}

fn body<S: Fixture>(
    committee: &Committee<S>,
    leader: &LeaderBlock<S, Digest>,
    marker: usize,
) -> VoteBody<Digest> {
    let codec = committee.codec();
    let mut extensions = vec![Extension::empty(); codec.chains()];
    let chain = marker % codec.chains();
    let payloads = (0..marker % 3)
        .map(|offset| Sha256::hash(&[&marker.to_le_bytes(), &offset.to_le_bytes()]))
        .collect();
    extensions[chain] = Extension::new(payloads, codec.extension_bound()).unwrap();
    VoteBody::for_leader(
        DigestedLeader::new::<Sha256>(leader),
        vec![Position::new(0); codec.chains()],
        extensions,
        codec,
    )
    .unwrap()
}

const fn known<S: Fixture>(message: &ViewMessage<S, Digest>) -> Verified<'_, S, Digest> {
    match message {
        ViewMessage::Vote(vote) => Verified::Vote(vote),
        ViewMessage::NoVote(vote) => Verified::NoVote(vote),
    }
}

fn campaign<S: Fixture>(committee: &Committee<S>, input: &[u8]) {
    let codec = committee.codec();
    let mut schedule = ByteSchedule::padded(input.get(1..).unwrap_or_default());
    let rounds = 1 + schedule.index() % 3;
    let mut rng = TestRng::new(971);
    let mut parent = None;
    let mut previous = Vec::new();
    for step in 0..rounds {
        // Build this view's leader block and an alternate that differs only in its history.
        let view = 1 + step as u64;
        let signed = parent.as_ref().map_or_else(
            || committee.leader_block(View::new(view)),
            |parent| committee.leader_block_with_parent(View::new(view), parent),
        );
        let leader = signed.block();
        let alternate = LeaderBlock::new(
            leader.round(),
            leader.parent(),
            Sha256::hash(&[b"alternate history", &view.to_le_bytes()]),
            leader.proposals().to_vec(),
            codec,
        )
        .unwrap();

        // Sign view messages from between a view quorum and every participant, starting at a
        // scheduled rotation. The first `designation_quorum` messages vote for the leader. Each of
        // the rest votes for the leader, votes for the alternate, or abstains.
        let count = codec.view_quorum()
            + schedule.index() % (codec.participants() - codec.view_quorum() + 1);
        let rotation = schedule.index() % codec.participants();
        let mut terms = Vec::new();
        for index in 0..count {
            let identity = (index + rotation) % codec.participants();
            let kind = if index < codec.designation_quorum() {
                0
            } else {
                schedule.index() % 3
            };
            let message = match kind {
                0 | 1 => ViewMessage::Vote(
                    committee.signers[identity]
                        .sign_vote(body(
                            committee,
                            if kind == 0 { leader } else { &alternate },
                            schedule.index(),
                        ))
                        .unwrap(),
                ),
                _ => ViewMessage::NoVote(
                    committee.novote(Participant::from_usize(identity), View::new(view)),
                ),
            };
            terms.push(Term {
                message,
                identity,
                designated: kind == 0,
                same_round: true,
                authentic: true,
            });
        }

        // The generated terms satisfy the oracle and assemble into a V-QC that verifies.
        assert!(acceptable(
            &terms,
            codec.view_quorum(),
            codec.designation_quorum(),
            codec.participants(),
        ));
        let messages: Vec<_> = terms.iter().map(|term| term.message.clone()).collect();
        let vqc = committee
            .verifier
            .assemble_vqc::<_, Sha256, _>(&mut test_rng(), leader.clone(), &messages, &Sequential)
            .unwrap();
        assert!(
            committee
                .verifier
                .verify_vqc::<_, Sha256, _>(&mut rng, &vqc, &Sequential)
                .is_some()
        );

        // Every invocation includes both valid reorderings and invalid authority claims.
        for mutation in 0..7 {
            let mut hostile = terms.clone();
            let index = schedule.index() % hostile.len();
            match mutation {
                0 => hostile.rotate_left(index),
                1 => hostile.reverse(),
                2 => {
                    // Keep quorum size and designated support sufficient, isolating identity.
                    let last = hostile.len() - 1;
                    hostile[last] = hostile[index % codec.designation_quorum()].clone();
                }
                3 => {
                    hostile.truncate(codec.view_quorum() - 1);
                }
                4 => {
                    let index = codec.designation_quorum()
                        + index % (hostile.len() - codec.designation_quorum());
                    hostile[index].message = ViewMessage::NoVote(committee.novote(
                        Participant::from_usize(hostile[index].identity),
                        View::new(view + 100),
                    ));
                    hostile[index].same_round = false;
                    hostile[index].designated = false;
                }
                5 => {
                    for term in &mut hostile {
                        term.message = ViewMessage::NoVote(
                            committee
                                .novote(Participant::from_usize(term.identity), View::new(view)),
                        );
                        term.designated = false;
                    }
                }
                _ => {
                    let wrong = committee.signers[hostile[index].identity]
                        .sign_vote(body(committee, &alternate, schedule.index()))
                        .unwrap();
                    hostile[index].message = ViewMessage::Vote(Vote::new(
                        body(committee, leader, schedule.index()),
                        wrong.attestation().clone(),
                    ));
                    hostile[index].designated = true;
                    hostile[index].authentic = false;
                }
            }
            let expected = acceptable(
                &hostile,
                codec.view_quorum(),
                codec.designation_quorum(),
                codec.participants(),
            );
            assert_eq!(
                expected,
                mutation < 2,
                "only reorderings must satisfy the oracle: mutation {mutation}"
            );
            let hostile_messages: Vec<_> = hostile.into_iter().map(|term| term.message).collect();
            let assembled = committee.verifier.assemble_vqc::<_, Sha256, _>(
                &mut test_rng(),
                leader.clone(),
                &hostile_messages,
                &Sequential,
            );
            assert_eq!(
                assembled.is_ok(),
                expected,
                "V-QC assembly must match the oracle for mutation {mutation}"
            );
            if let Ok(certificate) = assembled {
                assert_eq!(
                    certificate, vqc,
                    "message order must not change the canonical certificate"
                );
            }
        }

        // An L-QC assembles from a view quorum of votes, but not with a duplicate signer or under
        // the alternate leader.
        let votes: Vec<_> = (0..codec.view_quorum())
            .map(|index| {
                committee.signers[(index + rotation) % codec.participants()]
                    .sign_vote(body(committee, leader, schedule.index()))
                    .unwrap()
            })
            .collect();
        let lqc = committee
            .verifier
            .assemble_lqc::<_, Sha256, _>(&mut test_rng(), leader.clone(), &votes, &Sequential)
            .unwrap();
        let mut duplicate = votes.clone();
        duplicate[0] = duplicate[1].clone();
        assert!(
            committee
                .verifier
                .assemble_lqc::<_, Sha256, _>(
                    &mut test_rng(),
                    leader.clone(),
                    &duplicate,
                    &Sequential
                )
                .is_err()
        );
        assert!(
            committee
                .verifier
                .assemble_lqc::<_, Sha256, _>(
                    &mut test_rng(),
                    alternate.clone(),
                    &votes,
                    &Sequential
                )
                .is_err()
        );

        // A bundle from another round, or a genuine bundle under the alternate leader, keeps a
        // valid structure but must fail verification, even when every term is known.
        let donor = committee.vqc(View::new(view + 100));
        let forged_vqc = Vqc::new(
            leader.clone(),
            vqc.tally().clone(),
            vqc.novoters().clone(),
            vqc.conflicting_votes().to_vec(),
            donor.bundle().clone(),
            codec,
        )
        .unwrap();
        let forged_lqc = Lqc::new(
            leader.clone(),
            lqc.tally().clone(),
            donor.bundle().clone(),
            codec,
        )
        .unwrap();
        let context_vqc = Vqc::new(
            alternate.clone(),
            vqc.tally().clone(),
            vqc.novoters().clone(),
            vqc.conflicting_votes().to_vec(),
            vqc.bundle().clone(),
            codec,
        )
        .unwrap();
        let context_lqc =
            Lqc::new(alternate, lqc.tally().clone(), lqc.bundle().clone(), codec).unwrap();
        let artifacts = [
            &Artifact::Vqc(vqc.clone()),
            &Artifact::Lqc(lqc),
            &Artifact::Vqc(forged_vqc),
            &Artifact::Lqc(forged_lqc),
            &Artifact::Vqc(context_vqc),
            &Artifact::Lqc(context_lqc),
        ];
        let expected = [true, true, false, false, false, false];
        assert_eq!(
            committee.verifier.verify_artifacts::<_, Sha256, _>(
                &mut rng,
                &artifacts,
                &[],
                &Sequential
            ),
            expected
        );

        // Every message signed so far verifies on its own.
        let mut authenticated = messages;
        authenticated.extend(votes.into_iter().map(ViewMessage::Vote));
        authenticated.extend(previous.iter().cloned());
        for message in &authenticated {
            assert!(match message {
                ViewMessage::Vote(vote) => committee.verifier.verify_vote::<_, Sha256, _>(
                    &mut test_rng(),
                    vote,
                    &Sequential
                ),
                ViewMessage::NoVote(vote) =>
                    committee
                        .verifier
                        .verify_novote(&mut test_rng(), vote, &Sequential),
            });
        }

        // Reusing any subset or ordering of these verified messages must preserve the verdicts.
        for cache_mode in 0..4 {
            let mut cache: Vec<_> = authenticated
                .iter()
                .enumerate()
                .filter(|(index, _)| cache_mode != 1 || index % 2 == 0)
                .map(|(_, message)| known(message))
                .collect();
            match cache_mode {
                0 => cache.clear(),
                2 => {
                    cache.reverse();
                }
                3 => {
                    cache.extend(authenticated.iter().map(known));
                }
                _ => {}
            }
            let caches = vec![cache.as_slice(); artifacts.len()];
            assert_eq!(
                committee.verifier.verify_artifacts::<_, Sha256, _>(
                    &mut rng,
                    &artifacts,
                    &caches,
                    &Sequential
                ),
                expected,
                "known messages must not change verdicts in cache mode {cache_mode}"
            );
        }
        previous = authenticated;
        parent = Some(vqc);
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn structured_artifact_campaign() {
        for seed in 0u8..12 {
            let input: Vec<_> = (0u8..96)
                .map(|offset| seed.wrapping_add(offset.wrapping_mul(37)))
                .collect();
            super::exercise(&input);
        }
    }
}
