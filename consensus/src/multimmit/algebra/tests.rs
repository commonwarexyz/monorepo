//! Ancestry, safe-tip, final-tip, and pool algebra tests.

use super::{
    Error,
    path::{PathIndex, ProposalPaths, VotePaths},
    reference::*,
    tips::{FinalTips, PoolExtractor, PreparedVotes, Tips},
};
use crate::{
    multimmit::{
        mocks::{FnDsa, keys},
        types::{
            Anchor, BlockRef, CertificateId, ChainId, ChainProposal, CodecConfig, DaCertificate,
            DigestedLeader, Extension, LeaderBlock, PathLimits, Position, TransactionBlockHeader,
            VoteBody,
        },
    },
    types::{Epoch, Height, Participant, Round, View},
};
use arbitrary::Unstructured;
use commonware_cryptography::{Hasher, Sha256, sha256};
use commonware_cryptography_fn_dsa::FnDsa1024;
use commonware_invariants::minifuzz;
use commonware_utils::{Faults, N5f1, TestRng};
use rand::seq::SliceRandom;
use std::{
    collections::{BTreeMap, BTreeSet},
    ops::RangeInclusive,
};

type Digest = sha256::Digest;

fn digest(label: &[u8]) -> Digest {
    Sha256::hash(&[label])
}

pub(super) fn config(participants: usize) -> CodecConfig {
    CodecConfig::new(participants, participants, PathLimits::new(2, 2)).unwrap()
}

pub(super) fn leader(participants: usize) -> LeaderBlock<FnDsa<FnDsa1024>, Digest> {
    let config = config(participants);
    let proposals = (0..participants)
        .map(|index| {
            let chain = ChainId::new(index as u32);
            let anchor = Anchor::Tip(BlockRef::new(
                chain,
                Height::zero(),
                digest(format!("anchor-{index}").as_bytes()),
            ));
            let payloads = (0..2)
                .map(|position| digest(format!("proposal-{index}-{position}").as_bytes()))
                .collect();
            ChainProposal::new(chain, anchor, payloads, config.pipeline_depth()).unwrap()
        })
        .collect();
    LeaderBlock::new(
        Round::new(Epoch::new(7), View::new(1)),
        CertificateId::new(digest(b"parent")),
        digest(b"history"),
        proposals,
        config,
    )
    .unwrap()
}

fn vote(
    leader: &LeaderBlock<FnDsa<FnDsa1024>, Digest>,
    position: u32,
    extension: &[&[u8]],
    config: CodecConfig,
) -> VoteBody<Digest> {
    vote_with_digests(
        leader,
        position,
        extension.iter().map(|payload| digest(payload)).collect(),
        config,
    )
}

fn vote_with_digests(
    leader: &LeaderBlock<FnDsa<FnDsa1024>, Digest>,
    position: u32,
    extension: Vec<Digest>,
    config: CodecConfig,
) -> VoteBody<Digest> {
    let mut positions = vec![Position::new(2); config.chains()];
    positions[0] = Position::new(position);
    let mut extensions = vec![Extension::empty(); config.chains()];
    extensions[0] = Extension::new(extension, config.extension_bound()).unwrap();
    VoteBody::for_leader(
        DigestedLeader::new::<Sha256>(leader),
        positions,
        extensions,
        config,
    )
    .unwrap()
}

fn application_digests(
    leader: &LeaderBlock<FnDsa<FnDsa1024>, Digest>,
    position: u32,
    payloads: Vec<u8>,
) -> Vec<Digest> {
    let chain = ChainId::new(0);
    let proposals = ProposalPaths::new::<Sha256, FnDsa<FnDsa1024>>(leader).unwrap();
    let mut parent = proposals.block(chain, Position::new(position)).unwrap();
    payloads
        .into_iter()
        .map(|payload| {
            let next_height = parent.height().get().checked_add(1).unwrap();
            let epoch = leader.round().epoch().get().to_be_bytes();
            let chain = chain.get().to_be_bytes();
            let height = next_height.to_be_bytes();
            let payload = [payload];
            let digest = Sha256::hash(&[
                b"_COMMONWARE_CONSENSUS_MULTIMMIT_TEST_APPLICATION_BLOCK",
                &epoch,
                &chain,
                &height,
                parent.digest().as_ref(),
                &payload,
            ]);
            parent = BlockRef::new(parent.chain(), Height::new(next_height), digest);
            digest
        })
        .collect()
}

fn reference_safe(
    leader: &LeaderBlock<FnDsa<FnDsa1024>, Digest>,
    votes: &[VoteBody<Digest>],
    config: CodecConfig,
) -> Vec<BlockRef<Digest>> {
    let (ordering, votes) = reference_votes(leader, votes);
    ordering.safe(&votes, config)
}

fn reference_votes(
    leader: &LeaderBlock<FnDsa<FnDsa1024>, Digest>,
    votes: &[VoteBody<Digest>],
) -> (ReferenceOrdering, Vec<ReferenceVote>) {
    let anchors = leader
        .proposals()
        .iter()
        .map(|proposal| proposal.anchor().block_ref::<Sha256>())
        .collect::<Vec<_>>();
    let mut ordering = ReferenceOrdering::new(leader, &anchors);
    let votes = indexed(votes)
        .map(|(signer, body)| (signer, body.clone()))
        .collect::<Vec<_>>();
    let votes = ordering.materialize(leader, &votes);
    (ordering, votes)
}

fn reference_final(
    leader: &LeaderBlock<FnDsa<FnDsa1024>, Digest>,
    votes: &[VoteBody<Digest>],
    config: CodecConfig,
) -> (Vec<BlockRef<Digest>>, Vec<Position>, Vec<bool>) {
    let (ordering, votes) = reference_votes(leader, votes);
    let tips = ordering.final_tips(&votes, config);
    (tips.blocks, tips.positions, tips.settled)
}

fn indexed(votes: &[VoteBody<Digest>]) -> impl Iterator<Item = (Participant, &VoteBody<Digest>)> {
    votes
        .iter()
        .enumerate()
        .map(|(index, vote)| (Participant::new(index as u32), vote))
}

fn attributed(
    votes: &[(Participant, VoteBody<Digest>)],
) -> impl Iterator<Item = (Participant, &VoteBody<Digest>)> {
    votes.iter().map(|(signer, vote)| (*signer, vote))
}

#[test]
fn proposal_and_vote_paths_reconstruct_exact_headers() {
    let config = config(6);
    let leader = leader(6);
    let proposals = ProposalPaths::new::<Sha256, FnDsa<FnDsa1024>>(&leader).unwrap();
    let body = vote(&leader, 1, &[b"extension"], config);
    let paths = VotePaths::new::<Sha256, FnDsa<FnDsa1024>>(
        DigestedLeader::new::<Sha256>(&leader),
        &proposals,
        &body,
    )
    .unwrap();
    let mut ancestry = PathIndex::default();
    proposals.index(&mut ancestry).unwrap();
    paths.index_extensions(&mut ancestry).unwrap();
    let chain = paths.extension(ChainId::new(0)).unwrap();

    assert_eq!(chain.len(), 2);
    assert_eq!(
        chain[0],
        proposals.block(ChainId::new(0), Position::new(1)).unwrap()
    );
    assert_eq!(chain[1].height(), Height::new(2));
    assert_ne!(
        chain[1],
        proposals.block(ChainId::new(0), Position::new(2)).unwrap()
    );
}

#[test]
fn extension_ancestry_matches_full_vote_paths() {
    let config = config(6);
    for leader in [leader(6), cross_certificate_leader(6, 0, false).leader] {
        let proposals = ProposalPaths::new::<Sha256, FnDsa<FnDsa1024>>(&leader).unwrap();
        for position in 0..=2 {
            let bodies = [
                vote(&leader, position, &[], config),
                vote(&leader, position, &[b"shared"], config),
                vote(&leader, position, &[b"shared", b"child"], config),
                vote(&leader, position, &[b"fork"], config),
            ];
            let mut full = PathIndex::default();
            proposals.index(&mut full).unwrap();
            let mut extensions = full.clone();
            let (_, reference) = reference_votes(&leader, &bodies);
            for (body, reference) in bodies.iter().zip(&reference) {
                let paths = VotePaths::new::<Sha256, FnDsa<FnDsa1024>>(
                    DigestedLeader::new::<Sha256>(&leader),
                    &proposals,
                    body,
                )
                .unwrap();
                for path in reference.paths.iter().take(config.chains()) {
                    full.insert(path).unwrap();
                }
                paths.validate_extensions(&extensions).unwrap();
                paths.index_extensions(&mut extensions).unwrap();
                assert_eq!(extensions, full);
            }
            let prepared = PreparedVotes::new::<Sha256, FnDsa<FnDsa1024>, _>(
                &leader,
                bodies
                    .iter()
                    .enumerate()
                    .map(|(signer, body)| (Participant::new(signer as u32), body)),
                config,
            )
            .unwrap();
            assert_eq!(prepared.ancestry().unwrap(), full);
        }
    }
}

#[test]
fn conflicting_extension_prevalidation_does_not_mutate_ancestry() {
    let config = config(6);
    let leader = leader(6);
    let proposals = ProposalPaths::new::<Sha256, FnDsa<FnDsa1024>>(&leader).unwrap();
    let positions = vec![Position::new(1); config.chains()];
    let mut extensions = vec![Extension::empty(); config.chains()];
    extensions[0] = Extension::new(vec![digest(b"valid")], config.extension_bound()).unwrap();
    extensions[1] = Extension::new(
        vec![digest(b"first"), digest(b"conflicting")],
        config.extension_bound(),
    )
    .unwrap();
    let body = VoteBody::for_leader(
        DigestedLeader::new::<Sha256>(&leader),
        positions,
        extensions,
        config,
    )
    .unwrap();
    let paths = VotePaths::new::<Sha256, FnDsa<FnDsa1024>>(
        DigestedLeader::new::<Sha256>(&leader),
        &proposals,
        &body,
    )
    .unwrap();

    // Plant a different parent for the second block of chain 1's extension.
    let suffix = paths.extension(ChainId::new(1)).unwrap();
    let mut ancestry = PathIndex::default();
    proposals.index(&mut ancestry).unwrap();
    ancestry
        .insert_parent(
            suffix[2],
            BlockRef::new(
                suffix[1].chain(),
                suffix[1].height(),
                digest(b"wrong parent"),
            ),
        )
        .unwrap();

    // Neither validation nor insertion changes the index on conflict.
    let before = ancestry.clone();
    assert_eq!(
        paths.validate_extensions(&ancestry),
        Err(Error::ConflictingAncestry)
    );
    assert_eq!(ancestry, before);
    assert_eq!(ancestry.insert(suffix), Err(Error::ConflictingAncestry));
    assert_eq!(ancestry, before);
}

#[test]
fn ancestry_parent_entry_preserves_existing_edges() {
    let parent = BlockRef::new(ChainId::new(0), Height::zero(), digest(b"parent"));
    let child = BlockRef::new(ChainId::new(0), Height::new(1), digest(b"child"));
    let mut ancestry = PathIndex::default();
    ancestry.insert_parent(child, parent).unwrap();

    // Reinserting the same edge succeeds.
    let before = ancestry.clone();
    ancestry.insert_parent(child, parent).unwrap();

    // A different parent digest, chain, or height is rejected and leaves the index unchanged.
    for (replacement, error) in [
        (
            BlockRef::new(parent.chain(), parent.height(), digest(b"other")),
            Error::ConflictingAncestry,
        ),
        (
            BlockRef::new(ChainId::new(1), parent.height(), parent.digest()),
            Error::Vote,
        ),
        (
            BlockRef::new(parent.chain(), Height::new(1), parent.digest()),
            Error::Vote,
        ),
    ] {
        assert_eq!(ancestry.insert_parent(child, replacement), Err(error));
        assert_eq!(ancestry, before);
    }
}

#[test]
fn safe_tips_apply_position_rank_and_branch_aware_carry() {
    let config = config(7);
    let leader = leader(7);
    let votes = [
        vote(&leader, 2, &[b"a"], config),
        vote(&leader, 2, &[b"a"], config),
        vote(&leader, 2, &[b"a"], config),
        vote(&leader, 2, &[b"b"], config),
        vote(&leader, 2, &[b"b"], config),
        vote(&leader, 2, &[b"b"], config),
    ];
    let tips =
        Tips::from_votes::<Sha256, FnDsa<FnDsa1024>, _>(&leader, indexed(&votes), config).unwrap();
    let proposals = ProposalPaths::new::<Sha256, FnDsa<FnDsa1024>>(&leader).unwrap();
    let leader_digest = leader.digest::<Sha256>();
    let left = VotePaths::new::<Sha256, FnDsa<FnDsa1024>>(
        DigestedLeader::with_digest(&leader, leader_digest),
        &proposals,
        &votes[0],
    )
    .unwrap();
    let right = VotePaths::new::<Sha256, FnDsa<FnDsa1024>>(
        DigestedLeader::with_digest(&leader, leader_digest),
        &proposals,
        &votes[3],
    )
    .unwrap();
    let left = *left.extension(ChainId::new(0)).unwrap().last().unwrap();
    let right = *right.extension(ChainId::new(0)).unwrap().last().unwrap();

    assert_eq!(tips.get(ChainId::new(0)), Some(left.min(right)));
    assert_eq!(tips.blocks().len(), config.chains());
}

#[test]
fn a_single_deep_vote_cannot_move_the_safe_tip() {
    let config = CodecConfig::new(6, 1, PathLimits::new(60_000, 0)).unwrap();
    let chain = ChainId::new(0);
    let anchor = BlockRef::new(chain, Height::zero(), digest(b"anchor"));
    let payloads = vec![digest(b"payload"); config.pipeline_depth()];
    let proposal = ChainProposal::new(
        chain,
        Anchor::Tip(anchor),
        payloads,
        config.pipeline_depth(),
    )
    .unwrap();
    let leader = LeaderBlock::new(
        Round::new(Epoch::new(7), View::new(1)),
        CertificateId::new(digest(b"parent")),
        digest(b"history"),
        vec![proposal],
        config,
    )
    .unwrap();
    // Rank two starts at the anchor. The outlier contributes one distinct
    // candidate at each height, none of which reaches the carry threshold.
    let votes = [60_000, 0, 0, 0, 0].map(|position| vote(&leader, position, &[], config));
    let tips =
        Tips::from_votes::<Sha256, FnDsa<FnDsa1024>, _>(&leader, indexed(&votes), config).unwrap();
    assert_eq!(tips.get(chain), Some(anchor));
}

#[test]
fn safe_tips_use_every_designated_vote_in_a_larger_vqc() {
    let config = config(6);
    let leader = leader(6);
    let votes = [
        vote(&leader, 2, &[], config),
        vote(&leader, 0, &[], config),
        vote(&leader, 0, &[], config),
        vote(&leader, 0, &[], config),
        vote(&leader, 0, &[], config),
        vote(&leader, 2, &[], config),
    ];

    let quorum = Tips::from_votes::<Sha256, FnDsa<FnDsa1024>, _>(
        &leader,
        indexed(&votes[..config.view_quorum()]),
        config,
    )
    .unwrap();
    let complete =
        Tips::from_votes::<Sha256, FnDsa<FnDsa1024>, _>(&leader, indexed(&votes), config).unwrap();

    assert_ne!(quorum, complete);
    assert_eq!(
        complete.get(ChainId::new(0)).unwrap().height(),
        Height::new(2)
    );
}

#[test]
fn final_tips_use_pool_support_and_generalized_settlement() {
    let config = config(7);
    let leader = leader(7);
    let votes = [
        vote(&leader, 2, &[b"x"], config),
        vote(&leader, 2, &[b"x"], config),
        vote(&leader, 2, &[b"x"], config),
        vote(&leader, 2, &[b"x"], config),
        vote(&leader, 2, &[b"x"], config),
        vote(&leader, 2, &[b"x", b"y"], config),
        vote(&leader, 2, &[b"x", b"y"], config),
    ];
    let tips =
        FinalTips::from_pool::<Sha256, FnDsa<FnDsa1024>, _>(&leader, indexed(&votes), config)
            .unwrap();
    let proposals = ProposalPaths::new::<Sha256, FnDsa<FnDsa1024>>(&leader).unwrap();
    let path = VotePaths::new::<Sha256, FnDsa<FnDsa1024>>(
        DigestedLeader::new::<Sha256>(&leader),
        &proposals,
        &votes[0],
    )
    .unwrap();
    let expected = *path.extension(ChainId::new(0)).unwrap().last().unwrap();

    assert_eq!(tips.get(ChainId::new(0)), Some(expected));
    assert_eq!(tips.position(ChainId::new(0)), Some(Position::new(2)));
    assert_eq!(tips.settled(ChainId::new(0)), Some(false));
    assert_eq!(tips.blocks().len(), config.chains());
}

#[test]
fn branch_settlement_tracks_exact_children_of_the_current_final_tip() {
    let config = config(6);
    let leader = leader(6);
    let chain = ChainId::new(0);

    // Each case gives the shared position, each signer's chain 0 extension labels, the expected
    // final tip height, and whether chain 0 settles.
    let cases: &[(u32, &[&[u8]], u64, bool)] = &[
        (2, &[b"a", b"b", b"", b"", b"", b""], 2, true),
        (2, &[b"a", b"a", b"", b"", b"", b""], 2, false),
        (2, &[b"a", b"", b"", b"", b"", b""], 2, true),
        (2, &[b"a", b"b", b"", b"", b""], 2, false),
        (2, &[b"", b"", b"", b"", b""], 2, true),
        (1, &[b"", b"", b"", b"", b"", b""], 1, false),
        (2, &[b"xa", b"xb", b"x", b"x", b"x", b""], 3, true),
        (2, &[b"xa", b"xa", b"x", b"x", b"x", b""], 3, false),
    ];
    for &(position, extensions, height, settled) in cases {
        let votes = extensions
            .iter()
            .map(|extension| {
                vote_with_digests(
                    &leader,
                    position,
                    extension.iter().map(|label| digest(&[*label])).collect(),
                    config,
                )
            })
            .collect::<Vec<_>>();
        let expected =
            FinalTips::from_pool::<Sha256, FnDsa<FnDsa1024>, _>(&leader, indexed(&votes), config)
                .unwrap();
        assert_eq!(expected.get(chain).unwrap().height(), Height::new(height));
        assert_eq!(expected.settled(chain), Some(settled));

        // Every insertion order matches batch extraction at each quorum prefix, and a second vote
        // from a retained signer is ignored.
        for reverse in [false, true] {
            for rotation in 0..votes.len() {
                let mut order = (0..votes.len()).collect::<Vec<_>>();
                order.rotate_left(rotation);
                if reverse {
                    order.reverse();
                }
                let mut pool =
                    PoolExtractor::new::<Sha256, FnDsa<FnDsa1024>>(&leader, config).unwrap();
                let mut retained = Vec::new();
                for signer in order {
                    let participant = Participant::new(signer as u32);
                    assert!(
                        pool.insert::<Sha256, FnDsa<FnDsa1024>>(
                            &leader,
                            participant,
                            &votes[signer]
                        )
                        .unwrap()
                    );
                    retained.push((participant, &votes[signer]));
                    let equivocation = vote(&leader, 2, &[b"equivocation"], config);
                    assert!(
                        !pool
                            .insert::<Sha256, FnDsa<FnDsa1024>>(&leader, participant, &equivocation)
                            .unwrap()
                    );
                    if pool.len() >= config.view_quorum() {
                        assert_eq!(
                            pool.final_tips().unwrap(),
                            FinalTips::from_pool::<Sha256, FnDsa<FnDsa1024>, _>(
                                &leader,
                                retained.iter().copied(),
                                config
                            )
                            .unwrap()
                        );
                    }
                }
                assert_eq!(pool.final_tips().unwrap(), expected);
            }
        }
    }
}

#[test]
fn branch_settlement_excludes_adversarial_future_carry() {
    let config = config(6);
    let leader = leader(6);
    let options = [
        vote(&leader, 2, &[], config),
        vote(&leader, 2, &[b"a"], config),
        vote(&leader, 2, &[b"b"], config),
        vote(&leader, 2, &[b"unknown"], config),
    ];
    for observed in [[1, 2, 0, 0, 0, 0], [1, 0, 0, 0, 0, 0], [0; 6]] {
        for size in [5, 6] {
            let pool = observed[..size]
                .iter()
                .map(|index| options[*index].clone())
                .collect::<Vec<_>>();
            let final_tips = FinalTips::from_pool::<Sha256, FnDsa<FnDsa1024>, _>(
                &leader,
                indexed(&pool),
                config,
            )
            .unwrap();
            if final_tips.settled(ChainId::new(0)) != Some(true) {
                continue;
            }

            // Every V-QC that unseen voters, one faulty signer, and one omitted signer could
            // still form selects the settled final tip as its safe tip.
            for unknown in 0..options.len() {
                for faulty in 0..6 {
                    for replacement in &options {
                        for omitted in 0..6 {
                            let future = (0..6).filter(|signer| *signer != omitted).map(|signer| {
                                let body = if signer == faulty {
                                    replacement
                                } else if signer >= size {
                                    &options[unknown]
                                } else {
                                    &options[observed[signer]]
                                };
                                (Participant::new(signer as u32), body)
                            });
                            let safe = Tips::from_votes::<Sha256, FnDsa<FnDsa1024>, _>(
                                &leader, future, config,
                            )
                            .unwrap();
                            assert_eq!(safe.get(ChainId::new(0)), final_tips.get(ChainId::new(0)));
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn pool_rejects_duplicate_participants() {
    let config = config(6);
    let leader = leader(6);
    let body = vote(&leader, 2, &[], config);
    let duplicate = (0..config.view_quorum()).map(|_| (Participant::new(0), &body));

    assert_eq!(
        FinalTips::from_pool::<Sha256, FnDsa<FnDsa1024>, _>(&leader, duplicate, config),
        Err(Error::Quorum)
    );
}

#[test]
fn extraction_errors_name_the_rejected_input() {
    let config = config(6);
    let leader = leader(6);
    let body = vote(&leader, 2, &[], config);
    let outsider = Participant::new(config.participants() as u32);

    // A leader proposing for six chains does not fit a seven-chain epoch.
    assert!(matches!(
        PoolExtractor::new::<Sha256, FnDsa<FnDsa1024>>(&leader, self::config(7)),
        Err(Error::Leader)
    ));
    assert_eq!(
        FinalTips::from_pool::<Sha256, FnDsa<FnDsa1024>, _>(
            &leader,
            Vec::<(Participant, &VoteBody<Digest>)>::new(),
            self::config(7)
        ),
        Err(Error::Leader)
    );

    // A signer outside the committee is rejected.
    let mut pool = PoolExtractor::new::<Sha256, FnDsa<FnDsa1024>>(&leader, config).unwrap();
    assert_eq!(
        pool.insert::<Sha256, FnDsa<FnDsa1024>>(&leader, outsider, &body),
        Err(Error::Signer)
    );
    assert_eq!(
        FinalTips::from_pool::<Sha256, FnDsa<FnDsa1024>, _>(&leader, [(outsider, &body)], config),
        Err(Error::Signer)
    );

    // Tips out of chain order are rejected.
    let mut blocks = leader
        .proposals()
        .iter()
        .map(|proposal| proposal.anchor().block_ref::<Sha256>())
        .collect::<Vec<_>>();
    assert!(Tips::new(blocks.clone()).is_ok());
    blocks.swap(0, 1);
    assert_eq!(Tips::new(blocks.clone()), Err(Error::ChainOrder));
    let positions = vec![Position::new(0); blocks.len()];
    let settled = vec![false; blocks.len()];
    assert_eq!(
        FinalTips::new(blocks, positions, settled),
        Err(Error::ChainOrder)
    );
}

#[test]
fn incremental_pool_retains_the_first_vote_per_participant() {
    let config = config(6);
    let leader = leader(6);
    let first = vote(&leader, 2, &[b"first"], config);
    let second = vote(&leader, 1, &[b"second"], config);
    let mut pool = PoolExtractor::new::<Sha256, FnDsa<FnDsa1024>>(&leader, config).unwrap();

    assert!(
        pool.insert::<Sha256, FnDsa<FnDsa1024>>(&leader, Participant::new(0), &first)
            .unwrap()
    );
    assert!(
        !pool
            .insert::<Sha256, FnDsa<FnDsa1024>>(&leader, Participant::new(0), &second)
            .unwrap()
    );
    assert_eq!(pool.len(), 1);
}

#[test]
fn final_tip_index_excludes_subquorum_branches() {
    let config = config(6);
    let leader = leader(6);
    let proposals = ProposalPaths::new::<Sha256, FnDsa<FnDsa1024>>(&leader).unwrap();
    let mut pool = PoolExtractor::new::<Sha256, FnDsa<FnDsa1024>>(&leader, config).unwrap();

    for signer in 0..config.view_quorum() {
        let body = vote_with_digests(
            &leader,
            2,
            vec![
                digest(format!("branch-{signer}-1").as_bytes()),
                digest(format!("branch-{signer}-2").as_bytes()),
            ],
            config,
        );
        assert!(
            pool.insert::<Sha256, FnDsa<FnDsa1024>>(
                &leader,
                Participant::new(signer as u32),
                &body,
            )
            .unwrap()
        );
    }

    assert_eq!(
        pool.retained_support_entries(),
        config.view_quorum() * config.extension_bound()
    );
    assert_eq!(pool.final_tip_candidates(), 0);
    assert_eq!(
        pool.final_tips().unwrap().get(ChainId::new(0)),
        Some(proposals.block(ChainId::new(0), Position::new(2)).unwrap())
    );
}

#[test]
fn partial_position_extensions_share_proposal_ancestry_and_support() {
    let config = config(6);
    let leader = leader(6);
    let chain = ChainId::new(0);
    let child = digest(b"shared-child");
    for full_positions in [1, 4] {
        let votes = (0..config.participants())
            .map(|signer| {
                if signer < full_positions {
                    vote_with_digests(&leader, 2, vec![child], config)
                } else {
                    vote_with_digests(
                        &leader,
                        1,
                        vec![leader.proposals()[0].payloads()[1], child],
                        config,
                    )
                }
            })
            .collect::<Vec<_>>();

        // Batch ancestry matches the reference.
        let (ordering, reference) = reference_votes(&leader, &votes);
        let prepared =
            PreparedVotes::new::<Sha256, FnDsa<FnDsa1024>, _>(&leader, indexed(&votes), config)
                .unwrap();
        let ancestry = prepared.ancestry().unwrap();
        let mut expected_ancestry = PathIndex::default();
        for (child, parent) in &ordering.parents {
            expected_ancestry.insert_parent(*child, *parent).unwrap();
        }
        assert_eq!(ancestry, expected_ancestry);

        // Safe tips of the largest V-QC prefix match the reference.
        let designated = &votes[..config.vqc_max_messages()];
        let safe =
            Tips::from_votes::<Sha256, FnDsa<FnDsa1024>, _>(&leader, indexed(designated), config)
                .unwrap();
        assert_eq!(safe.blocks(), reference_safe(&leader, designated, config));
        assert_eq!(safe.get(chain).unwrap().height(), Height::new(3));

        // Incremental and batch final tips match the reference at every quorum prefix, in both
        // insertion orders.
        for reverse in [false, true] {
            let mut order = (0..votes.len()).collect::<Vec<_>>();
            if reverse {
                order.reverse();
            }
            let mut pool = PoolExtractor::new::<Sha256, FnDsa<FnDsa1024>>(&leader, config).unwrap();
            let mut retained = Vec::new();
            for signer in order {
                pool.insert::<Sha256, FnDsa<FnDsa1024>>(
                    &leader,
                    Participant::new(signer as u32),
                    &votes[signer],
                )
                .unwrap();
                retained.push(reference[signer].clone());
                if pool.len() < config.view_quorum() {
                    continue;
                }
                let expected = ordering.final_tips(&retained, config);
                let expected =
                    FinalTips::new(expected.blocks, expected.positions, expected.settled).unwrap();
                assert_eq!(pool.final_tips().unwrap(), expected);
                assert_eq!(
                    FinalTips::from_pool::<Sha256, FnDsa<FnDsa1024>, _>(
                        &leader,
                        retained
                            .iter()
                            .map(|vote| (vote.signer, &votes[usize::from(vote.signer)])),
                        config,
                    )
                    .unwrap(),
                    expected
                );
            }
            let final_tips = pool.final_tips().unwrap();
            assert_eq!(
                final_tips.get(chain).unwrap().height(),
                Height::new(if full_positions == 4 { 3 } else { 1 })
            );
            assert_eq!(final_tips.settled(chain), Some(full_positions == 4));
        }
    }
}

#[test]
fn cached_final_tip_matches_every_branch_prefix() {
    for participants in [6, 7, 11] {
        let config = config(participants);
        let leader = leader(participants);
        let shared = digest(b"shared-child");
        let other = digest(b"other-child");
        for partial_forks in [false, true] {
            let votes = (0..participants)
                .map(|signer| {
                    if signer < config.view_quorum() - 1 {
                        vote_with_digests(&leader, 2, vec![shared], config)
                    } else if signer == config.view_quorum() - 1 {
                        vote_with_digests(
                            &leader,
                            1,
                            vec![
                                if partial_forks {
                                    digest(b"fork-below-tip")
                                } else {
                                    leader.proposals()[0].payloads()[1]
                                },
                                shared,
                            ],
                            config,
                        )
                    } else {
                        vote_with_digests(&leader, 2, vec![other], config)
                    }
                })
                .collect::<Vec<_>>();
            for reverse in [false, true] {
                for rotation in 0..participants {
                    let mut order = (0..participants).collect::<Vec<_>>();
                    order.rotate_left(rotation);
                    if reverse {
                        order.reverse();
                    }
                    let mut pool =
                        PoolExtractor::new::<Sha256, FnDsa<FnDsa1024>>(&leader, config).unwrap();
                    let mut retained = Vec::new();
                    for signer in order {
                        let participant = Participant::new(signer as u32);
                        assert!(
                            pool.insert::<Sha256, FnDsa<FnDsa1024>>(
                                &leader,
                                participant,
                                &votes[signer]
                            )
                            .unwrap()
                        );
                        retained.push((participant, &votes[signer]));
                        if pool.len() >= config.view_quorum() {
                            assert_eq!(
                                pool.final_tips().unwrap(),
                                FinalTips::from_pool::<Sha256, FnDsa<FnDsa1024>, _>(
                                    &leader,
                                    retained.iter().copied(),
                                    config,
                                )
                                .unwrap(),
                                "incremental final tips must match batch extraction for participants={participants} fork={partial_forks} reverse={reverse} rotation={rotation} prefix={}",
                                retained.len(),
                            );
                        }
                    }
                    assert_eq!(
                        pool.final_tips()
                            .unwrap()
                            .get(ChainId::new(0))
                            .unwrap()
                            .height(),
                        Height::new(if partial_forks { 2 } else { 3 }),
                    );
                }
            }
        }
    }
}

#[test]
fn cached_final_tip_extraction_performs_no_ancestry_walks() {
    for depth in [2, 16, 64] {
        let config = CodecConfig::new(6, 6, PathLimits::new(2, depth)).unwrap();
        let leader = leader(6);
        let body = vote_with_digests(
            &leader,
            2,
            (0..depth).map(|i| digest(&i.to_le_bytes())).collect(),
            config,
        );
        let proposals = ProposalPaths::new::<Sha256, FnDsa<FnDsa1024>>(&leader).unwrap();
        let base = proposals.block(ChainId::new(0), Position::new(2)).unwrap();
        let paths = VotePaths::new::<Sha256, FnDsa<FnDsa1024>>(
            DigestedLeader::new::<Sha256>(&leader),
            &proposals,
            &body,
        )
        .unwrap();
        let mut ancestry = PathIndex::default();
        proposals.index(&mut ancestry).unwrap();
        paths.index_extensions(&mut ancestry).unwrap();
        let mut pool = PoolExtractor::new::<Sha256, FnDsa<FnDsa1024>>(&leader, config).unwrap();
        let votes = vec![body; config.participants()];
        for (signer, body) in indexed(&votes) {
            pool.insert::<Sha256, FnDsa<FnDsa1024>>(&leader, signer, body)
                .unwrap();
            if pool.len() < config.view_quorum() {
                continue;
            }
            let expected = FinalTips::from_pool::<Sha256, FnDsa<FnDsa1024>, _>(
                &leader,
                indexed(&votes[..pool.len()]),
                config,
            )
            .unwrap();

            // Checking every extension block against the base by walking ancestry costs one
            // parent lookup per height walked.
            super::path::take_parent_lookups();
            for candidate in &paths.extension(ChainId::new(0)).unwrap()[1..] {
                assert!(ancestry.extends_or_equals(base, *candidate).unwrap());
            }
            assert_eq!(
                super::path::take_parent_lookups(),
                (depth * (depth + 1) / 2) as usize,
            );

            // The pool answers repeated queries from its cached candidate without any lookup.
            for _ in 0..8 {
                assert_eq!(pool.final_tips().unwrap(), expected);
            }
            assert_eq!(super::path::take_parent_lookups(), 0);
            assert_eq!(pool.final_tip_candidates(), 1);
        }
    }
}

#[test]
fn empty_extensions_retain_no_proposal_support() {
    let config = config(6);
    let leader = leader(6);
    let votes = vec![vote(&leader, 2, &[], config); config.participants()];
    let mut pool = PoolExtractor::new::<Sha256, FnDsa<FnDsa1024>>(&leader, config).unwrap();
    for (signer, body) in indexed(&votes) {
        assert!(
            pool.insert::<Sha256, FnDsa<FnDsa1024>>(&leader, signer, body)
                .unwrap()
        );
        assert_eq!(pool.retained_support_entries(), 0);
        assert_eq!(pool.final_tip_candidates(), 0);
        if pool.len() >= config.view_quorum() {
            let (blocks, positions, settled) =
                reference_final(&leader, &votes[..pool.len()], config);
            assert_eq!(
                pool.final_tips().unwrap(),
                FinalTips::new(blocks, positions, settled).unwrap()
            );
        }
    }
}

fn signer_sample(rng: &mut TestRng, participants: usize, count: usize) -> Vec<Participant> {
    let mut signers = (0..participants)
        .map(|signer| Participant::new(signer as u32))
        .collect::<Vec<_>>();
    signers.shuffle(rng);
    signers.truncate(count);
    signers
}

struct ReferenceVqcMessages {
    messages: Vec<Participant>,
    designated_votes: Vec<Participant>,
}

impl ReferenceVqcMessages {
    fn new(
        messages: Vec<Participant>,
        designated_votes: Vec<Participant>,
        quorum: usize,
        designated_tally: usize,
    ) -> Self {
        let message_set = messages.iter().copied().collect::<BTreeSet<_>>();
        let designated_set = designated_votes.iter().copied().collect::<BTreeSet<_>>();
        assert_eq!(message_set.len(), quorum);
        assert_eq!(designated_set.len(), designated_tally);
        assert!(designated_set.is_subset(&message_set));
        Self {
            messages,
            designated_votes,
        }
    }

    fn message_set(&self) -> BTreeSet<Participant> {
        self.messages.iter().copied().collect()
    }

    fn designated_set(&self) -> BTreeSet<Participant> {
        self.designated_votes.iter().copied().collect()
    }

    fn non_designated_set(&self) -> BTreeSet<Participant> {
        self.message_set()
            .difference(&self.designated_set())
            .copied()
            .collect()
    }

    fn stance(&self, signer: Participant) -> Option<bool> {
        self.messages
            .contains(&signer)
            .then(|| self.designated_votes.contains(&signer))
    }
}

fn paired_vqc_messages(
    rng: &mut TestRng,
    participants: usize,
    quorum: usize,
    designated_tally: usize,
) -> [ReferenceVqcMessages; 2] {
    let first_messages = signer_sample(rng, participants, quorum);
    let first_set = first_messages.iter().copied().collect::<BTreeSet<_>>();
    let replacement = (0..participants)
        .map(|signer| Participant::new(signer as u32))
        .find(|signer| !first_set.contains(signer))
        .expect("a V-QC quorum must omit at least one participant");
    let replaced = first_messages[0];

    let mut shared = first_messages[1..].to_vec();
    shared.shuffle(rng);
    let shared_votes = shared[..designated_tally - 1].to_vec();
    let mut second_messages = first_messages.clone();
    second_messages[0] = replacement;
    let first_votes = std::iter::once(replaced)
        .chain(shared_votes.iter().copied())
        .collect();
    let second_votes = std::iter::once(replacement).chain(shared_votes).collect();

    [
        ReferenceVqcMessages::new(first_messages, first_votes, quorum, designated_tally),
        ReferenceVqcMessages::new(second_messages, second_votes, quorum, designated_tally),
    ]
}

struct CrossLeader {
    leader: LeaderBlock<FnDsa<FnDsa1024>, Digest>,
    parent_tips: Vec<BlockRef<Digest>>,
    certificate_history: Vec<BlockRef<Digest>>,
    certificate_chain: usize,
}

fn cross_certificate_leader(
    participants: usize,
    certificate_chain: usize,
    divergent_certificate: bool,
) -> CrossLeader {
    let config = config(participants);
    let epoch = Epoch::new(7);
    let parent_tips = (0..participants)
        .map(|chain| {
            BlockRef::new(
                ChainId::new(chain as u32),
                Height::zero(),
                digest(format!("parent-tip-{participants}-{chain}").as_bytes()),
            )
        })
        .collect::<Vec<_>>();
    let mut certificate_history = Vec::new();
    let proposals = parent_tips
        .iter()
        .enumerate()
        .map(|(chain, parent_tip)| {
            let chain_id = ChainId::new(chain as u32);
            let anchor = if chain == certificate_chain {
                let root = if divergent_certificate {
                    BlockRef::new(
                        chain_id,
                        Height::zero(),
                        digest(format!("certificate-root-{participants}-{chain}").as_bytes()),
                    )
                } else {
                    *parent_tip
                };
                let parent = TransactionBlockHeader::new(
                    epoch,
                    chain_id,
                    Height::new(1),
                    root.digest(),
                    digest(format!("certificate-parent-{participants}-{chain}").as_bytes()),
                )
                .unwrap()
                .block_ref::<Sha256>();
                let header = TransactionBlockHeader::new(
                    epoch,
                    chain_id,
                    Height::new(2),
                    parent.digest(),
                    digest(format!("certificate-anchor-{participants}-{chain}").as_bytes()),
                )
                .unwrap();
                let certificate = DaCertificate::new(
                    header,
                    keys::certificate((participants + chain) as u64, participants),
                );
                certificate_history = vec![root, parent, certificate.block_ref::<Sha256>()];
                Anchor::Certificate(certificate)
            } else {
                Anchor::Tip(*parent_tip)
            };
            let payloads = (0..2)
                .map(|position| {
                    digest(format!("cross-proposal-{participants}-{chain}-{position}").as_bytes())
                })
                .collect();
            ChainProposal::new(chain_id, anchor, payloads, config.pipeline_depth()).unwrap()
        })
        .collect();
    let leader = LeaderBlock::new(
        Round::new(epoch, View::new(1)),
        CertificateId::new(digest(b"cross-parent")),
        digest(b"cross-history"),
        proposals,
        config,
    )
    .unwrap();

    CrossLeader {
        leader,
        parent_tips,
        certificate_history,
        certificate_chain,
    }
}

#[derive(Clone, Copy)]
struct CrossPattern {
    settled_chain: usize,
    final_extension_chain: usize,
    rank_chain: usize,
    fork_chain: Option<usize>,
}

fn cross_pattern(participants: usize, certificate_chain: usize, forked: bool) -> CrossPattern {
    let regular = (0..participants)
        .filter(|chain| *chain != certificate_chain)
        .collect::<Vec<_>>();
    CrossPattern {
        settled_chain: regular[0],
        final_extension_chain: regular[1],
        rank_chain: regular[2],
        fork_chain: forked.then_some(certificate_chain),
    }
}

/// Builds the votes of one cross-certificate scenario. Each field is one independent axis of the
/// vote matrix that every vote in the scenario shares.
struct CrossVotes<'a> {
    /// The leader block every vote endorses.
    leader: &'a LeaderBlock<FnDsa<FnDsa1024>, Digest>,
    /// The chain that plays each role in the scenario.
    pattern: CrossPattern,
    /// The codec configuration of the scenario's committee.
    config: CodecConfig,
    /// Signers that extend the forked chain on branch `a`. The others extend branch `b`.
    branch: &'a BTreeSet<Participant>,
    /// Signers that vote the higher position on the rank chain.
    high_rank: &'a BTreeSet<Participant>,
}

impl CrossVotes<'_> {
    /// Returns `signer`'s vote, given its slot in the finality pool (if any) and whether it
    /// signs the alternate, lower rank-chain position.
    fn vote(
        &self,
        signer: Participant,
        pool_slot: Option<usize>,
        alternate: bool,
    ) -> VoteBody<Digest> {
        let participants = self.config.participants();
        let faults = N5f1::max_faults(participants) as usize;
        let quorum = self.config.view_quorum();
        let mut positions = vec![Position::new(1); participants];
        let mut extensions = vec![Extension::empty(); participants];
        let shared = |chain: usize, side: &str| {
            digest(format!("cross-{participants}-{chain}-{side}").as_bytes())
        };

        if pool_slot.is_some_and(|slot| slot < 3 * faults + 1) {
            positions[self.pattern.settled_chain] = Position::new(2);
        }

        positions[self.pattern.final_extension_chain] = Position::new(2);
        if pool_slot.is_some_and(|slot| slot < quorum) {
            extensions[self.pattern.final_extension_chain] =
                Extension::new(vec![shared(self.pattern.final_extension_chain, "final")], 2)
                    .unwrap();
        }

        if let Some(chain) = self.pattern.fork_chain {
            positions[chain] = Position::new(2);
            extensions[chain] = Extension::new(
                vec![shared(
                    chain,
                    if self.branch.contains(&signer) {
                        "a"
                    } else {
                        "b"
                    },
                )],
                2,
            )
            .unwrap();
        }

        positions[self.pattern.rank_chain] = Position::new(if alternate {
            0
        } else if self.high_rank.contains(&signer) {
            2
        } else {
            1
        });

        VoteBody::for_leader(
            DigestedLeader::new::<Sha256>(self.leader),
            positions,
            extensions,
            self.config,
        )
        .unwrap()
    }
}

fn assert_correct_voter_uniqueness(
    participants: usize,
    pool: &BTreeSet<Participant>,
    first: &ReferenceVqcMessages,
    second: &ReferenceVqcMessages,
    faulty: &BTreeSet<Participant>,
) {
    for signer in (0..participants).map(|signer| Participant::new(signer as u32)) {
        if faulty.contains(&signer) {
            continue;
        }
        let first_stance = first.stance(signer);
        let second_stance = second.stance(signer);
        if pool.contains(&signer) {
            assert_ne!(first_stance, Some(false));
            assert_ne!(second_stance, Some(false));
        }
        if let (Some(first_stance), Some(second_stance)) = (first_stance, second_stance) {
            assert_eq!(first_stance, second_stance);
        }
    }
}

type CrossTally = Vec<(Participant, VoteBody<Digest>)>;

struct CrossCase {
    fixture: CrossLeader,
    pattern: CrossPattern,
    faulty: BTreeSet<Participant>,
    branch: BTreeSet<Participant>,
    pool: CrossTally,
    first: CrossTally,
    second: CrossTally,
}

/// Builds two V-QCs and a finality pool for one leader, or returns `None` when too few signers
/// may join a pool of `pool_size`.
///
/// Correct signers that sent a non-designated message in either V-QC cannot join the leader's vote
/// pool.
fn cross_case(
    rng: &mut TestRng,
    participants: usize,
    pool_size: usize,
    actual_faults: usize,
    designated_tally: usize,
) -> Option<CrossCase> {
    let config = config(participants);
    let faults = N5f1::max_faults(participants) as usize;
    let quorum = config.view_quorum();
    let designation = config.designation_quorum();

    // The two V-QCs differ in one designated signer and share their non-designated signers.
    let [first_messages, second_messages] =
        paired_vqc_messages(rng, participants, quorum, designated_tally);
    let non_designated = first_messages
        .non_designated_set()
        .union(&second_messages.non_designated_set())
        .copied()
        .collect::<BTreeSet<_>>();

    // Faults fall on non-designated signers first, since only faulty ones of them may join the
    // pool.
    let mut preferred_faults = non_designated.iter().copied().collect::<Vec<_>>();
    preferred_faults.shuffle(rng);
    let mut remaining_faults = (0..participants)
        .map(|signer| Participant::new(signer as u32))
        .filter(|signer| !non_designated.contains(signer))
        .collect::<Vec<_>>();
    remaining_faults.shuffle(rng);
    let faulty = preferred_faults
        .into_iter()
        .chain(remaining_faults)
        .take(actual_faults)
        .collect::<BTreeSet<_>>();
    let allowed_pool = (0..participants)
        .map(|signer| Participant::new(signer as u32))
        .filter(|signer| faulty.contains(signer) || !non_designated.contains(signer))
        .collect::<BTreeSet<_>>();
    if allowed_pool.len() < pool_size {
        return None;
    }

    // The branch holds `3f + 1` pool signers, including `2f + 1` designated signers of each V-QC.
    let first_designated = first_messages.designated_set();
    let second_designated = second_messages.designated_set();
    let mut shared_designated = first_designated
        .intersection(&second_designated)
        .copied()
        .collect::<Vec<_>>();
    shared_designated.shuffle(rng);
    let mut branch = if shared_designated.len() >= designation {
        shared_designated[..designation]
            .iter()
            .copied()
            .collect::<BTreeSet<_>>()
    } else {
        let mut branch = shared_designated.iter().copied().collect::<BTreeSet<_>>();
        branch.extend(first_designated.difference(&second_designated).copied());
        branch.extend(second_designated.difference(&first_designated).copied());
        branch
    };
    let branch_tally = 3 * faults + 1;
    let mut branch_fill = allowed_pool
        .difference(&branch)
        .copied()
        .collect::<Vec<_>>();
    branch_fill.shuffle(rng);
    branch.extend(branch_fill.into_iter().take(branch_tally - branch.len()));
    assert_eq!(branch.len(), branch_tally);
    assert!(branch.is_subset(&allowed_pool));
    assert!(first_designated.intersection(&branch).count() >= designation);
    assert!(second_designated.intersection(&branch).count() >= designation);

    // The pool adds other allowed signers up to `pool_size`, in a random order.
    let mut pool_signers = branch.iter().copied().collect::<Vec<_>>();
    let mut pool_fill = allowed_pool
        .difference(&branch)
        .copied()
        .collect::<Vec<_>>();
    pool_fill.shuffle(rng);
    pool_signers.extend(pool_fill.into_iter().take(pool_size - branch.len()));
    pool_signers.shuffle(rng);
    let pool_set = pool_signers.iter().copied().collect::<BTreeSet<_>>();
    assert_correct_voter_uniqueness(
        participants,
        &pool_set,
        &first_messages,
        &second_messages,
        &faulty,
    );

    assert_eq!(pool_set.len(), pool_size);
    for messages in [&first_messages, &second_messages] {
        assert_eq!(messages.messages.len(), quorum);
        assert_eq!(messages.designated_votes.len(), designated_tally);
    }
    assert_ne!(first_messages.message_set(), second_messages.message_set());
    Some(CrossCase::build(
        config,
        [first_messages, second_messages],
        faulty,
        branch,
        pool_signers,
    ))
}

impl CrossCase {
    fn build(
        config: CodecConfig,
        [first_messages, second_messages]: [ReferenceVqcMessages; 2],
        faulty: BTreeSet<Participant>,
        branch: BTreeSet<Participant>,
        pool_signers: Vec<Participant>,
    ) -> Self {
        let participants = config.participants();
        let faults = N5f1::max_faults(participants) as usize;
        let actual_faults = faulty.len();

        // The first `f + 1` correct designated signers of the first V-QC vote the higher
        // rank-chain position.
        let high_rank = first_messages
            .designated_votes
            .iter()
            .filter(|signer| !faulty.contains(signer))
            .take(faults + 1)
            .copied()
            .collect::<BTreeSet<_>>();
        assert_eq!(high_rank.len(), faults + 1);
        let certificate_chain = faulty
            .iter()
            .next()
            .map_or(participants - 1, |signer| signer.get() as usize);
        let fixture = cross_certificate_leader(participants, certificate_chain, actual_faults > 0);
        let leader = &fixture.leader;
        let pattern = cross_pattern(participants, fixture.certificate_chain, actual_faults > 0);
        let votes = CrossVotes {
            leader,
            pattern,
            config,
            branch: &branch,
            high_rank: &high_rank,
        };

        // Every signer has one canonical vote. The pool reuses it.
        let pool_slots = pool_signers
            .iter()
            .enumerate()
            .map(|(slot, signer)| (*signer, slot))
            .collect::<BTreeMap<_, _>>();
        let canonical = (0..participants)
            .map(|index| {
                let signer = Participant::new(index as u32);
                (
                    signer,
                    votes.vote(signer, pool_slots.get(&signer).copied(), false),
                )
            })
            .collect::<Vec<_>>();
        let pool = pool_signers
            .iter()
            .map(|signer| (*signer, canonical[signer.get() as usize].1.clone()))
            .collect::<Vec<_>>();

        // In the V-QCs, faulty signers sign the alternate rank-chain position and correct signers
        // repeat their canonical vote.
        let notarization = |signers: &[Participant]| {
            signers
                .iter()
                .map(|signer| {
                    let vote = if faulty.contains(signer) {
                        votes.vote(*signer, pool_slots.get(signer).copied(), true)
                    } else {
                        canonical[signer.get() as usize].1.clone()
                    };
                    (*signer, vote)
                })
                .collect::<Vec<_>>()
        };
        let first = notarization(&first_messages.designated_votes);
        let second = notarization(&second_messages.designated_votes);

        Self {
            fixture,
            pattern,
            faulty,
            branch,
            pool,
            first,
            second,
        }
    }

    fn check(&self, config: CodecConfig) {
        let Self {
            fixture,
            pattern,
            faulty,
            pool,
            first,
            second,
            ..
        } = self;
        let participants = config.participants();
        let faults = N5f1::max_faults(participants) as usize;
        let leader = &fixture.leader;

        // Correct signers never sign two different votes.
        let mut correct_votes = BTreeMap::<Participant, &VoteBody<Digest>>::new();
        for (signer, vote) in pool.iter().chain(first).chain(second) {
            if faulty.contains(signer) {
                continue;
            }
            if let Some(previous) = correct_votes.insert(*signer, vote) {
                assert_eq!(previous, vote);
            }
        }

        // Batch extraction matches the reference for the pool and both V-QCs.
        let mut reference = ReferenceOrdering::new(leader, &fixture.parent_tips);
        reference.insert_path(&fixture.certificate_history);
        let reference_pool = reference.materialize(leader, pool);
        let reference_first = reference.materialize(leader, first);
        let reference_second = reference.materialize(leader, second);
        let expected_final = reference.final_tips(&reference_pool, config);
        let expected_first = reference.safe(&reference_first, config);
        let expected_second = reference.safe(&reference_second, config);
        let final_tips =
            FinalTips::from_pool::<Sha256, FnDsa<FnDsa1024>, _>(leader, attributed(pool), config)
                .unwrap();
        let first_tips =
            Tips::from_votes::<Sha256, FnDsa<FnDsa1024>, _>(leader, attributed(first), config)
                .unwrap();
        let second_tips =
            Tips::from_votes::<Sha256, FnDsa<FnDsa1024>, _>(leader, attributed(second), config)
                .unwrap();

        assert_eq!(final_tips.blocks(), expected_final.blocks);
        assert_eq!(first_tips.blocks(), expected_first);
        assert_eq!(second_tips.blocks(), expected_second);
        for chain in 0..participants {
            let chain_id = ChainId::new(chain as u32);
            assert_eq!(
                final_tips.position(chain_id),
                Some(expected_final.positions[chain])
            );
            assert_eq!(
                final_tips.settled(chain_id),
                Some(expected_final.settled[chain])
            );

            // Each V-QC's safe tip extends the final tip and equals it on settled chains.
            for safe in [&expected_first, &expected_second] {
                assert!(reference.extends(expected_final.blocks[chain], safe[chain]));
                if expected_final.settled[chain] {
                    assert_eq!(safe[chain], expected_final.blocks[chain]);
                }
            }
        }

        // The settled chain and the rank chain sit exactly at their thresholds.
        assert_eq!(
            reference_pool
                .iter()
                .filter(|vote| { vote.positions[pattern.settled_chain] == Position::new(2) })
                .count(),
            3 * faults + 1
        );
        assert_eq!(
            expected_final.positions[pattern.settled_chain],
            Position::new(2)
        );
        assert!(expected_final.settled[pattern.settled_chain]);
        assert_eq!(
            reference_first
                .iter()
                .filter(|vote| vote.positions[pattern.rank_chain] == Position::new(2))
                .count(),
            faults + 1
        );

        self.check_forks(config, &reference, &reference_pool);
    }

    fn check_forks(
        &self,
        config: CodecConfig,
        reference: &ReferenceOrdering,
        reference_pool: &[ReferenceVote],
    ) {
        let Self {
            pattern,
            branch,
            faulty,
            ..
        } = self;
        let actual_faults = faulty.len();
        let pool_size = reference_pool.len();
        let faults = N5f1::max_faults(config.participants()) as usize;
        let designation = config.designation_quorum();
        let branch_tally = 3 * faults + 1;

        // Only faulty producers fork.
        let forked_producers = reference.forked_producers();
        assert!(forked_producers.is_subset(faulty));
        if let Some(fork_chain) = pattern.fork_chain {
            assert_eq!(
                forked_producers,
                BTreeSet::from([Participant::new(fork_chain as u32)])
            );

            // The branch block carries exactly `3f + 1` votes.
            let member = *reference_pool
                .iter()
                .find(|vote| branch.contains(&vote.signer))
                .unwrap()
                .paths[fork_chain]
                .last()
                .unwrap();
            assert_eq!(
                reference_pool
                    .iter()
                    .filter(|vote| vote.paths[fork_chain].contains(&member))
                    .count(),
                branch_tally
            );

            // One fork branch reaches `2f + 1` support, and both do once the pool holds `5f + 2`
            // votes.
            let branch_support = reference_pool
                .iter()
                .map(|vote| *vote.paths[fork_chain].last().unwrap())
                .fold(BTreeMap::<_, usize>::new(), |mut counts, block| {
                    *counts.entry(block).or_default() += 1;
                    counts
                });
            assert_eq!(
                branch_support
                    .values()
                    .filter(|count| **count >= designation)
                    .count(),
                1 + usize::from(pool_size >= 5 * faults + 2)
            );

            // No block off the branch reaches a DA quorum, even with every faulty vote added.
            let incompatible = reference_pool
                .iter()
                .flat_map(|vote| vote.paths[fork_chain].iter().copied())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .filter(|candidate| {
                    !reference.extends(member, *candidate) && !reference.extends(*candidate, member)
                })
                .collect::<Vec<_>>();
            assert!(!incompatible.is_empty());
            for candidate in incompatible {
                let correct_support = reference_pool
                    .iter()
                    .filter(|vote| {
                        !faulty.contains(&vote.signer)
                            && vote.paths[fork_chain].contains(&candidate)
                    })
                    .count();
                assert!(correct_support + actual_faults < config.da_quorum());
            }
        } else {
            assert!(forked_producers.is_empty());
        }
    }
}

#[test]
fn cross_certificate_safe_tips_match_reference_across_designated_tallies() {
    let mut rng = TestRng::new(0x5afe_e17e);
    for participants in [6, 7, 11, 12] {
        let config = config(participants);
        let quorum = config.view_quorum();
        for designated_tally in config.designation_quorum()..=quorum {
            let messages = paired_vqc_messages(&mut rng, participants, quorum, designated_tally);
            let fixture = cross_certificate_leader(participants, participants - 1, false);
            let (branch, high_rank) = (BTreeSet::new(), BTreeSet::new());
            let votes = CrossVotes {
                leader: &fixture.leader,
                pattern: cross_pattern(participants, fixture.certificate_chain, false),
                config,
                branch: &branch,
                high_rank: &high_rank,
            };
            let tallies = messages.map(|messages| {
                messages
                    .designated_votes
                    .iter()
                    .map(|signer| (*signer, votes.vote(*signer, None, false)))
                    .collect::<Vec<_>>()
            });
            let mut reference = ReferenceOrdering::new(&fixture.leader, &fixture.parent_tips);
            reference.insert_path(&fixture.certificate_history);
            for tally in &tallies {
                let reference_votes = reference.materialize(&fixture.leader, tally);
                let expected = reference.safe(&reference_votes, config);
                let actual = Tips::from_votes::<Sha256, FnDsa<FnDsa1024>, _>(
                    &fixture.leader,
                    attributed(tally),
                    config,
                )
                .unwrap();
                assert_eq!(actual.blocks(), expected);
            }
        }
    }
}

#[test]
fn cross_certificate_safe_and_final_tips_match_reference() {
    let mut rng = TestRng::new(0x5afe_e17e);

    for participants in [6, 7, 11, 12] {
        let config = config(participants);
        let faults = N5f1::max_faults(participants) as usize;
        let quorum = config.view_quorum();
        let designation = config.designation_quorum();

        let mut expected = BTreeSet::new();
        let mut exercised = BTreeSet::new();
        for pool_size in quorum..=participants {
            for actual_faults in 0..=faults {
                for designated_tally in designation..=quorum {
                    // Both V-QCs share their non-designated signers, and at most `actual_faults`
                    // of them can also vote in the pool.
                    let class = (pool_size, actual_faults, designated_tally);
                    let excluded = (quorum - designated_tally).saturating_sub(actual_faults);
                    if pool_size <= participants - excluded {
                        expected.insert(class);
                    }
                    let Some(case) = cross_case(
                        &mut rng,
                        participants,
                        pool_size,
                        actual_faults,
                        designated_tally,
                    ) else {
                        continue;
                    };
                    case.check(config);
                    assert!(exercised.insert(class));
                }
            }
        }
        assert_eq!(
            exercised, expected,
            "every reachable class must be exercised for committee size {participants}"
        );
    }
}

/// Generates a number of vote descriptions in the range `votes`, each a position up to 2 and an
/// extension of up to two application bytes.
fn descriptions(
    u: &mut Unstructured<'_>,
    votes: RangeInclusive<usize>,
) -> arbitrary::Result<Vec<(u32, Vec<u8>)>> {
    let len = u.int_in_range(votes)?;
    (0..len)
        .map(|_| {
            let position = u.int_in_range(0u32..=2)?;
            let extension = u.int_in_range(0usize..=2)?;
            let extension = (0..extension)
                .map(|_| u.arbitrary::<u8>())
                .collect::<arbitrary::Result<_>>()?;
            Ok((position, extension))
        })
        .collect()
}

#[test]
fn safe_tips_match_materialized_reference() {
    minifuzz::Builder::default()
        .with_search_limit(128)
        .test(|u| {
            let descriptions = descriptions(u, 3..=5)?;
            let config = config(6);
            let leader = leader(6);
            let votes = descriptions
                .into_iter()
                .map(|(position, extension)| {
                    let extension = application_digests(&leader, position, extension);
                    vote_with_digests(&leader, position, extension, config)
                })
                .collect::<Vec<_>>();
            let production =
                Tips::from_votes::<Sha256, FnDsa<FnDsa1024>, _>(&leader, indexed(&votes), config)
                    .unwrap();

            assert_eq!(production.blocks(), reference_safe(&leader, &votes, config));
            Ok(())
        });
}

#[test]
fn final_tips_match_materialized_reference() {
    minifuzz::Builder::default()
        .with_search_limit(128)
        .test(|u| {
            let descriptions = descriptions(u, 5..=6)?;
            let config = config(6);
            let leader = leader(6);
            let votes = descriptions
                .into_iter()
                .map(|(position, extension)| {
                    let extension = application_digests(&leader, position, extension);
                    vote_with_digests(&leader, position, extension, config)
                })
                .collect::<Vec<_>>();

            // Batch final tips match the reference.
            let production = FinalTips::from_pool::<Sha256, FnDsa<FnDsa1024>, _>(
                &leader,
                indexed(&votes),
                config,
            )
            .unwrap();
            let (blocks, positions, settled) = reference_final(&leader, &votes, config);

            // Incremental extraction matches batch extraction at every quorum prefix.
            let mut incremental =
                PoolExtractor::new::<Sha256, FnDsa<FnDsa1024>>(&leader, config).unwrap();
            for (index, vote) in votes.iter().enumerate() {
                incremental
                    .insert::<Sha256, FnDsa<FnDsa1024>>(
                        &leader,
                        Participant::new(index as u32),
                        vote,
                    )
                    .unwrap();
                if index + 1 >= config.view_quorum() {
                    let expected = FinalTips::from_pool::<Sha256, FnDsa<FnDsa1024>, _>(
                        &leader,
                        indexed(&votes[..=index]),
                        config,
                    )
                    .unwrap();
                    assert_eq!(incremental.final_tips().unwrap(), expected);
                }
            }

            assert_eq!(production.blocks(), blocks);
            for index in 0..config.chains() {
                let chain = ChainId::new(index as u32);
                assert_eq!(production.position(chain), Some(positions[index]));
                assert_eq!(production.settled(chain), Some(settled[index]));
            }
            Ok(())
        });
}
