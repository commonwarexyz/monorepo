//! Per-chain path limits: certified-only chains, per-chain extension bounds, the forwarding of
//! unplaced certificates, and payment chains whose DA votes only their producer pools.

use super::fixtures::{
    Harness, TestMachine, attestation, da_run_headers, digest, drain_da_choices,
    genesis_tip_history, observe, offer_eligible, produce_own_header, role_attestation,
    route_blocks, snapshot_reason, start_profile, symbolic_da_certificate, symbolic_nullification,
    validate_block,
};
use crate::{
    Epochable as _,
    multimmit::{
        config::{Profile, ProposalPolicy},
        machine::{
            capability::{Capability, ChainCommand},
            chain::{ChainState, forwards_at},
            durability::{
                PersistDirective, SendRequest, SigningCompletion, Snapshot, SnapshotReason,
            },
            input::{CryptoCompletion, Input, ObservationStatus, Rejection, Step, StepStatus},
            reducer::machine::Machine,
            testing::{CapabilitiesExt as _, Drive as _, EffectExt as _, Until, cohort},
        },
        mocks::FnDsa,
        types::{
            Anchor, Artifact, ChainId, ChainProposal, CodecConfig, DaVote, LeaderBlock, PathLimits,
            SignedTransactionBlock, TransactionBlockHeader,
        },
    },
    types::{Height, Participant, Round, View},
};
use commonware_cryptography::{Sha256, sha256::Digest};
use std::sync::Arc;

/// The certified-only chain in these profiles.
const RECEIPTS: ChainId = ChainId::new(1);

/// A six-validator profile whose chain 1 places only certified blocks and the rest pipeline.
fn profile(participant: u32) -> Profile<Digest> {
    let mut limits = vec![PathLimits::new(2, 1); 6];
    limits[RECEIPTS.get() as usize] = PathLimits::new(0, 0);
    Harness::validator(participant)
        .participants(6)
        .chain_limits(limits)
        .profile()
}

/// Returns the header at `height` on `chain` above `parent`.
fn header(
    profile: &Profile<Digest>,
    chain: ChainId,
    height: u64,
    parent: Digest,
) -> TransactionBlockHeader<Digest> {
    TransactionBlockHeader::new(
        profile.protocol().epoch(),
        chain,
        Height::new(height),
        parent,
        digest(format!("chain {} height {height}", chain.get()).as_bytes()),
    )
    .unwrap()
}

#[test]
fn certified_only_chain_proposes_only_its_highest_certificate() {
    let mut machine = Machine::new(profile(0));
    let start = machine.step(Input::Start).unwrap();
    machine.persist(&start.persist_job(), Until::CursorAdvance);
    let genesis = machine.profile().protocol().genesis().tips()[RECEIPTS.get() as usize];
    let first = header(machine.profile(), RECEIPTS, 1, genesis.digest());
    let second = header(
        machine.profile(),
        RECEIPTS,
        2,
        first.block_ref::<Sha256>().digest(),
    );

    // The pipeline window of a certified-only chain is one block. The first block is DA-voted at
    // once, and the second only after the first is certified.
    let first_choice = validate_block(&mut machine, first.clone(), 1);
    machine.persist(&first_choice.persist_job(), Until::CursorAdvance);
    let certificate = symbolic_da_certificate(first, 0);
    let verification = observe(&mut machine, Artifact::DaCertificate(certificate.clone()));
    let advanced = machine.verify(&verification, true, Until::CursorAdvance);
    machine.persist(&advanced.persist_job(), Until::CursorAdvance);
    let second_choice = validate_block(&mut machine, second, 1);
    machine.persist(&second_choice.persist_job(), Until::CursorAdvance);
    assert_eq!(
        machine.chain.da.chains[RECEIPTS.get() as usize]
            .local_da_votes
            .last_key_value()
            .map(|(height, _)| *height),
        Some(Height::new(2))
    );

    // The endorsed policy appends the DA-voted suffix, yet it still names only the certificate.
    assert_eq!(machine.chain.proposal_policy, ProposalPolicy::Endorsed);
    let proposal = machine.chain.propose_chain(genesis).unwrap();
    assert_eq!(proposal.anchor(), &Anchor::Certificate(certificate.clone()));
    assert!(proposal.payloads().is_empty());

    // Under tip-anchored proposals, a d = 0 chain allows no payloads, so the tip path cannot
    // reach the certified block and the proposal always falls back to the certificate.
    machine.chain.proposal_policy = ProposalPolicy::TipAnchored;
    let tip_anchored = machine.chain.propose_chain(genesis).unwrap();
    assert_eq!(tip_anchored.anchor(), &Anchor::Certificate(certificate));
    assert!(tip_anchored.payloads().is_empty());
}

#[test]
fn vote_bodies_extend_each_chain_to_its_own_bound() {
    let profile = profile(0);
    let protocol = profile.protocol();
    let mut chain = ChainState::<FnDsa, Digest>::new(&profile);

    // Record a DA choice at height 1 on chain 0 and on the certified-only chain.
    let headers = [ChainId::new(0), RECEIPTS]
        .into_iter()
        .map(|id| {
            header(
                &profile,
                id,
                1,
                protocol.genesis().tips()[id.get() as usize].digest(),
            )
        })
        .collect::<Vec<_>>();
    chain
        .da
        .reconcile_choices::<Sha256>(headers.clone())
        .unwrap();

    // A vote on a genesis leader block extends chain 0 by its choice and leaves the certified-only
    // chain without an extension.
    let codec = protocol.codec_config();
    let proposals = protocol
        .genesis()
        .tips()
        .iter()
        .map(|tip| {
            ChainProposal::new(
                tip.chain(),
                Anchor::Tip(*tip),
                Vec::new(),
                codec.pipeline_depth(),
            )
            .unwrap()
        })
        .collect();
    let leader = LeaderBlock::new(
        Round::new(protocol.epoch(), View::new(1)),
        protocol.genesis().vqc(),
        genesis_tip_history(protocol),
        proposals,
        codec,
    )
    .unwrap();
    let body = chain.vote_body::<Sha256>(&leader).unwrap();
    assert_eq!(body.extensions()[0].payloads(), &[headers[0].body_digest()]);
    assert!(body.extensions()[RECEIPTS.get() as usize].is_empty());
}

#[test]
fn unplaced_certificates_are_forwarded_after_a_full_view() {
    let profile = profile(0);
    let protocol = profile.protocol();
    let genesis = protocol.genesis().tips().to_vec();
    let mut chain = ChainState::<FnDsa, Digest>::new(&profile);
    let certify = |chain_state: &mut ChainState<FnDsa, Digest>, id: ChainId| {
        let header = header(&profile, id, 1, genesis[id.get() as usize].digest());
        let certificate = symbolic_da_certificate(header, u64::from(id.get()));
        chain_state
            .compact_certified::<Sha256>(&certificate, Height::new(1), Some(&Default::default()))
            .unwrap();
        certificate
    };
    let certificate = certify(&mut chain, RECEIPTS);

    // A pipelined chain is placed through its proposals, so its certificates are never forwarded.
    certify(&mut chain, ChainId::new(0));

    // The first check only records the certificate as unplaced, since the leader may still
    // receive it in time.
    assert!(chain.unplaced_certificates(&genesis).is_empty());

    // A view later it is still unplaced, so it is forwarded, and again at every later entry.
    assert_eq!(
        chain.unplaced_certificates(&genesis),
        vec![certificate.clone()]
    );
    assert_eq!(
        chain.unplaced_certificates(&genesis),
        vec![certificate.clone()]
    );

    // Once placed, it is no longer forwarded.
    let mut placed = genesis.clone();
    placed[RECEIPTS.get() as usize] = certificate.block_ref::<Sha256>();
    assert!(chain.unplaced_certificates(&placed).is_empty());
    assert!(chain.unplaced_certificates(&genesis).is_empty());
}

/// Exits the current view by a nullification and returns every capability the exit released.
fn nullify(machine: &mut TestMachine, view: u64) -> Vec<Capability<FnDsa, Digest>> {
    let artifact = Artifact::Nullification(symbolic_nullification(machine, View::new(view), view));
    let verification = observe(machine, artifact);
    let mut step = machine.verify(&verification, true, Until::CursorAdvance);
    let mut capabilities = Vec::new();
    for _ in 0..8 {
        capabilities.extend(step.effects().iter().cloned());
        let Some(job) = step.find(|effect| match effect {
            Capability::Journal(PersistDirective { job, .. }) => Some(job.clone()),
            _ => None,
        }) else {
            break;
        };
        step = machine.persist(&job, Until::CursorAdvance);
    }
    capabilities
}

/// Returns the forwarding requests among `capabilities`.
fn forwarded(capabilities: &[Capability<FnDsa, Digest>]) -> Vec<SendRequest<FnDsa, Digest>> {
    capabilities
        .iter()
        .filter_map(|capability| match capability {
            Capability::Forward(requests) => Some(requests.iter().cloned()),
            _ => None,
        })
        .flatten()
        .collect()
}

#[test]
fn view_entry_forwards_an_unplaced_certificate_to_the_next_leader() {
    let (mut machine, _) = start_profile(profile(0));
    let genesis = machine.profile().protocol().genesis().tips()[RECEIPTS.get() as usize];
    let certificate =
        symbolic_da_certificate(header(machine.profile(), RECEIPTS, 1, genesis.digest()), 0);
    let verification = observe(&mut machine, Artifact::DaCertificate(certificate.clone()));
    let held: Step<FnDsa, Digest> = machine.verify(&verification, true, Until::CursorAdvance);
    machine.persist(&held.persist_job(), Until::CursorAdvance);

    // Entering view 2 records the unplaced certificate. Entering view 3 forwards it to the leader
    // of view 4, who proposes after this node's send arrives.
    assert!(forwarded(&nullify(&mut machine, 1)).is_empty());
    let requests = forwarded(&nullify(&mut machine, 2));
    assert_eq!(requests.len(), 1);
    assert_eq!(
        requests[0].recipient(),
        machine.profile().protocol().leader(View::new(4))
    );
    assert_ne!(requests[0].recipient(), Participant::new(0));
    assert_eq!(
        requests[0].artifact().as_ref(),
        &Artifact::DaCertificate(certificate)
    );
}

#[test]
fn a_producer_does_not_forward_its_own_certificate() {
    // Validator 5 produces the certified-only chain 5 and leads none of the views below.
    let own = ChainId::new(5);
    let mut limits = vec![PathLimits::new(2, 1); 6];
    limits[own.get() as usize] = PathLimits::new(0, 0);
    let mut machine = Machine::new(
        Harness::validator(5)
            .participants(6)
            .chain_limits(limits)
            .profile(),
    );
    let start = machine.step(Input::Start).unwrap();
    machine.persist(&start.persist_job(), Until::CursorAdvance);
    assert!(machine.chain.produces(own));
    let header = produce_own_header(&mut machine);
    assert_eq!(header.chain(), own);
    let certificate = symbolic_da_certificate(header.clone(), 5);
    let recovered = machine
        .step(Input::Crypto(CryptoCompletion::DaCertificate {
            block: header.block_ref::<Sha256>(),
            certificate: certificate.clone(),
        }))
        .unwrap();
    let recovered = machine.settle(recovered, Until::CursorAdvance);
    machine.persist(&recovered.persist_job(), Until::CursorAdvance);

    // The certificate stays unplaced across every view entry, yet only the producer's own
    // durable publication carries it. Forwarding would release it before that record.
    for view in 1..=6 {
        assert!(
            !forwarded(&nullify(&mut machine, view))
                .iter()
                .any(|request| {
                    request.artifact().as_ref() == &Artifact::DaCertificate(certificate.clone())
                }),
            "the producer must not forward its own certificate on entering view {}",
            view + 1
        );
    }
}

#[test]
fn forwarding_resumes_after_restart() {
    let (mut machine, _) = start_profile(profile(0));
    let genesis = machine.profile().protocol().genesis().tips()[RECEIPTS.get() as usize];
    let certificate =
        symbolic_da_certificate(header(machine.profile(), RECEIPTS, 1, genesis.digest()), 0);
    let verification = observe(&mut machine, Artifact::DaCertificate(certificate.clone()));
    let held: Step<FnDsa, Digest> = machine.verify(&verification, true, Until::CursorAdvance);
    machine.persist(&held.persist_job(), Until::CursorAdvance);

    // The durable certificate survives the restart, so the restored node forwards it once it has
    // stayed unplaced for a full view, exactly as before the restart.
    let mut restored = Machine::restore(profile(0), machine.live_snapshot_for_test()).unwrap();
    let recovery = restored.step(Input::RecoveryComplete).unwrap();
    restored.persist(&recovery.persist_job(), Until::CursorAdvance);
    assert!(forwarded(&nullify(&mut restored, 1)).is_empty());
    let requests = forwarded(&nullify(&mut restored, 2));
    assert_eq!(requests.len(), 1);
    assert_eq!(
        requests[0].recipient(),
        restored.profile().protocol().leader(View::new(4))
    );
    assert_eq!(
        requests[0].artifact().as_ref(),
        &Artifact::DaCertificate(certificate)
    );
}

#[test]
fn a_widened_window_snapshot_restores() {
    // Use a wider window than the proposal depth so restore must preserve both limits.
    const WINDOW: u64 = 4;

    let mut limits = vec![PathLimits::new(2, 1); 6];
    limits[RECEIPTS.get() as usize] = PathLimits::new(0, 0)
        .with_pipeline_window(WINDOW as u32)
        .unwrap();
    let profile = Harness::validator(0)
        .participants(6)
        .chain_limits(limits)
        .profile();
    let mut machine = Machine::new(profile.clone());
    let start = machine.step(Input::Start).unwrap();
    machine.persist(&start.persist_job(), Until::CursorAdvance);
    let genesis = machine.profile().protocol().genesis().tips()[RECEIPTS.get() as usize];

    // The node DA-votes a run of certified-only blocks as long as the widened window.
    let mut headers = Vec::new();
    let mut parent = genesis.digest();
    for height in 1..=WINDOW {
        let next = header(
            machine.profile(),
            RECEIPTS,
            genesis.height().get() + height,
            parent,
        );
        parent = next.block_ref::<Sha256>().digest();
        headers.push(next);
    }
    let routed = route_blocks(&mut machine, 1, &headers);
    let offered = offer_eligible(&mut machine, RECEIPTS.get(), &routed);
    let mut choices = Vec::new();
    drain_da_choices(&mut machine, offered, &mut choices);
    assert_eq!(choices, headers);

    // The durable DA votes reach the whole window above the certified anchor, and restore.
    let safe = genesis.height().get() + WINDOW;
    let snapshot = machine.live_snapshot_for_test();
    assert_eq!(
        snapshot.da_safety_heights()[RECEIPTS.get() as usize],
        Height::new(safe)
    );
    Machine::<Sha256, FnDsa>::restore(profile.clone(), snapshot).unwrap();

    // A safety height one beyond the window is rejected.
    let mut state = machine.durable.state.clone();
    state.da_safety_heights[RECEIPTS.get() as usize] = Height::new(safe + 1);
    let snapshot = Snapshot::new(profile.protocol().epoch(), profile.role(), state);
    assert_eq!(
        snapshot_reason(Machine::<Sha256, FnDsa>::restore(profile, snapshot)),
        SnapshotReason::CertifiedTip
    );
}

#[test]
fn forwarders_rotate_through_every_validator() {
    for participants in [1usize, 4, 6, 7, 11, 16, 21, 31] {
        let codec = CodecConfig::new(participants, 1, PathLimits::new(1, 0)).unwrap();
        let n = participants as u64;
        let width = (participants - 1) / 5 + 1;
        let period = participants.div_ceil(width) as u64;
        let forwarders = |view: u64| {
            (0..participants as u32)
                .filter(|index| forwards_at(View::new(view), Participant::new(*index), codec))
                .collect::<Vec<_>>()
        };

        // Every view has the same number of forwarders.
        for view in 0..(period + 1) * n {
            assert_eq!(
                forwarders(view).len(),
                width,
                "every view must have the same forwarder count: n = {participants}, view {view}"
            );
        }

        // Within one pass over the schedule, every validator forwards within a rotation period.
        for pass in 0..=period {
            for start in 0..=n - period {
                let mut seen = vec![false; participants];
                for view in pass * n + start..pass * n + start + period {
                    for index in forwarders(view) {
                        seen[index as usize] = true;
                    }
                }
                assert!(
                    seen.iter().all(|seen| *seen),
                    "every validator must forward within a rotation period: n = {participants}, \
                     pass {pass}"
                );
            }
        }

        // Every validator forwards before every schedule position within a rotation period of
        // passes, so a lone correct holder reaches every scheduled leader.
        for position in 0..n {
            let mut seen = vec![false; participants];
            for pass in 0..period {
                for index in forwarders(pass * n + position) {
                    seen[index as usize] = true;
                }
            }
            assert!(
                seen.iter().all(|seen| *seen),
                "every validator must forward before each position within a rotation period of \
                 passes: n = {participants}, position {position}"
            );
        }
    }
}

#[test]
fn only_the_views_forwarders_send_an_unplaced_certificate() {
    // Every validator but chain 1's producer holds the same unplaced certificate.
    let codec = profile(0).codec();
    let holders = [0, 2, 3, 4, 5];
    let mut sent = vec![Vec::new(); 12];
    for participant in holders {
        let (mut machine, _) = start_profile(profile(participant));
        let genesis = machine.profile().protocol().genesis().tips()[RECEIPTS.get() as usize];
        let certificate =
            symbolic_da_certificate(header(machine.profile(), RECEIPTS, 1, genesis.digest()), 0);
        let verification = observe(&mut machine, Artifact::DaCertificate(certificate.clone()));
        let held: Step<FnDsa, Digest> = machine.verify(&verification, true, Until::CursorAdvance);
        machine.persist(&held.persist_job(), Until::CursorAdvance);
        for view in 1..=10u64 {
            let entered = view + 1;
            let requests = forwarded(&nullify(&mut machine, view));
            let recipient = machine.profile().protocol().leader(View::new(entered + 1));

            // A forwarder sends once the certificate has stayed unplaced for a full view, and
            // never to itself.
            let expected = entered >= 3
                && recipient != Participant::new(participant)
                && forwards_at(View::new(entered), Participant::new(participant), codec);
            assert_eq!(
                requests.len(),
                usize::from(expected),
                "validator {participant} must forward exactly when expected on entering view {entered}"
            );
            if let Some(request) = requests.first() {
                assert_eq!(request.recipient(), recipient);
                assert_eq!(
                    request.artifact().as_ref(),
                    &Artifact::DaCertificate(certificate.clone())
                );
                sent[entered as usize].push(participant);
            }
        }
    }

    // Each view has at most f + 1 = 2 forwarders. A forwarder whose recipient is itself sends
    // nothing, as validator 5 entering view 10 and validator 0 entering view 11 show.
    assert!(sent.iter().all(|senders| senders.len() <= 2));
    assert!(forwards_at(View::new(10), Participant::new(5), codec));
    assert!(!sent[10].contains(&5));
    assert!(forwards_at(View::new(11), Participant::new(0), codec));
    assert!(!sent[11].contains(&0));
    let mut forwarders = sent.concat();
    forwarders.sort_unstable();
    forwarders.dedup();
    assert_eq!(forwarders, holders);
}

/// A six-validator profile at `participant` whose chain 1 has `limits`, with payment chains when
/// `payments` is set.
fn payment_profile(participant: u32, limits: PathLimits, payments: bool) -> Profile<Digest> {
    let mut chains = vec![PathLimits::new(2, 1); 6];
    chains[RECEIPTS.get() as usize] = limits;
    Harness::validator(participant)
        .participants(6)
        .chain_limits(chains)
        .payments(payments)
        .profile()
}

/// Returns the status of observing `artifact`.
fn observation(machine: &mut TestMachine, artifact: Artifact<FnDsa, Digest>) -> ObservationStatus {
    let step = machine.step(cohort::<Sha256, _>(vec![artifact])).unwrap();
    let StepStatus::Observed(results) = step.status() else {
        panic!("one observed artifact must return an observation result");
    };
    results[0].status()
}

/// Verifies chain `chain`'s first block at `machine` and returns its header.
fn verified_header(machine: &mut TestMachine, chain: u32) -> TransactionBlockHeader<Digest> {
    let header = da_run_headers(machine, chain, 1, "payment").remove(0);
    let block = observe(
        machine,
        Artifact::TransactionBlock(SignedTransactionBlock::new(
            header.clone(),
            attestation(chain),
        )),
    );
    machine.verify(&block, true, Until::CursorAdvance);
    header
}

#[test]
fn payment_chain_votes_reach_only_their_producer() {
    let limits = PathLimits::new(0, 0).with_pipeline_window(4).unwrap();

    // Validator 5 does not produce chain 1, so it drops chain 1's votes like any other chain's.
    let (mut machine, _) = start_profile(payment_profile(5, limits, true));
    assert!(machine.profile().protocol().payment_chain(RECEIPTS));
    let payment = verified_header(&mut machine, RECEIPTS.get());
    assert_eq!(
        observation(
            &mut machine,
            Artifact::DaVote(DaVote::new(payment, role_attestation(2)))
        ),
        ObservationStatus::Rejected(Rejection::Unsolicited)
    );

    // Its producer pools them for recovery.
    let producer = machine
        .profile()
        .protocol()
        .producer(RECEIPTS)
        .expect("chain 1 must have a producer");
    let (mut machine, _) = start_profile(payment_profile(producer.get(), limits, true));
    let payment = verified_header(&mut machine, RECEIPTS.get());
    let vote = DaVote::new(payment, role_attestation(2));
    let verification = observe(&mut machine, Artifact::DaVote(vote.clone()));
    let verified = machine.verify(&verification, true, Until::CursorAdvance);
    assert!(verified.has(|capability| matches!(
        capability,
        Capability::ChainDa(chain, ChainCommand::Observe(share))
            if *chain == RECEIPTS && share.as_ref() == &vote
    )));
}

#[test]
fn payment_chains_need_the_toggle_zero_depth_and_zero_extension() {
    for (limits, payments) in [
        (PathLimits::new(0, 0), false),
        (PathLimits::new(0, 1), true),
        (PathLimits::new(1, 0), true),
    ] {
        let profile = payment_profile(5, limits, payments);
        assert!(!profile.protocol().payment_chain(RECEIPTS));
    }
    assert!(
        payment_profile(5, PathLimits::new(0, 0), true)
            .protocol()
            .payment_chain(RECEIPTS)
    );
}

#[test]
fn a_validator_ignores_a_recovered_certificate_of_a_payment_chain_it_does_not_produce() {
    let (mut machine, _) = start_profile(payment_profile(5, PathLimits::new(0, 0), true));
    let payment = verified_header(&mut machine, RECEIPTS.get());

    // Only the chain's producer recovers its certificates, so a recovered one here is stale.
    let ignored = machine
        .step(Input::Crypto(CryptoCompletion::DaCertificate {
            block: payment.block_ref::<Sha256>(),
            certificate: symbolic_da_certificate(payment, 1),
        }))
        .unwrap();
    let ignored = machine.settle(ignored, Until::Persist);
    assert!(!ignored.has(|capability| matches!(capability, Capability::Journal(_))));
    assert!(!ignored.has(|capability| matches!(capability, Capability::ChainDa(..))));
}

#[test]
fn certified_only_chain_with_a_wide_window_votes_ahead_but_proposes_only_certificates() {
    // The window is wider than every other chain's depth, so it is the chain's own.
    const WINDOW: u64 = 4;
    let mut limits = vec![PathLimits::new(2, 1); 6];
    limits[RECEIPTS.get() as usize] = PathLimits::new(0, 0)
        .with_pipeline_window(WINDOW as u32)
        .unwrap();
    let mut machine = Machine::new(
        Harness::validator(0)
            .participants(6)
            .chain_limits(limits)
            .profile(),
    );
    assert!(machine.profile().codec().pipeline_depth() < WINDOW as usize);
    let start = machine.step(Input::Start).unwrap();
    machine.persist(&start.persist_job(), Until::CursorAdvance);
    let genesis = machine.profile().protocol().genesis().tips()[RECEIPTS.get() as usize];
    let mut headers = Vec::new();
    let mut parent = genesis.digest();
    for height in 1..=WINDOW + 1 {
        let next = header(machine.profile(), RECEIPTS, height, parent);
        parent = next.block_ref::<Sha256>().digest();
        headers.push(next);
    }

    // The whole window is DA-voted before any block is certified, and nothing above it.
    let routed = route_blocks(&mut machine, 1, &headers);
    let offered = offer_eligible(&mut machine, RECEIPTS.get(), &routed);
    let mut choices = Vec::new();
    drain_da_choices(&mut machine, offered, &mut choices);
    assert_eq!(choices.len(), WINDOW as usize);
    assert_eq!(choices, headers[..WINDOW as usize]);

    // Proposals still place nothing uncertified.
    let proposal = machine.chain.propose_chain(genesis).unwrap();
    assert_eq!(proposal.anchor(), &Anchor::Tip(genesis));
    assert!(proposal.payloads().is_empty());
}

#[test]
fn a_validator_sends_its_payment_chain_share_to_the_producer_only() {
    let mut machine = Machine::new(payment_profile(5, PathLimits::new(0, 0), true));
    let start = machine.step(Input::Start).unwrap();
    machine.persist(&start.persist_job(), Until::CursorAdvance);
    let genesis = machine.profile().protocol().genesis().tips()[RECEIPTS.get() as usize];
    let payment = header(machine.profile(), RECEIPTS, 1, genesis.digest());

    let reserved = validate_block(&mut machine, payment.clone(), RECEIPTS.get());
    let sign = reserved
        .find(|effect| match effect {
            Capability::Released(job) if job.request().sign_one().is_some() => Some(job.clone()),
            _ => None,
        })
        .expect("the staged DA choice must release signing");
    machine.persist(&reserved.persist_job(), Until::CursorAdvance);

    // The node's own share is published to the chain's producer and never pooled here.
    let vote = DaVote::new(payment, role_attestation(5));
    let completed = machine
        .step(Input::SigningCompleted(SigningCompletion::new(
            sign.issued(),
            vec![Arc::new(Artifact::DaVote(vote))],
        )))
        .unwrap();
    let completed = machine.settle(completed, Until::CursorAdvance);
    let durable = machine.persist(&completed.persist_job(), Until::CursorAdvance);
    for step in [&completed, &durable] {
        assert!(!step.has(|capability| matches!(capability, Capability::ChainDa(..))));
    }
    let producer = machine.profile().protocol().producer(RECEIPTS).unwrap();
    assert!(durable.has(|capability| matches!(
        capability,
        Capability::Released(job)
            if job.request().send_one().is_some_and(|request| request.recipient() == producer)
    )));
}

#[test]
fn a_producer_drops_a_recovered_certificate_for_a_header_it_did_not_sign() {
    // Validator 0 produces chain 0, and there are no payment chains.
    let mut machine =
        Machine::<Sha256, FnDsa>::new(Harness::validator(0).participants(6).profile());
    let start = machine.step(Input::Start).unwrap();
    machine.persist(&start.persist_job(), Until::CursorAdvance);
    let own = ChainId::new(0);
    let genesis = machine.profile().protocol().genesis().tips()[own.get() as usize];
    let unsigned = header(machine.profile(), own, 1, genesis.digest());
    let certificate = symbolic_da_certificate(unsigned.clone(), 0);

    // The recovered certificate is neither journaled nor stored.
    let recovered = machine
        .step(Input::Crypto(CryptoCompletion::DaCertificate {
            block: unsigned.block_ref::<Sha256>(),
            certificate: certificate.clone(),
        }))
        .unwrap();
    let recovered = machine.settle(recovered, Until::Persist);
    assert!(!recovered.has(|capability| matches!(capability, Capability::Journal(_))));
    assert!(
        !machine
            .store
            .artifacts
            .contains_key(&Artifact::DaCertificate(certificate).id::<Sha256>())
    );
}
