//! DA-certificate recovery: certificates carried by view certificates and fetched from peers.

use super::fixtures::{
    Harness, TEST_RESOURCES, TestMachine, da_run_headers, genesis_tip_history, no_vote, observe,
    start_profile, symbolic_da_certificate, symbolic_nullification, view_vote, vqc,
};
use crate::{
    Epochable as _,
    multimmit::{
        machine::{
            capability::{Capabilities, Capability, ResolverCommand},
            input::Input,
            resolution::{CertificateCompletion, CertificateJob, Refusal},
            testing::{CapabilitiesExt as _, Drive as _, Until},
            verification::VerifyJob,
        },
        mocks::FnDsa,
        types::{
            Anchor, Artifact, ChainId, ChainProposal, LeaderBlock, PathLimits,
            TransactionBlockHeader, ViewMessage,
        },
    },
    types::{Epoch, Height, Round, View},
};
use commonware_cryptography::sha256::Digest;
use commonware_utils::NZUsize;

/// Chain whose missing DA certificate the resolver must recover.
const CHAIN: ChainId = ChainId::new(1);

/// Starts a validator that does not produce chain 1, a certified-only chain with `d = 0` and
/// `e = extension_bound`, and exits view 1 on a V-QC whose leader block placed chain 1's first
/// block through its certificate. The validator never saw that leader block. Returns the machine,
/// the placed header, and the capabilities the exit issued.
fn exit_on_a_certified_placement(
    extension_bound: u32,
) -> (
    TestMachine,
    TransactionBlockHeader<Digest>,
    Capabilities<FnDsa, Digest>,
) {
    let mut chain_limits = vec![PathLimits::new(2, 1); 6];
    chain_limits[CHAIN.get() as usize] = PathLimits::new(0, extension_bound);
    let harness = |participant: u32| {
        Harness::validator(participant)
            .participants(6)
            .resources(TEST_RESOURCES.with_max_inflight_verifications(NZUsize!(3)))
            .chain_limits(chain_limits.clone())
    };
    let producer = harness(0)
        .profile()
        .protocol()
        .producer(CHAIN)
        .expect("chain 1 must have a producer");
    let validator = (0..6)
        .find(|participant| *participant != producer.get())
        .unwrap();
    let (mut machine, started) = start_profile(harness(validator).profile());
    machine.drain_persisting(started);
    let header = da_run_headers(&machine, CHAIN.get(), 1, "placed")[0].clone();

    // A V-QC exits view 1 on a leader block that places the header through its certificate.
    let protocol = machine.profile().protocol().clone();
    let codec = protocol.codec_config();
    let proposals = protocol
        .genesis()
        .tips()
        .iter()
        .map(|tip| {
            let anchor = if tip.chain() == CHAIN {
                Anchor::Certificate(symbolic_da_certificate(header.clone(), 1))
            } else {
                Anchor::Tip(*tip)
            };
            ChainProposal::new(tip.chain(), anchor, Vec::new(), codec.pipeline_depth()).unwrap()
        })
        .collect();
    let placing = LeaderBlock::new(
        Round::new(protocol.epoch(), View::new(1)),
        protocol.genesis().vqc(),
        genesis_tip_history(&protocol),
        proposals,
        codec,
    )
    .unwrap();
    let messages = (0..5)
        .map(|signer| ViewMessage::Vote(view_vote(&machine, &placing, signer)))
        .collect::<Vec<_>>();
    let certificate = vqc(&machine, placing, &messages);
    let verification = observe(&mut machine, Artifact::Vqc(certificate));
    let exited = machine.verify(&verification, true, Until::CursorAdvance);
    let effects = machine.drain_persisting(exited);
    assert_eq!(machine.durable.state.view, View::new(2));
    assert_eq!(
        machine.durable.state.certified_height(CHAIN),
        Some(Height::zero())
    );
    (machine, header, effects)
}

/// Returns the verification issued for a DA certificate among `effects`.
fn certificate_verification(
    effects: &[Capability<FnDsa, Digest>],
) -> Option<VerifyJob<FnDsa, Digest>> {
    effects.iter().find_map(|effect| match effect {
        Capability::Verify(job)
            if job.items().iter().any(|item| {
                matches!(item.shared_artifact().as_ref(), Artifact::DaCertificate(_))
            }) =>
        {
            Some(job.clone())
        }
        _ => None,
    })
}

/// Returns the DA-certificate request among `effects`.
fn certificate_request(effects: &[Capability<FnDsa, Digest>]) -> Option<CertificateJob> {
    effects.iter().find_map(|effect| match effect {
        Capability::Resolver(ResolverCommand::ResolveCertificate(job)) => Some(*job),
        _ => None,
    })
}

#[test]
fn a_certificate_a_view_certificate_carries_is_admitted_without_its_leader_block() {
    for extension_bound in [0, 1] {
        let (mut machine, header, effects) = exit_on_a_certified_placement(extension_bound);
        let job =
            certificate_verification(&effects).expect("the carried certificate must be verified");
        let verified = machine.verify(&job, true, Until::CursorAdvance);
        let effects = machine.drain_persisting(verified);
        assert_eq!(
            machine.durable.state.certified_height(CHAIN),
            Some(header.height())
        );
        assert!(certificate_request(&effects).is_none());
    }
}

/// Rejects the carried certificate and advances a full view with no other copy.
fn after_rejection(
    extension_bound: u32,
) -> (
    TestMachine,
    TransactionBlockHeader<Digest>,
    Capabilities<FnDsa, Digest>,
) {
    let (mut machine, header, effects) = exit_on_a_certified_placement(extension_bound);
    assert!(certificate_request(&effects).is_none());

    // The carried certificate is invalid, so nothing this node holds covers the placement. The
    // chain is behind from view 2, and no request goes out within that view.
    let job = certificate_verification(&effects).expect("the carried certificate must be verified");
    let rejected = machine.verify(&job, false, Until::CursorAdvance);
    let effects = machine.drain_persisting(rejected);
    assert!(certificate_request(&effects).is_none());

    // A nullification advances the full view 2 with no other copy of the certificate.
    let nullification = symbolic_nullification(&machine, View::new(2), 7);
    let verification = observe(&mut machine, Artifact::Nullification(nullification));
    let exited = machine.verify(&verification, true, Until::CursorAdvance);
    let effects = machine.drain_persisting(exited);
    assert_eq!(machine.durable.state.view, View::new(3));
    (machine, header, effects)
}

#[test]
fn a_placement_with_extensions_does_not_imply_a_certificate() {
    let (machine, _, effects) = after_rejection(1);
    assert_eq!(
        machine.durable.state.certified_height(CHAIN),
        Some(Height::zero())
    );
    assert!(certificate_request(&effects).is_none());
}

fn open_request() -> (TestMachine, TransactionBlockHeader<Digest>, CertificateJob) {
    let (machine, header, effects) = after_rejection(0);
    let request = certificate_request(&effects).expect("the behind chain must be requested");
    assert_eq!(request.chain(), CHAIN);
    assert_eq!(request.after(), Height::zero());

    (machine, header, request)
}

#[test]
fn a_node_placed_above_every_certificate_it_holds_fetches_one_after_a_view() {
    let (mut machine, header, request) = open_request();

    // The fetched certificate is admitted like any other. Once it is verified and durable, the
    // chain is no longer behind and the request is retired.
    let completed = machine
        .step(Input::CertificateResolved(CertificateCompletion::new(
            request,
            symbolic_da_certificate(header.clone(), 2),
        )))
        .unwrap();
    let completed = machine.settle(completed, Until::CursorAdvance);
    let verification = certificate_verification(completed.capabilities())
        .expect("the fetched certificate must be verified");
    let verified = machine.verify(&verification, true, Until::CursorAdvance);
    let effects = machine.drain_persisting(verified);
    assert_eq!(
        machine.durable.state.certified_height(CHAIN),
        Some(header.height())
    );
    assert!(effects.iter().any(|effect| matches!(
        effect,
        Capability::Resolver(ResolverCommand::CancelCertificate(job)) if *job == request
    )));
}

#[test]
fn a_fetched_certificate_must_answer_the_open_request() {
    let (mut machine, header, _) = exit_on_a_certified_placement(0);

    // No request is open, so a completion is stale.
    let stale = CertificateJob::issue(99, machine.generation(), CHAIN, Height::zero());
    let step = machine
        .step(Input::CertificateResolved(CertificateCompletion::new(
            stale,
            symbolic_da_certificate(header, 3),
        )))
        .unwrap();
    assert!(step.capabilities().is_empty());
}

#[test]
fn a_fetched_certificate_waits_for_verification_capacity_without_refetching() {
    let (mut machine, header, request) = open_request();

    // Of three slots, one is reserved for view proofs and one for view messages.
    let vote = no_vote(&machine, View::new(3), 1);
    let busy = observe(&mut machine, Artifact::NoVote(vote));
    let certificate = symbolic_da_certificate(header.clone(), 2);
    let complete =
        || Input::CertificateResolved(CertificateCompletion::new(request, certificate.clone()));
    let step = machine.step(complete()).unwrap();
    let held = machine.settle(step, Until::Quiesce);
    assert!(
        held.capabilities()
            .iter()
            .all(|effect| !matches!(effect, Capability::Verify(_) | Capability::Resolver(_)))
    );
    assert_eq!(machine.resolution.certificates.job(CHAIN), Some(request));

    // Settling the no-vote frees a slot, and the held certificate enters verification without a
    // new fetch. A repeated answer adds nothing.
    let resumed = machine.verify(&busy, false, Until::Quiesce);
    assert!(certificate_request(resumed.capabilities()).is_none());
    let verification = certificate_verification(resumed.capabilities()).unwrap();
    assert_eq!(verification.items().len(), 1);
    assert_eq!(
        verification.items()[0].shared_artifact().as_ref(),
        &Artifact::DaCertificate(certificate.clone())
    );
    assert_eq!(machine.inspect().verification_jobs().len(), 1);
    assert!(machine.step(complete()).unwrap().capabilities().is_empty());

    // Verifying it certifies the chain and cancels the request exactly once.
    let verified = machine.verify(&verification, true, Until::Quiesce);
    let effects = machine.drain_persisting(verified);
    assert_eq!(
        machine.durable.state.certified_height(CHAIN),
        Some(header.height())
    );
    assert_eq!(machine.resolution.certificates.job(CHAIN), None);
    assert!(certificate_request(&effects).is_none());
    assert_eq!(
        effects
            .iter()
            .filter(|effect| matches!(effect,
        Capability::Resolver(ResolverCommand::CancelCertificate(job)) if *job == request))
            .count(),
        1
    );
    assert!(machine.step(complete()).unwrap().capabilities().is_empty());
    assert!(machine.inspect().verification_jobs().is_empty());
}

#[test]
fn a_fetched_copy_joins_pending_verification_and_rejects_an_invalid_answer() {
    let (mut machine, header, request) = open_request();

    // A gossiped copy is already pending, so the fetched copy joins its verification.
    let certificate = symbolic_da_certificate(header.clone(), 2);
    let pending = observe(&mut machine, Artifact::DaCertificate(certificate.clone()));
    let copy = machine
        .step(Input::CertificateResolved(CertificateCompletion::new(
            request,
            certificate,
        )))
        .unwrap();
    assert!(certificate_verification(copy.capabilities()).is_none());
    assert_eq!(machine.inspect().verification_jobs().len(), 1);

    // Rejecting the certificate refuses the answer, and the same request accepts another.
    let rejected = machine.verify(&pending, false, Until::Quiesce);
    assert!(rejected.has(|effect| matches!(effect,
        Capability::Resolver(ResolverCommand::RejectCertificate(job, Refusal::Invalid)) if *job == request)));
    assert_open(&mut machine, request, header);
}

#[test]
fn a_ready_gossip_copy_retires_the_exact_certificate_request() {
    let (mut machine, header, request) = open_request();
    let certificate = symbolic_da_certificate(header, 2);
    let pending = observe(&mut machine, Artifact::DaCertificate(certificate.clone()));
    let _ = machine.verify(&pending, true, Until::Step);

    // Before driving the durable advance, the answer is already in the ready set.
    assert_eq!(machine.resolution.certificates.job(CHAIN), Some(request));
    let copy = machine
        .step(Input::CertificateResolved(CertificateCompletion::new(
            request,
            certificate,
        )))
        .unwrap();
    assert_eq!(machine.resolution.certificates.job(CHAIN), None);
    let effects = machine.drain_persisting(copy);
    assert!(certificate_verification(&effects).is_none());
    assert!(certificate_request(&effects).is_none());
    assert!(effects.iter().any(|effect| matches!(effect,
        Capability::Resolver(ResolverCommand::CancelCertificate(job)) if *job == request)));
}

#[test]
fn an_out_of_epoch_certificate_is_rejected_before_verification() {
    let (mut machine, header, request) = open_request();
    let other = TransactionBlockHeader::new(
        Epoch::new(header.epoch().get() + 1),
        CHAIN,
        header.height(),
        header.parent(),
        header.body_digest(),
    )
    .unwrap();
    let step = machine
        .step(Input::CertificateResolved(CertificateCompletion::new(
            request,
            symbolic_da_certificate(other, 2),
        )))
        .unwrap();
    let effects = machine.drain_persisting(step);
    assert!(certificate_verification(&effects).is_none());
    assert!(effects.iter().any(|effect| matches!(effect,
        Capability::Resolver(ResolverCommand::RejectCertificate(job, Refusal::Invalid)) if *job == request)));
    assert_open(&mut machine, request, header);
}

/// Checks that `request` was neither replaced nor closed and still takes a certificate.
fn assert_open(
    machine: &mut TestMachine,
    request: CertificateJob,
    header: TransactionBlockHeader<Digest>,
) {
    let step = machine
        .step(Input::CertificateResolved(CertificateCompletion::new(
            request,
            symbolic_da_certificate(header, 3),
        )))
        .unwrap();
    assert!(certificate_request(step.capabilities()).is_none());
    assert!(certificate_verification(step.capabilities()).is_some());
    assert_eq!(machine.resolution.certificates.job(CHAIN), Some(request));
}
