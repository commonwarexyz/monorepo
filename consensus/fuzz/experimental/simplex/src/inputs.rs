//! The inputs of the Simplex targets in the composable format
//! (`specs/composable-fuzz-input-format.md`, Section 5).
//!
//! Each input is a framed input of one catalog tuple ([`catalog`]) with only the
//! extensions its runner reads. A target takes the values that only its runner
//! reads from the extensions, then converts the rest to the shared [`FuzzInput`]
//! with `into_fuzz_input`. The standard four-node targets decode [`FuzzInput`]
//! itself, whose decoder is the standard framed input; the storage copy, twin
//! config, ghost, seven-node and Mallory targets have inputs of their own
//! ([`crate::storage_copy::FuzzInput`], [`crate::twin_config::TwinConfigInput`],
//! [`crate::ghost::GhostInput`], [`crate::N7AuditInput`] and
//! [`crate::MalloryFuzzInput`]).

use crate::{FuzzInput, fuzz_audit_notarize_omission_with, fuzz_audit_with};
use commonware_consensus_fuzz_core::{
    BlockFilterChoice, CertifyChoice, N4F0C4,
    clog::Clogged,
    extensions::{ClogExt, CompoundExt, SlowExt},
    fault_envelope::FaultEnvelope,
    framing::{ConfigTuple, FramedInput, SlottedFramedInput, catalog},
    simplex,
    slow::Slowed,
    utils::Partition,
};

/// The input of the VRF chaos target.
pub type VrfChaosInput = FramedInput<catalog::VrfChaos>;

/// The input of the VRF Twins mutator target.
pub type VrfTwinsMutatorInput = FramedInput<catalog::VrfTwinsMutator>;

/// The input of the VRF audit target.
pub type VrfAuditInput = FramedInput<catalog::VrfAudit>;

/// The input of the fast target.
pub type FastInput = FramedInput<catalog::Fast>;

/// The input of the chaos, ByzzFuzz and Twins campaign targets, whose runners
/// pin the network and run no Disrupter.
pub type CampaignInput = FramedInput<catalog::Campaign>;

/// The input of the Twins mutator targets.
pub type TwinsMutatorInput = FramedInput<catalog::TwinsMutator>;

/// The input of the notarize-omission audit target.
pub type NotarizeOmissionInput = FramedInput<catalog::NotarizeOmission>;

/// The input of the four-node audit targets.
pub type AuditInput = FramedInput<catalog::Audit>;

/// The input of the clogged Twins campaign target.
pub type CampaignClogInput = SlottedFramedInput<catalog::Campaign, ClogExt>;

/// The input of the clog target.
pub type ClogInput = SlottedFramedInput<catalog::Standard, ClogExt>;

/// The input of the slow-link target.
pub type SlowInput = SlottedFramedInput<catalog::Standard, SlowExt>;

/// The input of the compound fault target.
pub type CompoundInput = SlottedFramedInput<catalog::Standard, CompoundExt>;

/// The shared input of a fast input, with what every fast run pins: four correct
/// validators on a connected network without degraded links, every node
/// certifying and no withheld block. The slow-certifier bit is the fast input's
/// own.
pub fn fast(input: FastInput) -> FuzzInput {
    let mut input = input.into_fuzz_input();
    pin_fast(&mut input);
    input
}

/// Pins the fields every fast run runs with (see [`fast`]).
fn pin_fast(input: &mut FuzzInput) {
    input.degraded_network = false;
    input.configuration = N4F0C4;
    input.partition = Partition::Connected;
    input.certify = CertifyChoice::Always;
    input.block_filter = BlockFilterChoice::None;
}

/// The shared input of a clog input under the clogs of its plan slot.
pub fn clogged<T: ConfigTuple>(input: SlottedFramedInput<T, ClogExt>) -> Clogged<FuzzInput> {
    let (inner, ext) = input.into_fuzz_input();
    Clogged::new(inner, ext.plan)
}

/// The shared input of a slow-link input under the slow links of its plan slot.
pub fn slowed(input: SlowInput) -> Slowed<FuzzInput> {
    let (inner, ext) = input.into_fuzz_input();
    Slowed::new(inner, ext.plan)
}

/// The shared input of a compound input under the fault plans of its plan slot.
pub fn enveloped(input: CompoundInput) -> FaultEnvelope<FuzzInput> {
    let (inner, ext) = input.into_fuzz_input();
    FaultEnvelope::new(inner, ext.plans)
}

/// [`fuzz_audit_with`] on a four-node audit input, with the rejected
/// certification its `RejectCertExt` asks for.
pub fn fuzz_audit_input<P: simplex::Simplex>(input: AuditInput) {
    let reject_cert = input.extensions.5.reject_cert;
    fuzz_audit_with::<P>(input.into_fuzz_input(), reject_cert);
}

/// [`fuzz_audit_notarize_omission_with`] on a notarize-omission input: the
/// victim its `NotarizeOmissionExt` names omits, and the shared input carries
/// that extension's handoff.
pub fn fuzz_notarize_omission_input<P: simplex::Simplex>(input: NotarizeOmissionInput) {
    let victim = usize::from(input.extensions.1.victim);
    fuzz_audit_notarize_omission_with::<P>(input.into_fuzz_input(), victim);
}

