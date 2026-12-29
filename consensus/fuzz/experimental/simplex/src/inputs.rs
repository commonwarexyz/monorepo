//! The inputs of the Simplex targets in the composable format
//! (`specs/composable-fuzz-input-format.md`, Section 5).
//!
//! Each input is a framed input of one catalog tuple ([`catalog`]) with only the
//! extensions its runner reads. A target takes the values that only its runner
//! reads from the extensions, then converts the rest to the shared [`FuzzInput`]
//! with `into_fuzz_input`. The standard targets decode [`FuzzInput`] itself,
//! whose decoder is the standard framed input (four nodes, or five or six for
//! one configuration selector each); the storage copy, twin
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
    knobs::reject_override,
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

/// The input of the ByzzFuzz, Twins campaign and chaos Twins targets, whose
/// runners pin the network and run no Disrupter.
pub type CampaignInput = FramedInput<catalog::Campaign>;

/// The input of the chaos target and the chaos on hosts target: the campaign
/// input, the engine knobs, the congestion, the heterogeneous settings, the
/// channel cut, the storage faults and the fault profile.
pub type ChaosInput = FramedInput<catalog::Chaos>;

/// The input of the Twins mutator targets.
pub type TwinsMutatorInput = FramedInput<catalog::TwinsMutator>;

/// The input of the notarize-omission audit target.
pub type NotarizeOmissionInput = FramedInput<catalog::NotarizeOmission>;

/// The input of the audit targets on the standard profile: four nodes, or
/// five or six for one configuration selector each.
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
    reject_override("fast");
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

/// The shared input of a slow-link input under the slow links of its plan slot,
/// sized to the run's committee ([`SlowExt::plan_for`]).
pub fn slowed(input: SlowInput) -> Slowed<FuzzInput> {
    let (inner, ext) = input.into_fuzz_input();
    let plan = ext.plan_for(inner.configuration.n as usize);
    Slowed::new(inner, plan)
}

/// The shared input of a compound input under the fault plans of its plan slot,
/// sized to the run's committee ([`CompoundExt::plans_for`]).
pub fn enveloped(input: CompoundInput) -> FaultEnvelope<FuzzInput> {
    let (inner, ext) = input.into_fuzz_input();
    let plans = ext.plans_for(inner.configuration.n as usize);
    FaultEnvelope::new(inner, plans)
}

/// [`fuzz_audit_with`] on an audit input, with the rejected
/// certification its `RejectCertExt` asks for.
pub fn fuzz_audit_input<P: simplex::Simplex>(input: AuditInput) {
    reject_override("fuzz_audit_input");
    let reject_cert = input.extensions.5.reject_cert;
    fuzz_audit_with::<P>(input.into_fuzz_input(), reject_cert);
}

/// [`fuzz_audit_notarize_omission_with`] on a notarize-omission input: the
/// victim its `NotarizeOmissionExt` names omits, and the shared input carries
/// that extension's handoff.
pub fn fuzz_notarize_omission_input<P: simplex::Simplex>(input: NotarizeOmissionInput) {
    reject_override("fuzz_notarize_omission_input");
    let victim = usize::from(input.extensions.1.victim);
    fuzz_audit_notarize_omission_with::<P>(input.into_fuzz_input(), victim);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        SimplexBls12381ThresholdVrf, SimplexCertificateMock, forced_notarize_omission_victim,
    };
    use arbitrary::{Arbitrary as _, Unstructured};
    use commonware_consensus::types::TermLength;
    use commonware_consensus_fuzz_core::{N4F1C3, N4F3C1, N7F2C5, simplex::Simplex as _};
    use rand::Rng as _;

    /// A fixed byte string long enough for every target's extensions and a
    /// tape.
    fn sample_bytes(seed: u64) -> Vec<u8> {
        let mut bytes = vec![0u8; 96];
        commonware_utils::TestRng::new(seed).fill_bytes(&mut bytes);
        bytes
    }

    /// The fault-wrapped targets hand their runners the plan of their slot: an
    /// empty input arms nothing, and an armed slot reaches the wrapper.
    #[test]
    fn fault_wrapped_inputs_carry_their_slot_plans() {
        assert!(clogged(ClogInput::decode(&[])).plan.is_empty());
        assert!(slowed(SlowInput::decode(&[])).plan.is_empty());
        assert!(clogged(CampaignClogInput::decode(&[])).plan.is_empty());
        let bytes = sample_bytes(3);
        let input = ClogInput::decode(&bytes);
        assert_eq!(clogged(input.clone()).plan, input.plan.plan);
        let input = SlowInput::decode(&bytes);
        assert_eq!(slowed(input.clone()).plan, input.plan.plan);
        let input = CampaignClogInput::decode(&bytes);
        assert_eq!(clogged(input.clone()).plan, input.plan.plan);
        let input = CompoundInput::decode(&bytes);
        assert_eq!(
            format!("{:?}", enveloped(input.clone())),
            format!(
                "{:?}",
                FaultEnvelope::new(input.clone().into_fuzz_input().0, input.plan.plans)
            )
        );
    }

    /// The VRF audit omits `RejectCertExt`: the VRF scheme names no
    /// Byzantine-led view to reject, so the audit never rejects certification
    /// whatever the input.
    #[test]
    fn the_vrf_audit_has_no_rejection_view() {
        for configuration in [N4F1C3, N4F0C4, N4F3C1] {
            for term in 1..=5u32 {
                let term = TermLength::new(std::num::NonZeroU32::new(term).unwrap());
                assert_eq!(
                    SimplexBls12381ThresholdVrf::audit_rejection_view(configuration, term),
                    None
                );
            }
        }
    }

    /// The notarize-omission target and the `FuzzInput` entry pick their
    /// victims from the same four forced nodes: a run of the target omits at
    /// the node its extension byte's low two bits name (whatever the handoff
    /// bits above them hold), and every first raw byte of the `FuzzInput`
    /// entry, whatever the decoded committee size (four and seven nodes here),
    /// names one of nodes 0 to 3.
    #[test]
    fn both_notarize_omission_entries_pick_from_the_four_forced_nodes() {
        let mut switched = std::collections::BTreeSet::new();
        for byte in [0x00, 0x01, 0x02, 0x03, 0xfc, 0xfd, 0xfe, 0xff] {
            let mut bytes = sample_bytes(5);
            // One required container, which the run forces up to four.
            bytes[0] &= !0x1f;
            bytes[2] = byte;
            crate::tests::OMISSION_VICTIM.set(None);
            fuzz_notarize_omission_input::<SimplexCertificateMock>(NotarizeOmissionInput::decode(
                &bytes,
            ));
            let victim = crate::tests::OMISSION_VICTIM
                .get()
                .expect("the run picks a victim");
            assert_eq!(victim, usize::from(byte & 0x03), "{byte:#04x}");
            switched.insert(victim);
        }
        let mut legacy = std::collections::BTreeSet::new();
        for configuration in [N4F1C3, N7F2C5] {
            for byte in 0..=u8::MAX {
                let mut input = FuzzInput::arbitrary(&mut Unstructured::new(&[])).unwrap();
                input.configuration = configuration;
                input.raw_bytes = vec![byte];
                legacy.insert(forced_notarize_omission_victim(&mut input));
                assert_eq!(input.configuration, N4F0C4);
            }
        }
        assert_eq!(switched, (0..4).collect());
        assert_eq!(legacy, switched);
    }
}
