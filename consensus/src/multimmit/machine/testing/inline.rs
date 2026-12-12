//! An always-valid chain plane for deterministic machine tests.

use super::super::{
    capability::ValidatorCommand,
    eligibility::{BlockValidity, ChainEligibility, ValidationCompletion},
    input::DaVotesOffer,
    job::Generation,
};
use crate::multimmit::{
    actors::voter::validation_parallelism,
    config::Profile,
    mocks::Bls,
    types::{BlockRef, ChainId},
};
use commonware_cryptography::{Sha256, bls12381::primitives::variant::MinPk, sha256::Digest};

/// Fixtures start at a supplied cut. World keeps a plane per chain and applies commands in order.
pub(crate) struct InlineChain {
    chain: ChainId,
    window: usize,
    eligibility: ChainEligibility<Bls<MinPk>, Digest>,
}

impl InlineChain {
    pub(crate) fn new(
        profile: &Profile<Digest>,
        anchor: BlockRef<Digest>,
        generation: Generation,
    ) -> Self {
        let chain = anchor.chain();
        let window = profile
            .protocol()
            .chain_limits()
            .get(chain)
            .expect("configured chain")
            .pipeline_window();
        let items = validation_parallelism(profile);
        let bytes = items.saturating_mul(profile.resources().max_artifact_bytes());
        Self {
            chain,
            window: window as usize,
            eligibility: ChainEligibility::new(
                chain,
                u64::from(window),
                items,
                bytes,
                anchor,
                generation,
            ),
        }
    }

    pub(crate) fn apply(&mut self, command: ValidatorCommand<Bls<MinPk>, Digest>) {
        match command {
            ValidatorCommand::Observe(observed) => {
                self.eligibility.observe::<Sha256>(
                    observed.id,
                    observed.observation,
                    observed.block,
                    observed.custodied,
                );
            }
            ValidatorCommand::AnchorAdvanced(anchor) => {
                self.eligibility.advance_anchor(anchor);
            }
            ValidatorCommand::Chosen(choices) => self.eligibility.note_chosen(choices),
        }
    }

    pub(crate) fn offer(&mut self, generation: Generation) -> DaVotesOffer<Bls<MinPk>, Digest> {
        while let Some(job) = self.eligibility.ready_validation() {
            self.eligibility
                .complete_validation(ValidationCompletion::new(
                    job.issued(),
                    BlockValidity::Valid,
                ));
        }
        let run = self.eligibility.eligible_run(self.window);
        DaVotesOffer {
            generation,
            chain: self.chain,
            candidates: run.run,
            ready_through: run.ready_through,
        }
    }
}
