//! An always-valid chain plane for deterministic machine tests.

use super::super::{
    capability::{ValidatorAnchor, ValidatorCommand},
    eligibility::{BlockValidity, ChainEligibility, ValidationCompletion},
    input::DaVotesOffer,
    job::Generation,
    reducer::machine::Machine,
};
use crate::multimmit::{
    actors::voter::validation_parallelism,
    config::Profile,
    mocks::FnDsa,
    types::{BlockRef, ChainId},
};
use commonware_cryptography::{Sha256, sha256::Digest};

/// A chain plane that accepts every observed block as valid.
///
/// Fixtures start it at a supplied anchor. The world keeps one plane per chain and applies its
/// commands in order.
pub(crate) struct InlineChain {
    chain: ChainId,
    window: usize,
    eligibility: ChainEligibility<FnDsa, Digest>,
}

impl InlineChain {
    /// Creates the plane for the chain of `anchor`, starting at `anchor`.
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
            .expect("the anchor's chain must be configured")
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
                ValidatorAnchor::from_tip(
                    anchor,
                    profile.protocol().genesis().tips()[chain.index()],
                ),
                generation,
            ),
        }
    }

    /// Start a new generation at the recovered anchor with its durable votes.
    pub(crate) fn restore(&mut self, machine: &Machine<Sha256, FnDsa>) {
        self.eligibility
            .reconfigure(machine.generation(), machine.validator_anchor(self.chain));
        self.eligibility
            .note_chosen(machine.chosen_choices(self.chain));
    }

    /// Applies one validator command.
    pub(crate) fn apply(&mut self, command: ValidatorCommand<FnDsa, Digest>) {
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

    /// Completes every ready validation as valid and offers the eligible run as DA votes.
    pub(crate) fn offer(&mut self) -> DaVotesOffer<FnDsa, Digest> {
        while let Some(job) = self.eligibility.ready_validation() {
            self.eligibility
                .complete_validation(ValidationCompletion::new(
                    job.issued(),
                    BlockValidity::Valid,
                ));
        }
        let run = self.eligibility.eligible_run(self.window);
        DaVotesOffer {
            generation: self.eligibility.generation(),
            chain: self.chain,
            candidates: run.run,
            ready_through: run.ready_through,
        }
    }
}
