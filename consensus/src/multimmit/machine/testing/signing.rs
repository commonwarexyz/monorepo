//! One signed producer slot and its independently specified journal cuts.

use super::{
    CapabilitiesExt as _, Drive as _, Driver, EffectExt as _, Until, fixtures::BarrierCut,
};
use crate::{
    multimmit::{
        config::Profile,
        machine::{
            Capability, Cursor, DurableEffect, EffectCompletion, EffectId, Generation, Input,
            SignRequest, StepStatus,
        },
        mocks::Bls,
        types::{Activity, Artifact, SignedTransactionBlock},
    },
    types::Attributable as _,
};
use commonware_cryptography::{Sha256, bls12381::primitives::variant::MinPk, sha256::Digest};
use std::sync::Arc;

type Block = SignedTransactionBlock<Bls<MinPk>, Digest>;

/// The first event opens generation one. The next reserves the producer slot and
/// the third records its signed block. The test supplies the exact subject.
#[derive(Clone)]
pub(crate) struct SigningCase {
    pub(crate) block: Block,
    pub(crate) generation: u64,
    pub(crate) publication: EffectId,
}

impl SigningCase {
    pub(crate) fn first(block: Block) -> Self {
        Self {
            block,
            generation: 1,
            publication: EffectId::from_cursor(Cursor::new(3)),
        }
    }

    /// Check captured outputs independently of the reducer's release policy.
    pub(crate) fn check_outputs(
        &self,
        cut: BarrierCut,
        activities: &[Activity<Bls<MinPk>, Digest>],
        published: Option<&Block>,
    ) {
        let reported = activities
            .iter()
            .filter_map(|activity| {
                let Activity::ProtocolAccepted { artifact, .. } = activity else {
                    return None;
                };
                let Artifact::TransactionBlock(block) = artifact.as_ref() else {
                    return None;
                };
                (block.header().chain() == self.block.header().chain()
                    && block.header().height() == self.block.header().height()
                    && block.signer() == self.block.signer())
                .then_some(block)
            })
            .collect::<Vec<_>>();
        let expected = (cut == BarrierCut::AfterAck).then_some(&self.block);
        assert_eq!(
            reported.as_slice(),
            expected.as_slice(),
            "reporter at {cut:?}"
        );
        assert_eq!(published, expected, "publication at {cut:?}");
    }

    pub(crate) fn exercise_machine(&self, profile: Profile<Digest>, cut: BarrierCut) {
        let mut runner = Driver::<Sha256, Bls<MinPk>>::new(profile);
        let start = runner.submit(Input::Start).unwrap();
        runner.persist(&start.persist_job(), Until::Step);
        let reserved = runner
            .reserve(DurableEffect::sign(SignRequest::TransactionBlock(
                self.block.header().clone(),
            )))
            .unwrap();
        let issued = reserved
            .find(|effect| match effect {
                Capability::Released(job) => Some(job.issued()),
                _ => None,
            })
            .unwrap();
        assert_eq!(issued.generation(), Generation::new(self.generation));
        assert_eq!(issued.id().get(), 2);
        runner.persist(&reserved.persist_job(), Until::Step);
        let artifact = Arc::new(Artifact::TransactionBlock(self.block.clone()));
        let signed = || {
            Input::EffectCompleted(EffectCompletion::signed(
                issued,
                vec![Arc::clone(&artifact)],
            ))
        };
        let step = runner.submit(signed()).unwrap();
        let staged = runner.settle(step, Until::Persist);
        let job = staged.persist_job();
        assert_eq!(job.last_cursor().get(), self.publication.get());
        let published = |step: &crate::multimmit::machine::input::Step<Bls<MinPk>, Digest>| {
            step.find(|cap| {
                let Capability::Released(job) = cap else {
                    return None;
                };
                let Artifact::TransactionBlock(block) = job.request().broadcast_one()?.as_ref()
                else {
                    return None;
                };
                assert_eq!(job.issued().id(), self.publication);
                Some(block.clone())
            })
        };
        self.check_outputs(
            BarrierCut::BeforeAppend,
            staged.activities(),
            published(&staged).as_ref(),
        );
        match cut {
            BarrierCut::BeforeAppend => {}
            BarrierCut::AfterAppend => runner.append(&job).unwrap(),
            BarrierCut::AfterAck => {
                let ack = runner.persist(&job, Until::Step);
                self.check_outputs(cut, ack.activities(), published(&ack).as_ref());
            }
        }
        let recovery = runner.crash_and_restore().unwrap();
        let expected = cut.recovered(issued.id(), self.publication);
        assert_eq!(runner.inspect().outbox(), &[expected]);
        let replayed = runner.persist(&recovery.persist_job(), Until::Step);
        assert_eq!(
            published(&replayed).as_ref(),
            cut.recovered(None, Some(&self.block))
        );
        let stale = runner.submit(signed()).unwrap();
        assert_eq!(stale.status(), &StepStatus::StaleCompletion);
        assert!(stale.activities().is_empty() && stale.capabilities().is_empty());
    }
}
