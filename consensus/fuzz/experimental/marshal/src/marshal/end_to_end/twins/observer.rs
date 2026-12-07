//! Passive observation of Marshal automaton verdicts.

use crate::marshal::end_to_end::{
    app::FaultyConfig,
    invariants::{
        CORRUPTED_PARENT_VOTE, CertificationAgreementInvariant, ConsensusParentDigest,
        HeaderMismatchInvariant, PREPARE_REUSE, REJECTED_PARENT_VOTE, REJECTED_VIEW_OFFER,
    },
};
use commonware_consensus::{
    Automaton, CertifiableAutomaton, Handoff, simplex::types::Context as SimplexContext,
    types::Round,
};
use commonware_consensus_fuzz_core::{reach, simplex::Simplex};
use commonware_cryptography::sha256::Digest as Sha256Digest;
use commonware_macros::select;
use commonware_runtime::{Spawner as _, Supervisor as _, deterministic};
use commonware_utils::{
    channel::{fallible::OneshotExt as _, oneshot},
    sync::Mutex,
};
use std::{collections::HashSet, sync::Arc};

type Ctx<P, D> = SimplexContext<
    D,
    <<P as Simplex>::Scheme as commonware_cryptography::certificate::Verifier>::PublicKey,
>;

/// Hears each completed verify of an honest node: the node, the round and the
/// payload it verified.
pub(crate) type VerifiedHook<D> = Arc<dyn Fn(usize, Round, D) + Send + Sync>;

/// The digests of the blocks a run built that a workload makes every honest
/// application refuse, whatever their header.
pub(crate) type RefusedBlocks = Arc<Mutex<HashSet<Sha256Digest>>>;

/// Passively observes the real marshal automaton calls made by Simplex.
///
/// Completed certification verdicts are compared with other correct replicas
/// and checked against any verification context that differs from the block's
/// embedded context. With `verified`, each completed verify is reported to it.
/// A refused certification of a block in `refused_blocks` is the right verdict
/// under any header, so the header-mismatch check skips it.
pub(crate) struct ObservedMarshal<P: Simplex, M, D: ConsensusParentDigest = Sha256Digest> {
    pub(crate) validator: usize,
    pub(crate) probe_input: Arc<str>,
    pub(crate) context: Arc<Mutex<deterministic::Context>>,
    pub(crate) inner: M,
    pub(crate) certification_agreement: CertificationAgreementInvariant<D>,
    pub(crate) header_mismatch: HeaderMismatchInvariant<P, FaultyConfig, D>,
    pub(crate) verified: Option<VerifiedHook<D>>,
    pub(crate) refused_blocks: Option<RefusedBlocks>,
}

impl<P: Simplex, M: Clone, D: ConsensusParentDigest> Clone for ObservedMarshal<P, M, D> {
    fn clone(&self) -> Self {
        Self {
            validator: self.validator,
            probe_input: self.probe_input.clone(),
            context: self.context.clone(),
            inner: self.inner.clone(),
            certification_agreement: self.certification_agreement.clone(),
            header_mismatch: self.header_mismatch.clone(),
            verified: self.verified.clone(),
            refused_blocks: self.refused_blocks.clone(),
        }
    }
}

impl<P, M, D> Automaton for ObservedMarshal<P, M, D>
where
    P: Simplex,
    D: ConsensusParentDigest,
    M: CertifiableAutomaton<Context = Ctx<P, D>, Digest = D>,
{
    type Context = Ctx<P, D>;
    type Digest = D;

    async fn propose(&mut self, context: Self::Context) -> oneshot::Receiver<Self::Digest> {
        let round = context.round;
        let mut result = self.inner.propose(context).await;
        let (mut tx, rx) = oneshot::channel();
        let certification_agreement = self.certification_agreement.clone();
        let runtime = self.context.lock().child("propose");
        let validator = self.validator;
        runtime.spawn(move |_| async move {
            let digest = select! {
                result = &mut result => result.ok(),
                _ = tx.closed() => result.try_recv().ok(),
            };
            let Some(digest) = digest else {
                return;
            };
            // FaultyConfig is shared and view-indexed across honest nodes. If it
            // becomes per-node, this self-proposal clause must be scoped with it.
            certification_agreement.record_proposal(validator, round, digest);
            tx.send_lossy(digest);
        });
        rx
    }

    async fn verify(
        &mut self,
        context: Self::Context,
        digest: Self::Digest,
    ) -> oneshot::Receiver<bool> {
        // A re-proposal (the payload is the parent) is the honest boundary block.
        if digest != context.parent.1 && self.header_mismatch.rejects_context(&context) {
            reach::record(REJECTED_VIEW_OFFER);
        }
        self.header_mismatch.record_verify(context.clone(), digest);
        let mut inner_rx = self.inner.verify(context.clone(), digest).await;
        let (mut tx, rx) = oneshot::channel();
        let header_mismatch = self.header_mismatch.clone();
        let certification_agreement = self.certification_agreement.clone();
        let probe_context = self.context.lock().child("verify_probe");
        let validator = self.validator;
        let probe_input = self.probe_input.clone();
        let verified = self.verified.clone();
        probe_context.spawn(move |_| async move {
            let (value, sent) = select! {
                result = &mut inner_rx => (result.ok(), true),
                // Consensus dropped the request: the verdict is never acted on.
                _ = tx.closed() => (inner_rx.try_recv().ok(), false),
            };
            let Some(value) = value else {
                return;
            };
            if let Some(verified) = &verified {
                verified(validator, context.round, digest);
            }
            // A verified proposal is voted for.
            if sent && value && digest != context.parent.1 {
                let (parent_view, parent) = context.parent;
                certification_agreement.record_vote(
                    validator,
                    context.round,
                    digest,
                    (Round::new(context.round.epoch(), parent_view), parent),
                );
            }
            tx.send_lossy(value);
            if let Some(block_context) = header_mismatch.block_context(&digest) {
                let mismatched =
                    header_mismatch.verification_mismatch(&context, &block_context, digest);
                assert!(
                    !mismatched || !value,
                    "marshal verified a payload under a header that is not the block's embedded \
                     header: validator={validator} digest={digest} context={context:?} \
                     embedded_context={block_context:?} marshal={} stack={} input={}",
                    header_mismatch.marshal(),
                    header_mismatch.stack(),
                    probe_input,
                );
            }
        });
        rx
    }
}

impl<P, M, D> CertifiableAutomaton for ObservedMarshal<P, M, D>
where
    P: Simplex,
    D: ConsensusParentDigest,
    M: CertifiableAutomaton<Context = Ctx<P, D>, Digest = D>,
{
    async fn prepare(
        &mut self,
        context: Self::Context,
    ) -> oneshot::Receiver<Handoff<Self::Digest>> {
        let round = context.round;
        let (parent_view, parent) = context.parent;
        // The parent's view, as the application judges a proposal made in it.
        let parent_context = Ctx::<P, D> {
            round: Round::new(round.epoch(), parent_view),
            leader: context.leader.clone(),
            parent: context.parent,
        };
        let rejected_parent = self.header_mismatch.rejects_context(&parent_context);
        let corrupted_parent = self.header_mismatch.corrupted(&parent);
        let mut result = self.inner.prepare(context).await;
        let (mut tx, rx) = oneshot::channel();
        let certification_agreement = self.certification_agreement.clone();
        let runtime = self.context.lock().child("prepare");
        let validator = self.validator;
        runtime.spawn(move |_| async move {
            let (decision, sent) = select! {
                result = &mut result => (result.ok(), true),
                // Consensus dropped the request: the answer is never acted on.
                _ = tx.closed() => (result.try_recv().ok(), false),
            };
            let Some(decision) = decision else {
                return;
            };
            // A payload voted for or staged on an uncertified parent is this
            // node's own proposal.
            if let Handoff::Vote(digest) | Handoff::Stage(digest) = decision {
                certification_agreement.record_proposal(validator, round, digest);
            }
            if sent {
                match decision {
                    // The leader's early vote carries no certification of the parent.
                    Handoff::Vote(digest) => {
                        certification_agreement.record_early_vote(validator, round, digest);
                        if rejected_parent {
                            reach::record(REJECTED_PARENT_VOTE);
                        }
                        if corrupted_parent {
                            reach::record(CORRUPTED_PARENT_VOTE);
                        }
                    }
                    // The staged boundary re-proposal is the parent itself.
                    Handoff::Stage(digest) if digest == parent => reach::record(PREPARE_REUSE),
                    Handoff::Stage(_) | Handoff::Wait => {}
                }
            }
            tx.send_lossy(decision);
        });
        rx
    }

    async fn certify(&mut self, round: Round, digest: Self::Digest) -> oneshot::Receiver<bool> {
        // Consensus requests certification once it holds a notarization.
        if let Some(block_context) = self.header_mismatch.block_context(&digest) {
            let (parent_view, parent) = block_context.parent;
            self.certification_agreement.record_notarized(
                round,
                digest,
                (Round::new(round.epoch(), parent_view), parent),
            );
        }
        let mut result = self.inner.certify(round, digest).await;
        let (mut tx, rx) = oneshot::channel();
        let header_mismatch = self.header_mismatch.clone();
        let certification_agreement = self.certification_agreement.clone();
        let context = self.context.lock().child("certify");
        let validator = self.validator;
        let refused_blocks = self.refused_blocks.clone();
        context.spawn(move |_| async move {
            let value = select! {
                result = &mut result => result.ok(),
                _ = tx.closed() => result.try_recv().ok(),
            };
            let Some(value) = value else {
                return;
            };
            certification_agreement.check_certify_agreement(validator, round, digest, value);
            let refused = !value
                && refused_blocks
                    .as_ref()
                    .is_some_and(|blocks| blocks.lock().contains(&digest.block_digest()));
            if !refused {
                header_mismatch.check_certification(round, digest, value);
            }
            tx.send_lossy(value);
        });
        rx
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::marshal::end_to_end::{
        app::{ApplicationChoice, BlockContextRegistry},
        twins::stack::MarshalChoice,
    };
    use commonware_consensus::{
        simplex::types::Context,
        types::{Epoch, Round, View},
    };
    use commonware_consensus_fuzz_core::{
        simplex::SimplexCertificateMock, simplex_certificate_mock,
    };
    use commonware_cryptography::{
        ed25519::PublicKey as Ed25519PublicKey, sha256::Digest as Sha256Digest,
    };
    use commonware_utils::test_rng;

    fn digest(byte: u8) -> Sha256Digest {
        Sha256Digest([byte; 32])
    }

    fn leader() -> Ed25519PublicKey {
        simplex_certificate_mock::fixture_with::<false, true, true, _>(
            &mut test_rng(),
            b"marshal-twins-observer",
            1,
        )
        .participants
        .remove(0)
    }

    fn context(view: u64, parent: Sha256Digest) -> Ctx<SimplexCertificateMock, Sha256Digest> {
        Context {
            round: Round::new(Epoch::zero(), View::new(view)),
            leader: leader(),
            parent: (View::new(view.saturating_sub(1)), parent),
        }
    }

    #[test]
    fn parent_digest_reproposal_is_not_a_header_mismatch() {
        let parent = digest(0xA);
        let requested = context(2, parent);
        let embedded = context(1, digest(0xB));
        let invariant = HeaderMismatchInvariant::<SimplexCertificateMock, (), Sha256Digest>::new(
            ApplicationChoice::AlwaysAccept,
            (),
            |_, _, _| false,
            BlockContextRegistry::default(),
            MarshalChoice::Deferred,
            "test".into(),
        );

        assert!(!invariant.verification_mismatch(&requested, &embedded, parent,));
    }
}
