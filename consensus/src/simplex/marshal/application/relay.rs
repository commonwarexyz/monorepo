//! Consensus relay and reporter plumbing shared by the marshal application wrappers.

use crate::{
    simplex::{
        Plan,
        marshal::{
            application::gates::{Gates, Staged},
            core::{Mailbox, Variant},
        },
        types::CertificateActivity,
    },
    types::{Epoch, Round, View},
};
use commonware_actor::Feedback;
use commonware_cryptography::certificate::Verifier;
use commonware_p2p::Recipients;
use commonware_utils::Array;
use tracing::debug;

/// Relays a consensus broadcast [`Plan`] through marshal for a proposal staged in `gates`.
///
/// A prepare plan sends the staged candidate to all peers, at most once, and keeps
/// it staged without storing it. A propose plan locks the staged proposal in: it sends
/// the proposal to all peers unless a prepare plan already did, and persists
/// it either way, delivering the durable-sync handle through the staged ack. A
/// forward plan re-sends a stored block to the requested recipients.
///
/// A propose plan that finds nothing staged sends nothing. Certification claims our own
/// proposal only after a notarization, which needs our vote, and consensus casts that vote
/// only after the propose plan. Within a process, a proposal is therefore missing only when
/// its round is decided, and a prepare plan may already have sent the block. Prepare and
/// propose plans send nothing for a round at or below the decided cutoff of [`Gates`].
pub(crate) fn broadcast<S, V, N>(
    gates: &Gates<V::Commitment, V::Block>,
    marshal: &Mailbox<S, V, N>,
    commitment: V::Commitment,
    plan: Plan<N>,
) -> Feedback
where
    S: Verifier,
    V: Variant,
    N: Array,
{
    match plan {
        Plan::Prepare { round } => {
            let Some(block) = gates.send_staged(round, commitment) else {
                debug!(%round, %commitment, "no unsent staged candidate to relay early");
                return Feedback::Ok;
            };
            marshal.prepared(round, block, Recipients::All)
        }
        Plan::Propose { round } => {
            let Some((Staged { block, ack }, sent)) = gates.take_staged(round, commitment) else {
                debug!(%round, %commitment, "no staged proposal to relay");
                return Feedback::Ok;
            };
            if sent {
                marshal.verified_deferred(round, block, ack);
                return Feedback::Ok;
            }
            marshal.proposed(round, block, Recipients::All, ack)
        }
        Plan::Forward { round, recipients } => marshal.forward(round, commitment, recipients),
    }
}

/// Reports an activity of consensus in `epoch` for a wrapper: releases the state kept per round
/// in `gates`, then forwards the certificate to marshal if the activity carried one.
///
/// A finalization releases its round and the rounds below it. Any activity releases every epoch
/// before its own, whose engine has been retired. That covers finalized progress that marshal
/// imported while no engine reported it.
pub(crate) fn report<S, V, N>(
    gates: &Gates<V::Commitment, V::Block>,
    marshal: &mut Mailbox<S, V, N>,
    epoch: Epoch,
    certificate: Option<CertificateActivity<S, V::Commitment>>,
) -> Feedback
where
    S: Verifier,
    V: Variant,
    N: Array,
{
    let retired = match &certificate {
        Some(CertificateActivity::Finalization(finalization)) => finalization.round(),
        _ => Round::new(epoch, View::zero()),
    };
    gates.retain_after(retired);
    match certificate {
        Some(CertificateActivity::Notarization(proof)) => {
            let verifying = gates.store_on_delivery(proof.proposal.round, proof.proposal.payload);
            marshal.report_notarization(proof, verifying)
        }
        Some(certificate) => marshal.report_certificate(certificate),
        None => Feedback::Ok,
    }
}
