//! Executable interface contracts for applications of Simplex.
//!
//! Independently observed values must come from the indicated production events.
//! Equality labels stand for complete values (including ordered rosters and packed
//! commitments). Their interpretation must preserve and reflect equality on the trace.
//! Times are event positions in one causal history. A proof of an implication does
//! not establish that an implementor supplies authentic evidence or satisfies its premise.
//!
//! A `Lawful` trait states the laws of an interface as provided methods returning `bool`.
//! A law holds for an implementation when it returns true on every input, and it returns
//! true when its hypothesis fails. The Lean command `#check_lawful` requires a proof of
//! every law for every implementation extracted with a verification crate, and rejects an
//! implementation that overrides a law. A consumer may assume the laws of an implementation
//! that it checked, and of no other. `formal/environment/harness.rs` implements the traits
//! for the production `3f + 1` fault model and fixed epoch strategy.

use crate::formal::{
    claims::inputs::CausalRotatingPrefix,
    environment::model::history::{self, Output},
};

/// A queried position within one epoch, or the offset and authenticated anchor for the next.
enum Position {
    Missing,
    Found(u64, u64),
    Next(usize, u64),
}

fn position(epoch: &CausalRotatingPrefix, floor: u64, offset: usize) -> Position {
    if epoch.payload != floor
        || epoch.floor != 0
        || !history::outputs_admitted(
            epoch.n,
            &epoch.rows,
            epoch.floor,
            epoch.payload,
            &epoch.left,
            &epoch.right,
        )
    {
        return Position::Missing;
    }
    let left: &[Output] = &epoch.left.entries;
    let right: &[Output] = &epoch.right.entries;
    if offset < left.len() && offset < right.len() {
        return Position::Found(left[offset].payload, right[offset].payload);
    }
    if left.len() != right.len() || left.len() == 0 || offset < left.len() {
        return Position::Missing;
    }
    let last = left.len() - 1;
    Position::Next(offset - left.len(), left[last].payload)
}

/// Check a validator/follower output at an arbitrary common ledger index above genesis.
/// The caller supplies consecutive ordinary rotating epochs, complete closed-epoch
/// outputs through the authenticated boundary, and its actual block-to-payload binding.
/// Each closed segment must have equal lengths. The successor starts from the last
/// payload; equal right-side payload follows from authenticated single-epoch agreement.
/// Common committee/configuration and authentic receipts in each epoch are premises.
pub fn epoch_outputs_at(
    genesis: u64,
    epochs: &[CausalRotatingPrefix],
    mut offset: usize,
) -> Option<(u64, u64)> {
    let mut floor = genesis;
    let mut i = 0;
    while i < epochs.len() {
        match position(&epochs[i], floor, offset) {
            Position::Missing => return None,
            Position::Found(left, right) => return Some((left, right)),
            Position::Next(next, boundary) => {
                offset = next;
                floor = boundary;
            }
        }
        i += 1;
    }
    None
}

/// The complete values actually installed in a standard-mode epoch engine.
#[derive(PartialEq, Eq)]
pub struct Parameters {
    pub floor: u64,
    pub participants: u64,
    pub polynomial: u64,
    pub namespace: u64,
    pub elector_v1: bool,
    pub deferred: bool,
}

/// Independently authenticated boundary, ordered DKG result and common chain configuration.
/// Activation times must implement the chain spec at this boundary, including overrides.
pub struct Entry {
    pub floor: u64,
    pub participants: u64,
    pub polynomial: u64,
    pub namespace: u64,
    pub timestamp: u64,
    pub elector_activation: u64,
    pub deferred_activation: u64,
    pub deferred_override: Option<bool>,
}

impl Entry {
    pub fn parameters(&self) -> Parameters {
        Parameters {
            floor: self.floor,
            participants: self.participants,
            polynomial: self.polynomial,
            namespace: self.namespace,
            elector_v1: self.timestamp >= self.elector_activation,
            deferred: match self.deferred_override {
                Some(value) => value,
                None => self.timestamp >= self.deferred_activation,
            },
        }
    }

    pub fn binds_engine(&self, installed: &Parameters) -> bool {
        &self.parameters() == installed
    }
}

/// One authenticated registry entry. Capability ranks are cert-only=0, verifier=1, signer=2.
pub struct Authority {
    pub epoch: u64,
    pub key: u64,
    pub capability: u8,
}

/// Verified old-committee boundary or a pre-existing same-epoch authenticated entry.
/// A speculative fallback or historical tip alone supplies neither witness.
pub struct Authorization {
    pub issuer: u64,
    pub epoch: u64,
    pub next_key: u64,
}

impl Authority {
    /// For startup, the predecessor must trace back to configured or durably authenticated trust.
    pub fn allows(&self, next: &Self, rotation: Option<&Authorization>) -> bool {
        if self.capability > 2 || next.capability > 2 {
            return false;
        }
        match rotation {
            None => {
                next.epoch == self.epoch
                    && next.key == self.key
                    && next.capability >= self.capability
            }
            Some(proof) => {
                proof.issuer == self.key
                    && proof.epoch == self.epoch
                    && self.epoch.checked_add(1) == Some(next.epoch)
                    && next.key == proof.next_key
            }
        }
    }
}

/// A checked rotation chain from the configured trust anchor to a persisted identity.
/// Its issuer and successor are independently bound to the actual authenticated records.
/// An unverified historical certificate cannot supply this witness.
pub struct Checkpoint {
    pub anchor_epoch: u64,
    pub anchor_key: u64,
    pub tip_epoch: u64,
    pub tip_key: u64,
}

impl Checkpoint {
    pub fn permits_restart(&self, anchor: &Authority, installed: &Authority) -> bool {
        self.anchor_epoch == anchor.epoch
            && self.anchor_key == anchor.key
            && self.tip_epoch == installed.epoch
            && self.tip_key == installed.key
            && (self.tip_epoch > self.anchor_epoch
                || (self.tip_epoch == self.anchor_epoch && self.tip_key == self.anchor_key))
    }
}

/// Full crypto transcript identity includes namespace, group key, vote kind, signed
/// proposal/round, both signatures and seed round. The primitive round-trip law
/// supplies the reference verdict for a correctly assembled honest certificate.
pub struct Verification {
    pub transcript: u64,
    pub accepted: bool,
}

/// Reference verification under the key, domain and messages encoded by the transcript.
/// Supply the primitive reference operation independently of either verifier's observed verdict.
pub trait CertificateCheck {
    fn verifies(&self, transcript: u64) -> bool;
}

impl Verification {
    pub fn refines(&self, primitive: &impl CertificateCheck) -> bool {
        self.accepted == primitive.verifies(self.transcript)
    }
}

/// A fresh honest witness at the mode-selected signing gate (prior notarizer for inline,
/// finalizer for deferred). The caller establishes its attribution and actual vote time.
pub struct VoteWitness {
    pub subject: u64,
    pub finalized: bool,
    pub at: u64,
}

/// Successful verification of the actual subject, including parent/context, EL and boundary DKG.
pub struct Completion {
    pub subject: u64,
    pub accepted: bool,
    pub at: u64,
}

impl VoteWitness {
    pub fn binds_completion(&self, deferred: bool, check: &Completion) -> bool {
        self.finalized == deferred
            && self.subject == check.subject
            && check.accepted
            && check.at < self.at
    }
}

/// An unavailable validator abstains. Available validators refine the deterministic verdict
/// for the same block, parent state, rules and DKG outcome supplied by the implementor.
pub fn verdict_refines(available: bool, semantic: bool, observed: Option<bool>) -> bool {
    match observed {
        None => !available,
        Some(verdict) => available && verdict == semantic,
    }
}

/// A successful admission must bind the certificate to the epoch looked up
/// for the independently supplied block height. Rejections impose no obligation.
pub fn admission_binds_epoch(
    accepted: bool,
    block_epoch: Option<u64>,
    certificate_epoch: u64,
) -> bool {
    !accepted || matches!(block_epoch, Some(epoch) if epoch == certificate_epoch)
}

/// For a configured fixed epoch strategy, any admission satisfying the
/// implementor obligation assigns an accepted certificate to the height's quotient.
pub fn accepted_certificate_epoch(
    length: u64,
    height: u64,
    certificate_epoch: u64,
    accepted: bool,
) -> bool {
    if length <= 1 {
        return true;
    }
    let epoch = match crate::fixed_epoch::containing(length, height) {
        Some((epoch, _, _)) => Some(epoch),
        None => None,
    };
    !admission_binds_epoch(accepted, epoch, certificate_epoch)
        || !accepted
        || certificate_epoch == height / length
}

/// A fault model's quorum arithmetic for `n` participants.
///
/// The provided methods are the laws. A law returns true when its hypothesis fails,
/// and holds for an implementation when it returns true on every input.
/// `#check_lawful` requires a Lean proof of every law of every extracted
/// implementation; an implementation that overrides a law is rejected.
pub trait LawfulFaults {
    /// The most participants that may be faulty among `n`.
    fn max_faults(n: u32) -> u32;

    /// The number of participants whose agreement decides among `n`.
    fn quorum(n: u32) -> u32;

    /// A quorum is attainable.
    fn quorum_within(n: u32) -> bool {
        n == 0 || Self::quorum(n) <= n
    }

    /// A quorum is everyone but the tolerated faults.
    fn quorum_complements_faults(n: u32) -> bool {
        if n == 0 {
            return true;
        }
        let faults = Self::max_faults(n);
        faults <= n && Self::quorum(n) == n - faults
    }

    /// Every quorum contains an honest participant.
    fn quorum_exceeds_faults(n: u32) -> bool {
        n == 0 || Self::quorum(n) > Self::max_faults(n)
    }

    /// Any two quorums share an honest participant.
    fn quorums_share_honest(n: u32) -> bool {
        n == 0 || 2 * (Self::quorum(n) as u64) > n as u64 + Self::max_faults(n) as u64
    }

    /// The honest participants of a quorum outnumber the tolerated faults.
    fn quorum_honest_exceeds_faults(n: u32) -> bool {
        n == 0 || Self::quorum(n) as u64 > 2 * (Self::max_faults(n) as u64)
    }
}

/// An epoch strategy: a partition of supported heights into consecutive epochs.
/// A lookup returns `None` for an unsupported height or epoch.
///
/// The provided methods are the laws, as for [`LawfulFaults`].
pub trait LawfulEpocher {
    /// The epoch containing `height` with its first and last heights.
    fn containing(&self, height: u64) -> Option<(u64, u64, u64)>;

    /// The first and last heights of `epoch`.
    fn bounds(&self, epoch: u64) -> Option<(u64, u64)>;

    /// A successful lookup returns the bounds of its epoch, and they contain the height.
    fn contains_height(&self, height: u64) -> bool {
        let Some((epoch, first, last)) = self.containing(height) else {
            return true;
        };
        first <= height
            && height <= last
            && matches!(self.bounds(epoch), Some((low, high)) if low == first && high == last)
    }

    /// Epochs do not decrease with height.
    fn monotone(&self, low: u64, high: u64) -> bool {
        if low > high {
            return true;
        }
        match (self.containing(low), self.containing(high)) {
            (Some((before, _, _)), Some((after, _, _))) => before <= after,
            _ => true,
        }
    }

    /// An epoch starts right after its predecessor ends.
    fn adjacent(&self, epoch: u64) -> bool {
        let Some(next) = epoch.checked_add(1) else {
            return true;
        };
        match (self.bounds(epoch), self.bounds(next)) {
            (Some((_, last)), Some((first, _))) => last.checked_add(1) == Some(first),
            _ => true,
        }
    }
}

/// Certificate admission against an epoch strategy. The implementor's `admits` reports
/// its actual admission outcome for a block height and the certificate's signed epoch.
///
/// The law [`Self::binds_epoch`] is the implementor obligation [`admission_binds_epoch`].
pub trait LawfulEpochAdmission {
    type Epocher: LawfulEpocher;

    /// The strategy that the admission looks heights up in.
    fn epocher(&self) -> &Self::Epocher;

    /// Whether a certificate signed for `certificate_epoch` is admitted for a block at `height`.
    fn admits(&self, height: u64, certificate_epoch: u64) -> bool;

    /// An admitted certificate is signed for the epoch containing the block's height.
    fn binds_epoch(&self, height: u64, certificate_epoch: u64) -> bool {
        let admitted = self.admits(height, certificate_epoch);
        match self.epocher().containing(height) {
            Some((epoch, _, _)) => admission_binds_epoch(admitted, Some(epoch), certificate_epoch),
            None => admission_binds_epoch(admitted, None, certificate_epoch),
        }
    }
}

/// A durability observation and a later acknowledgement for the queried block.
/// The canonical hash is read at the queried height, independently of the ack.
pub struct Persistence {
    pub height: u64,
    pub hash: u64,
    pub durable_height: u64,
    pub canonical_hash: u64,
    pub persisted_at: u64,
    pub acknowledged_at: u64,
}

impl Persistence {
    pub fn permits_ack(&self) -> bool {
        self.height <= self.durable_height
            && self.hash == self.canonical_hash
            && self.persisted_at <= self.acknowledged_at
    }
}

/// Reopened canonical ancestry at the persisted floor height and the crash cut under review.
pub struct ReopenedFloor {
    pub height: u64,
    pub hash: u64,
    pub floor_at: u64,
    pub crash_at: u64,
    pub durable_height: u64,
    pub canonical_hash: u64,
}

impl ReopenedFloor {
    pub fn binds_receipt(&self, receipt: &Persistence) -> bool {
        self.height == receipt.height
            && self.hash == receipt.hash
            && receipt.acknowledged_at <= self.floor_at
            && self.floor_at <= self.crash_at
            && self.durable_height >= receipt.durable_height
            && self.canonical_hash == receipt.canonical_hash
    }
}

/// The authenticated certificate and its resolved block. The caller supplies the verifier
/// selected from authenticated epoch authority and the block height's independent lookup.
pub struct CertifiedBlock {
    pub verified: bool,
    pub certificate_epoch: u64,
    pub block_epoch: Option<u64>,
    pub commitment: u64,
    pub body_commitment: u64,
    pub hash: u64,
}

/// Recorded write completions for the actual block and certificate, tied to the same commitment.
/// A buffered Marshal Tip alone cannot supply these completions.
pub struct SyncedPair {
    pub commitment: u64,
    pub block_hash: u64,
    pub block_at: u64,
    pub certificate_at: u64,
}

impl CertifiedBlock {
    pub fn authorizes(&self, target: u64) -> bool {
        self.verified
            && admission_binds_epoch(true, self.block_epoch, self.certificate_epoch)
            && self.commitment == self.body_commitment
            && self.hash == target
    }
}

impl SyncedPair {
    pub fn available(&self, block: &CertifiedBlock, at: u64) -> bool {
        self.commitment == block.commitment
            && self.block_hash == block.hash
            && self.block_at <= at
            && self.certificate_at <= at
    }
}

/// One completed catch-up service round, with the target fixed for the run.
/// A lagging node obtains the authenticated next boundary and enters its successor.
/// The implementor must show such rounds occur under the stated availability/fairness
/// assumptions, including repair beyond the retention window and persistence backpressure.
pub fn services_boundary(before: u64, target: u64, after: u64) -> bool {
    if before < target {
        before.checked_add(1) == Some(after)
    } else {
        after == before
    }
}

/// Bounds for the message family and transport on both ends, including framing overhead.
pub fn frame_bounds(
    payload: u32,
    prefix: u32,
    family_bound: u32,
    sender: u32,
    receiver: u32,
    transport: u32,
) -> bool {
    let Some(bound) = family_bound.checked_add(prefix) else {
        return false;
    };
    payload <= family_bound
        && bound <= sender
        && bound <= receiver
        && sender <= transport
        && receiver <= transport
}

/// Duration observations have a common unit and represent the skip-enabled configuration.
pub struct Timing {
    pub leader: u64,
    pub certify: u64,
    pub retry: u64,
    pub skip: u64,
    pub retention: u64,
}

impl Timing {
    pub fn validated(&self) -> bool {
        self.leader > 0
            && self.retry > 0
            && self.certify > self.leader
            && self.skip > self.certify
            && self.skip > self.retry
            && self.retention > 0
    }

    pub fn installed_as(&self, engine: &Self) -> bool {
        self.leader == engine.leader
            && self.certify == engine.certify
            && self.retry == engine.retry
            && self.skip == engine.skip
            && self.retention == engine.retention
    }
}

/// Universal consequences of the implementor obligations above.
pub mod guarantees {
    use super::*;

    /// Every represented common position in the concatenated epoch logs has equal payloads.
    /// To apply this conclusion the implementor proves `epoch_outputs_at` returns its two
    /// actual observations at that position. An absent observation supplies no evidence.
    pub fn multi_epoch_consistency(
        genesis: u64,
        epochs: &[CausalRotatingPrefix],
        offset: usize,
    ) -> bool {
        match epoch_outputs_at(genesis, epochs, offset) {
            Some((left, right)) => left == right,
            None => true,
        }
    }

    /// Two successful entries bound to the same authenticated evidence install identical parameters.
    pub fn epoch_parameter_agreement(entry: &Entry, left: &Parameters, right: &Parameters) -> bool {
        !entry.binds_engine(left) || !entry.binds_engine(right) || left == right
    }

    /// Successful authorized writes preserve or upgrade a same-scope identity; rotations
    /// advance exactly one epoch and install the successor named by the authenticated outcome.
    pub fn scheme_upgrade_integrity(
        old: &Authority,
        new: &Authority,
        proof: Option<&Authorization>,
    ) -> bool {
        if !old.allows(new, proof) {
            return true;
        }
        if old.epoch == new.epoch {
            old.key == new.key && old.capability <= new.capability
        } else {
            matches!(proof, Some(p) if p.next_key == new.key && p.issuer == old.key)
                && new.epoch > old.epoch
                && new.epoch - old.epoch == 1
        }
    }

    /// Restart cannot roll an authenticated epoch backward or replace the configured
    /// key in place. An advanced installation must be the tip of a verified rotation chain.
    pub fn restart_authority(
        anchor: &Authority,
        installed: &Authority,
        checkpoint: &Checkpoint,
    ) -> bool {
        !checkpoint.permits_restart(anchor, installed)
            || (installed.epoch >= anchor.epoch
                && (installed.key == anchor.key || installed.epoch > anchor.epoch)
                && installed.key == checkpoint.tip_key)
    }

    /// Full and identity-only verifiers both accept an honestly assembled reference-valid transcript.
    pub fn sign_verify_agreement(
        primitive: &impl CertificateCheck,
        signed: u64,
        full: &Verification,
        identity: &Verification,
    ) -> bool {
        !primitive.verifies(signed)
            || full.transcript != signed
            || identity.transcript != signed
            || !full.refines(primitive)
            || !identity.refines(primitive)
            || (full.accepted && identity.accepted)
    }

    /// A fresh finalization with the mode-selected honest witness has a timely positive verdict
    /// on its exact subject. The certificate-to-honest-witness bridge is an implementor premise.
    pub fn mode_validity(
        subject: u64,
        deferred: bool,
        vote: &VoteWitness,
        check: &Completion,
    ) -> bool {
        subject != vote.subject
            || !vote.binds_completion(deferred, check)
            || (check.subject == subject && check.accepted && check.at < vote.at)
    }

    /// Two available verifiers agree. An honestly built, semantically valid proposal is never
    /// rejected by a conforming verifier, even when its local inputs are temporarily unavailable.
    pub fn verification_verdicts(
        semantic: bool,
        a_ready: bool,
        b_ready: bool,
        a: Option<bool>,
        b: Option<bool>,
    ) -> bool {
        !verdict_refines(a_ready, semantic, a)
            || !verdict_refines(b_ready, semantic, b)
            || ((!a_ready
                || !b_ready
                || matches!((a, b), (Some(left), Some(right)) if left == right))
                && (!semantic || (!matches!(a, Some(false)) && !matches!(b, Some(false)))))
    }

    /// Composes the laws [`LawfulEpochAdmission::binds_epoch`] and
    /// [`LawfulEpocher::contains_height`] for any implementations: an admitted certificate's
    /// signed epoch has the bounds that the height's lookup returned, and they contain the
    /// height. The hypothesis `lawful` restates the two laws on the required methods, since
    /// a statement about every implementation cannot assume laws checked per implementation.
    pub fn admitted_epoch_contains_height<A: LawfulEpochAdmission>(
        admission: &A,
        height: u64,
        certificate_epoch: u64,
    ) -> bool {
        let epocher = admission.epocher();
        let admitted = admission.admits(height, certificate_epoch);
        let Some((epoch, first, last)) = epocher.containing(height) else {
            return !admission_binds_epoch(admitted, None, certificate_epoch) || !admitted;
        };
        let lawful = admission_binds_epoch(admitted, Some(epoch), certificate_epoch)
            && first <= height
            && height <= last
            && matches!(epocher.bounds(epoch), Some((low, high)) if low == first && high == last);
        !lawful
            || !admitted
            || matches!(epocher.bounds(certificate_epoch), Some((low, high))
                if low == first && high == last && low <= height && height <= high)
    }

    /// At a crash cut, a persisted Marshal floor must have an earlier ack. Durable ancestry
    /// at the queried floor height survives reopening Reth. A missing body may await repair;
    /// this contract is for a successfully restored floor with a resolved canonical hash.
    pub fn crash_frontier_safety(receipt: &Persistence, floor: &ReopenedFloor) -> bool {
        !receipt.permits_ack()
            || !floor.binds_receipt(receipt)
            || (floor.height <= floor.durable_height
                && floor.hash == floor.canonical_hash
                && receipt.persisted_at <= floor.crash_at)
    }

    /// Strong forkchoice submission contract. Both independent syncs must precede submission
    /// on the authenticated block; this does not follow from ordinary buffered Tip delivery.
    pub fn follower_forkchoice(
        target: u64,
        at: u64,
        block: &CertifiedBlock,
        pair: &SyncedPair,
    ) -> bool {
        !block.authorizes(target)
            || !pair.available(block, at)
            || (block.verified
                && pair.block_hash == target
                && pair.commitment == block.body_commitment
                && block.block_epoch == Some(block.certificate_epoch)
                && pair.block_at <= at
                && pair.certificate_at <= at)
    }

    /// A serviced round preserves the deadline invariant: if the outstanding gap fits
    /// in the remaining rounds, the new gap fits after consuming one. At zero budget
    /// the invariant entails catch-up. The Lean corollary iterates this over a finite trace.
    pub fn catch_up_deadline(before: u64, target: u64, after: u64, rounds: u64) -> bool {
        if rounds == 0 || !services_boundary(before, target, after) {
            return true;
        }
        target.saturating_sub(before) > rounds || target.saturating_sub(after) < rounds
    }

    /// An actual wire frame's payload, prefix, configured local send and remote receive
    /// caps, and the transport's representable maximum. Codec validity and the proven
    /// message-family size bound must refer to the very same standard/coded frame.
    pub fn frame_admissibility(
        payload: u32,
        prefix: u32,
        family_bound: u32,
        sender: u32,
        receiver: u32,
        transport: u32,
    ) -> bool {
        if !frame_bounds(payload, prefix, family_bound, sender, receiver, transport) {
            return true;
        }
        matches!(payload.checked_add(prefix), Some(size) if size <= sender && size <= receiver && size <= transport)
    }

    /// Timing portion of engine admission with skipping enabled. The external parser or
    /// validation must also guarantee positive leader and retry durations. Units are common.
    pub fn timing_admissibility(configured: &Timing, engine: &Timing) -> bool {
        !configured.validated() || !configured.installed_as(engine) || engine.validated()
    }

    /// A request no older than the configured retention window stays above the eviction
    /// cutoff. Older schemes need authenticated repair for catch-up to make progress.
    pub fn retention_covers_lag(current: u64, requested: u64, retained: u64) -> bool {
        requested > current
            || current - requested > retained
            || requested >= current.saturating_sub(retained)
    }
}
