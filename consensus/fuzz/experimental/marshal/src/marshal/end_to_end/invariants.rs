//! During-execution and end-of-run invariants for the multi-node marshal model.
//!
//! These checks cover both the marshal/application boundary and observations
//! made while Simplex drives marshal. They panic on violation with the
//! offending state, matching the rest of the consensus fuzz crate.
//!
//! Delivery checks operate on the sink's append-only delivery log
//! ([`Application::delivered`]) -- the actual `(height, digest)` arrival
//! sequence -- rather than a by-height snapshot, so out-of-order delivery,
//! gaps, duplicates, and same-height forks are all observable (a by-height map
//! would silently overwrite them).

use super::{
    MAX_REQUIRED,
    app::{ApplicationChoice, BlockContextRegistry},
    committee,
    finalized_log::{FinalizedLog, Link},
    scenario::{Role, SETTLE, ScenarioOutcome},
    twins::stack::MarshalChoice,
};
use commonware_actor::Feedback;
use commonware_coding::Scheme as CodingScheme;
use commonware_consensus::{
    Block, CertifiableBlock, Handoff, Reporter,
    simplex::{
        marshal::mocks::application::Application,
        types::{Activity, Context as SimplexContext},
    },
    types::{Epocher, Height, Round, TermLength, ViewDelta, coding::Commitment},
};
use commonware_consensus_fuzz_core::{
    mode_liveness::{self, ElectorKind, LivenessDecision, ModeLivenessInput},
    network::CertificatePoison,
    reach,
    simplex::Simplex,
};
use commonware_cryptography::{Digest, Digestible, Hasher, sha256::Digest as Sha256Digest};
use commonware_p2p::simulated::Oracle;
use commonware_runtime::deterministic;
use commonware_utils::{Array, sync::Mutex};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    fmt::Debug,
    num::NonZeroUsize,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

type PublicKeyOf<P> =
    <<P as Simplex>::Scheme as commonware_cryptography::certificate::Roster>::Name;
type GenericCtx<P, D> = SimplexContext<D, PublicKeyOf<P>>;
type VerifiedContexts<P, D> = HashMap<(Round, D), Vec<GenericCtx<P, D>>>;
type CertifyVerdicts<D> = HashMap<(Round, D), (usize, bool)>;
type ProposedBlocks<D> = HashSet<(usize, Round, D)>;
type Certifiers<D> = HashMap<(Round, D), HashSet<usize>>;
/// The honest voters of a payload, each with how it stood on the payload's
/// parent when it voted.
type Voters<D> = HashMap<(Round, D), HashMap<usize, VoterStanding>>;

/// How an honest voter of a payload stood on the payload's parent when it voted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum VoterStanding {
    /// The incoming leader's early vote from a `Vote` handoff, which marshal
    /// requests only over an uncertified parent.
    EarlyLeader,
    Certified,
    Uncertified,
}

/// Labels an honest node's application prepare (marshal's Build branch) counts
/// under, by the decision it answers.
pub const PREPARE_WAIT: &str = "prepare_wait";
pub const PREPARE_STAGE: &str = "prepare_stage";
pub const PREPARE_VOTE: &str = "prepare_vote";
/// Label an honest node's staged boundary re-proposal counts under.
pub const PREPARE_REUSE: &str = "prepare_reuse";
/// Label a proposal an honest node is asked to verify in a view its application
/// rejects counts under. Honest proposers skip such views, so the proposal is the
/// byzantine node's.
pub const REJECTED_VIEW_OFFER: &str = "rejected_view_offer";
/// Label an honest node's application counts under when it is asked to build
/// (`propose` or `prepare`) in a view it rejects, and builds nothing.
pub const REJECTED_VIEW_BUILD: &str = "rejected_view_build";
/// Label an honest leader's early vote whose parent sits in a view its
/// application rejects counts under: the uncertified handoff parent is a block
/// the application rejects.
pub const REJECTED_PARENT_VOTE: &str = "rejected_parent_vote";
/// Label an honest leader's early vote whose parent the compromised proposer
/// corrupted counts under.
pub const CORRUPTED_PARENT_VOTE: &str = "corrupted_parent_vote";
/// Label a term-start child notarized at an honest node while exactly one honest
/// node had certified its parent counts under.
pub const SINGLE_CERTIFIER_TERM_START: &str = "term_start_single_certifier";
/// Label a term-start child notarized at an honest node after its leader's early
/// vote, with exactly one honest voter that had certified its parent when it
/// voted, counts under: the handoff composition where the child's quorum carries
/// a single honest certifier of the outgoing term's last block.
pub const SINGLE_CERTIFIER_QUORUM: &str = "term_start_single_certifier_quorum";

/// Whether a run's end-of-run oracle also demands post-GST progress: the
/// shared table's decision ([`mode_liveness::evaluate`]) without its reason.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Liveness {
    /// A run that stalls after GST fails.
    Checked,
    /// A stall is allowed by contract ([`mode_liveness::SafetyOnlyReason`]):
    /// the run checks safety only.
    SafetyOnly,
}

impl From<LivenessDecision> for Liveness {
    fn from(decision: LivenessDecision) -> Self {
        match decision {
            LivenessDecision::Checked => Self::Checked,
            LivenessDecision::SafetyOnly(_) => Self::SafetyOnly,
        }
    }
}

impl Liveness {
    /// The modes of a marshal run whose handoff, lookahead and term length
    /// are sampled, every other axis liveness-safe: the armed committee
    /// ([`committee::armed`], `N4F1C3` unless a run armed another) under a
    /// round robin (the block-dissemination elector is one after its first
    /// term),
    /// every honest engine at the run's handoff, an always-accepting
    /// application, no forged workload, no withheld block, default knobs,
    /// homogeneous settings, no congestion, channel cut or fault profile past
    /// GST and no pruning. A runner changes the axes it samples.
    pub(crate) fn mode(
        handoff: Handoff<()>,
        optimistic_views: ViewDelta,
        term_length: TermLength,
    ) -> ModeLivenessInput {
        let committee = committee::armed();
        ModeLivenessInput {
            configuration_valid: committee.is_valid(),
            faults: committee.faults,
            elector: ElectorKind::Cyclic,
            handoff,
            any_honest_votes_early: handoff == Handoff::Vote(()),
            term_length,
            optimistic_views,
            accepting_application: true,
            forged_workload: false,
            withheld_block: false,
            knobs_liveness_safe: true,
            hetero_liveness_safe: true,
            congestion_liveness_safe: true,
            channel_cut_liveness_safe: true,
            fault_profile_liveness_safe: true,
            prune_completed_epochs: false,
        }
    }

    /// The decision for a run whose modes are `mode`.
    pub(crate) fn decide(mode: ModeLivenessInput) -> Self {
        mode_liveness::evaluate(mode).into()
    }

    /// The decision for a run whose handoff, lookahead and term length are
    /// sampled, every other axis liveness-safe ([`Self::mode`]): checked
    /// under every handoff, as the round robin is cyclic.
    ///
    /// `Handoff::Wait` and `Handoff::Stage` cast no early vote. Under
    /// `Handoff::Vote` the Byzantine leader's term and its honest successor's,
    /// whose early vote can be stranded on an uncertified parent, can fail to
    /// finalize; the next term has an honest leader with an honest
    /// predecessor, so it finalizes after GST.
    pub(crate) fn sampled(
        handoff: Handoff<()>,
        optimistic_views: ViewDelta,
        term_length: TermLength,
    ) -> Self {
        Self::decide(Self::mode(handoff, optimistic_views, term_length))
    }
}

pub(crate) trait ConsensusParentDigest: Digest {
    fn block_digest(&self) -> Sha256Digest;
}

impl ConsensusParentDigest for Sha256Digest {
    fn block_digest(&self) -> Sha256Digest {
        *self
    }
}

impl<B: Digestible<Digest = Sha256Digest>, C: CodingScheme, H: Hasher> ConsensusParentDigest
    for Commitment<B, C, H>
{
    fn block_digest(&self) -> Sha256Digest {
        self.block()
    }
}

struct CertificationState<D: Digest> {
    agreement: CertifyVerdicts<D>,
    proposals: ProposedBlocks<D>,
    /// The honest nodes whose certification of a payload returned true.
    certifiers: Certifiers<D>,
    voters: Voters<D>,
}

impl<D: Digest> Default for CertificationState<D> {
    fn default() -> Self {
        Self {
            agreement: HashMap::new(),
            proposals: HashSet::new(),
            certifiers: HashMap::new(),
            voters: HashMap::new(),
        }
    }
}

/// Ensures correct non-inline automata return the same completed certification
/// verdict for the same `(round, digest)`. Direct drivers may also record
/// completed proposals to ensure no marshal choice certifies them as false on
/// the proposing node.
///
/// Inline certification structurally returns `true`, so false-verdict
/// agreement, self-proposal rejection, and certification-poisoning checks are
/// unreachable on Inline stacks. Their split-header coverage is verify-side.
#[derive(Clone)]
pub(crate) struct CertificationAgreementInvariant<D: Digest = Sha256Digest> {
    state: Arc<Mutex<CertificationState<D>>>,
    stack: Arc<str>,
    skip_cross_node_agreement: bool,
    term_length: TermLength,
}

impl<D: Digest> CertificationAgreementInvariant<D> {
    pub(crate) fn new(stack: Arc<str>, marshal: MarshalChoice, term_length: TermLength) -> Self {
        Self {
            state: Arc::new(Mutex::new(CertificationState::default())),
            stack,
            skip_cross_node_agreement: matches!(marshal, MarshalChoice::Inline),
            term_length,
        }
    }

    pub(crate) fn coding(stack: Arc<str>, term_length: TermLength) -> Self {
        Self {
            state: Arc::new(Mutex::new(CertificationState::default())),
            stack,
            skip_cross_node_agreement: false,
            term_length,
        }
    }

    /// Records honest `validator`'s early vote for `digest` in `child`, answered
    /// to a handoff over an uncertified parent.
    pub(crate) fn record_early_vote(&self, validator: usize, child: Round, digest: D) {
        self.state
            .lock()
            .voters
            .entry((child, digest))
            .or_default()
            .insert(validator, VoterStanding::EarlyLeader);
    }

    /// Records that honest `validator` votes for `digest` in `child`, whose parent
    /// is `parent`, noting whether it has certified that parent by now.
    pub(crate) fn record_vote(
        &self,
        validator: usize,
        child: Round,
        digest: D,
        parent: (Round, D),
    ) {
        let mut state = self.state.lock();
        let standing = if state
            .certifiers
            .get(&parent)
            .is_some_and(|certifiers| certifiers.contains(&validator))
        {
            VoterStanding::Certified
        } else {
            VoterStanding::Uncertified
        };
        state
            .voters
            .entry((child, digest))
            .or_default()
            .insert(validator, standing);
    }

    /// Records that an honest node holds a notarization of `digest` in `child`,
    /// whose parent is `parent`. A term-start child notarized while exactly one
    /// honest node has certified its parent counts under
    /// [SINGLE_CERTIFIER_TERM_START]; one voted for early by its leader whose
    /// other recorded honest voters include exactly one that had certified the
    /// parent when it voted counts under [SINGLE_CERTIFIER_QUORUM].
    pub(crate) fn record_notarized(&self, child: Round, digest: D, parent: (Round, D)) {
        if !child.view().is_term_start(self.term_length) {
            return;
        }
        let state = self.state.lock();
        if state
            .certifiers
            .get(&parent)
            .is_some_and(|certifiers| certifiers.len() == 1)
        {
            reach::record(SINGLE_CERTIFIER_TERM_START);
        }
        if state.voters.get(&(child, digest)).is_some_and(|voters| {
            let standing = |wanted: VoterStanding| {
                voters
                    .values()
                    .filter(|standing| **standing == wanted)
                    .count()
            };
            standing(VoterStanding::EarlyLeader) == 1 && standing(VoterStanding::Certified) == 1
        }) {
            reach::record(SINGLE_CERTIFIER_QUORUM);
        }
    }

    pub(crate) fn record_proposal(&self, validator: usize, round: Round, digest: D) {
        self.state
            .lock()
            .proposals
            .insert((validator, round, digest));
    }

    pub(crate) fn check_certify_agreement(
        &self,
        validator: usize,
        round: Round,
        digest: D,
        verdict: bool,
    ) {
        let mut state = self.state.lock();
        assert!(
            verdict || !state.proposals.contains(&(validator, round, digest)),
            "marshal automaton certified its own proposal as false: honest node{validator} \
             round={round} digest={digest}; stack={}",
            self.stack,
        );
        if verdict {
            state
                .certifiers
                .entry((round, digest))
                .or_default()
                .insert(validator);
        }

        if self.skip_cross_node_agreement {
            return;
        }

        if let Some((first_validator, first_verdict)) = state.agreement.get(&(round, digest)) {
            assert_eq!(
                *first_verdict, verdict,
                "marshal automaton certify agreement violated: honest node{first_validator} \
                 returned {first_verdict} but honest node{validator} returned {verdict} for \
                 round={round} digest={digest}; stack={}",
                self.stack,
            );
            return;
        }
        state
            .agreement
            .insert((round, digest), (validator, verdict));
    }
}

#[derive(Clone, Copy)]
pub(crate) enum MarshalObservation {
    Deferred,
    Inline,
    Coding,
}

impl From<MarshalChoice> for MarshalObservation {
    fn from(marshal: MarshalChoice) -> Self {
        match marshal {
            MarshalChoice::Deferred => Self::Deferred,
            MarshalChoice::Inline => Self::Inline,
        }
    }
}

impl std::fmt::Display for MarshalObservation {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Deferred => formatter.write_str("deferred"),
            Self::Inline => formatter.write_str("inline"),
            Self::Coding => formatter.write_str("coding"),
        }
    }
}

/// Ensures a rejection scoped to one proposal header cannot poison
/// certification of the same payload under its embedded header.
pub(crate) struct HeaderMismatchInvariant<
    P: Simplex,
    C: Copy,
    D: ConsensusParentDigest = Sha256Digest,
> {
    verified_contexts: Arc<Mutex<VerifiedContexts<P, D>>>,
    missing_block_contexts: Arc<AtomicUsize>,
    block_contexts: BlockContextRegistry<GenericCtx<P, D>>,
    app_choice: ApplicationChoice,
    app_config: C,
    rejects: fn(ApplicationChoice, C, &GenericCtx<P, D>) -> bool,
    marshal: MarshalObservation,
    stack: Arc<str>,
}

impl<P: Simplex, C: Copy, D: ConsensusParentDigest> Clone for HeaderMismatchInvariant<P, C, D> {
    fn clone(&self) -> Self {
        Self {
            verified_contexts: self.verified_contexts.clone(),
            missing_block_contexts: self.missing_block_contexts.clone(),
            block_contexts: self.block_contexts.clone(),
            app_choice: self.app_choice,
            app_config: self.app_config,
            rejects: self.rejects,
            marshal: self.marshal,
            stack: self.stack.clone(),
        }
    }
}

impl<P: Simplex, C: Copy, D: ConsensusParentDigest> HeaderMismatchInvariant<P, C, D> {
    pub(crate) fn new(
        app_choice: ApplicationChoice,
        app_config: C,
        rejects: fn(ApplicationChoice, C, &GenericCtx<P, D>) -> bool,
        block_contexts: BlockContextRegistry<GenericCtx<P, D>>,
        marshal: MarshalChoice,
        stack: Arc<str>,
    ) -> Self {
        Self {
            verified_contexts: Arc::new(Mutex::new(HashMap::new())),
            missing_block_contexts: Arc::new(AtomicUsize::new(0)),
            block_contexts,
            app_choice,
            app_config,
            rejects,
            marshal: marshal.into(),
            stack,
        }
    }

    pub(crate) fn coding(
        app_choice: ApplicationChoice,
        app_config: C,
        rejects: fn(ApplicationChoice, C, &GenericCtx<P, D>) -> bool,
        block_contexts: BlockContextRegistry<GenericCtx<P, D>>,
        stack: Arc<str>,
    ) -> Self {
        Self {
            verified_contexts: Arc::new(Mutex::new(HashMap::new())),
            missing_block_contexts: Arc::new(AtomicUsize::new(0)),
            block_contexts,
            app_choice,
            app_config,
            rejects,
            marshal: MarshalObservation::Coding,
            stack,
        }
    }

    pub(crate) fn record_verify(&self, context: GenericCtx<P, D>, digest: D) {
        self.verified_contexts
            .lock()
            .entry((context.round, digest))
            .or_default()
            .push(context);
    }

    pub(crate) fn block_context(&self, digest: &D) -> Option<GenericCtx<P, D>> {
        self.block_contexts.get(&digest.block_digest())
    }

    /// Whether the honest applications reject every block proposed under `context`.
    pub(crate) fn rejects_context(&self, context: &GenericCtx<P, D>) -> bool {
        (self.rejects)(self.app_choice, self.app_config, context)
    }

    /// Whether the compromised proposer corrupted the block behind `digest`.
    pub(crate) fn corrupted(&self, digest: &D) -> bool {
        self.block_contexts.is_corrupted(&digest.block_digest())
    }

    pub(crate) fn verification_mismatch(
        &self,
        context: &GenericCtx<P, D>,
        block_context: &GenericCtx<P, D>,
        digest: D,
    ) -> bool {
        if digest == context.parent.1 {
            return false;
        }
        match self.marshal {
            MarshalObservation::Deferred | MarshalObservation::Coding => block_context != context,
            MarshalObservation::Inline => block_context.parent.1 != context.parent.1,
        }
    }

    pub(crate) fn marshal(&self) -> MarshalObservation {
        self.marshal
    }

    pub(crate) fn stack(&self) -> &str {
        &self.stack
    }

    pub(crate) fn missing_block_contexts(&self) -> usize {
        self.missing_block_contexts.load(Ordering::Relaxed)
    }

    fn observed_mismatch(&self, round: Round, digest: D) -> bool {
        if matches!(self.marshal, MarshalObservation::Inline) {
            return false;
        }
        let block_context = self.block_context(&digest);
        #[cfg(test)]
        let block_context = block_context.filter(|_| !seams::drop_registration());
        let Some(block_context) = block_context else {
            self.missing_block_contexts.fetch_add(1, Ordering::Relaxed);
            return false;
        };
        let mismatch = self
            .verified_contexts
            .lock()
            .get(&(round, digest))
            .is_some_and(|contexts| {
                contexts
                    .iter()
                    .any(|context| self.verification_mismatch(context, &block_context, digest))
            });
        mismatch
            && !(self.rejects)(self.app_choice, self.app_config, &block_context)
            && !self.breaks_parent_link(&digest, &block_context)
    }

    /// Whether the block behind `digest` does not follow the parent its embedded
    /// context `block_context` names: it carries another parent digest, or a
    /// height that is not one above that parent's. Marshal refuses such a block
    /// at certification under any header. A link the registry does not hold
    /// decides nothing.
    fn breaks_parent_link(&self, digest: &D, block_context: &GenericCtx<P, D>) -> bool {
        let Some(link) = self.block_contexts.link(&digest.block_digest()) else {
            return false;
        };
        let parent = block_context.parent.1.block_digest();
        if link.parent != parent {
            return true;
        }
        self.block_contexts
            .link(&parent)
            .is_some_and(|parent| link.height.previous() != Some(parent.height))
    }

    /// Check a completed certification outcome after a header-mismatching verification.
    /// A refusal passes when the honest applications reject the block's embedded
    /// context, or when the block does not follow the parent that context names.
    pub(crate) fn check_certification(&self, round: Round, digest: D, verdict: bool) {
        #[cfg(test)]
        let verdict = verdict && !seams::refuse();
        if verdict {
            return;
        }
        let mismatch = self.observed_mismatch(round, digest);
        assert!(
            !mismatch,
            "marshal invariant violated: certification reused a \
             header-scoped verification rejection; stack={} missing_block_contexts={}",
            self.stack,
            self.missing_block_contexts(),
        );
    }
}

/// The start of the failure message of [`check_block_contexts_registered`].
pub(crate) const UNREGISTERED_BLOCK_CONTEXTS: &str =
    "honest marshal profile observed unregistered block contexts";

/// Invariant: in a run whose validators are all honest, the header-mismatch
/// observation of every node (`invariants`, one per node) found the registered
/// context of every block whose certification it judged refused
/// ([`HeaderMismatchInvariant::missing_block_contexts`]). Every proposer of such
/// a run registers the context of each block it builds, so a block without one
/// is a refusal the observation could not judge.
///
/// # Panics
///
/// With [`UNREGISTERED_BLOCK_CONTEXTS`], the stack and the count of each node
/// that missed a context.
pub(crate) fn check_block_contexts_registered<P: Simplex, C: Copy, D: ConsensusParentDigest>(
    invariants: &[HeaderMismatchInvariant<P, C, D>],
) {
    let missing: Vec<(usize, usize)> = invariants
        .iter()
        .map(HeaderMismatchInvariant::missing_block_contexts)
        .enumerate()
        .filter(|(_, missing)| *missing > 0)
        .collect();
    let Some(stack) = invariants.first().map(HeaderMismatchInvariant::stack) else {
        return;
    };
    assert!(
        missing.is_empty(),
        "{UNREGISTERED_BLOCK_CONTEXTS}: stack={stack} (node, missing)={missing:?}"
    );
}

/// The test seam of the header-mismatch observation's block-context lookup.
#[cfg(test)]
pub(crate) mod seams {
    use std::cell::Cell;

    /// Where the planted refusal of an unregistered block stands.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Stage {
        /// The next certification judged counts as refused.
        Armed,
        /// The block of the refusal just judged has no registered context.
        Dropping,
    }

    thread_local! {
        static UNREGISTERED: Cell<Option<Stage>> = const { Cell::new(None) };
    }

    /// The guard of [`plant_unregistered_refusal`]: on drop, it clears a plant
    /// that no check took.
    #[must_use = "the plant clears when the guard drops"]
    pub(crate) struct Planted;

    impl Drop for Planted {
        fn drop(&mut self) {
            UNREGISTERED.set(None);
        }
    }

    /// Plants, on this thread for the life of the guard, a refused
    /// certification of a block whose context registration was dropped: the
    /// first certification a header-mismatch observation judges is judged as
    /// refused, and its block's context is not found. What consensus received
    /// is unchanged.
    pub(crate) fn plant_unregistered_refusal() -> Planted {
        UNREGISTERED.set(Some(Stage::Armed));
        Planted
    }

    /// Whether the certification being judged counts as refused, spending the
    /// armed plant.
    pub(super) fn refuse() -> bool {
        if UNREGISTERED.get() == Some(Stage::Armed) {
            UNREGISTERED.set(Some(Stage::Dropping));
            return true;
        }
        false
    }

    /// Whether the refused block's context lookup misses, spending the plant.
    pub(super) fn drop_registration() -> bool {
        if UNREGISTERED.get() == Some(Stage::Dropping) {
            UNREGISTERED.set(None);
            return true;
        }
        false
    }
}

/// Invariant: a certificate backfill answer the requester cannot act on must
/// not retire the fetch.
///
/// A node that accepts a notarization whose block never arrives still needs a
/// certificate for that view: until it has one it can neither vote on nor build
/// a later proposal, so the view must be fetched again. Called once that node
/// has stopped delivering blocks, so the absence of any answer matched to a
/// fresh request for the view is evidence that the fetch was retired by an
/// answer which resolved nothing.
pub(super) fn check_certificate_backfill_retry<P: commonware_utils::Array>(
    poison: &CertificatePoison<P>,
    progress: &str,
) {
    let Some(view) = poison.view() else {
        return;
    };
    assert!(
        poison.retries_answered() > 0,
        "marshal certificate backfill starved: a response for view {view} carried a notarization \
         that can never certify, no later request for that view was ever answered, and the node \
         stopped delivering blocks;{progress}"
    );
}

/// Where a node's delivery log continues after a restart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Restart {
    /// The index in the log of the first delivery of the new incarnation.
    pub(crate) at: usize,
    /// The height the recovered marshal dispatches first: one above its
    /// processed height, or the first height of its start when it had
    /// processed nothing ([`StartAt::recovered`]).
    pub(crate) from: Height,
}

/// The heights a crashed marshal may recover as its first dispatch.
///
/// `min_durable` is the highest processed height known durable at the crash: the
/// processed height the actor answered before the cut (the actor syncs its progress
/// before it serves a call), or, when the incarnation delivered more than
/// `max_pending_acks` distinct heights, the one `max_pending_acks` below its newest
/// (the actor syncs an acknowledged height before it dispatches past the window).
/// `max_acked` bounds what may be durable from above and not from below: for a
/// crash ([`Self::new`]) it is the highest height the application acknowledged,
/// since an acknowledgement only signals the actor, which syncs it later; for a
/// retry ([`Self::with_ceiling`]) it is the processed height the earlier
/// incarnation's actor recorded, which it records before it syncs it.
/// `first` is the first height of the marshal's start ([`StartAt::first`]): a
/// marshal dispatches nothing below it, and dispatches it first when nothing
/// above it is durable or acknowledged. `anchor` is the height of the anchor
/// of a marshal started at an anchor whose durable processed height
/// `min_durable` is judged ([`Self::anchored`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RecoveryBracket {
    min_durable: Option<Height>,
    max_acked: Option<Height>,
    first: Height,
    anchor: Option<Height>,
}

/// The highest height an application acknowledged, given the blocks it was
/// handed (in order) and how many of the last ones it still holds: it
/// acknowledges oldest first.
pub(crate) fn max_acked<D>(delivered: &[(Height, D)], pending: usize) -> Option<Height> {
    let acked = delivered.len().saturating_sub(pending);
    delivered[..acked].iter().map(|(height, _)| *height).max()
}

/// The height an incarnation that was handed `delivered` (in any order) must
/// have synced as processed: with at most `window` blocks unacknowledged,
/// marshal hands out a new height only after it synced the acknowledgement (or
/// floor) that freed a slot, so every distinct height `window` below the highest
/// one is durable. `None` when it was handed `window` distinct heights or fewer.
pub(crate) fn backpressure_floor<D>(
    delivered: &[(Height, D)],
    window: NonZeroUsize,
) -> Option<Height> {
    let distinct: BTreeSet<Height> = delivered.iter().map(|(height, _)| *height).collect();
    distinct.iter().rev().nth(window.get()).copied()
}

impl RecoveryBracket {
    /// The bracket of an incarnation that answered `processed` before the cut,
    /// delivered `delivered` (in order) and left the last `pending` of them
    /// unacknowledged at the crash.
    pub(crate) fn new<D>(
        processed: Option<Height>,
        delivered: &[(Height, D)],
        pending: usize,
        max_pending_acks: NonZeroUsize,
    ) -> Self {
        Self {
            min_durable: processed.max(backpressure_floor(delivered, max_pending_acks)),
            max_acked: max_acked(delivered, pending),
            first: Height::zero(),
            anchor: None,
        }
    }

    /// The bracket of an incarnation that answered `processed` before the cut
    /// and delivered `delivered` (in order), whose actor recorded `ceiling` as
    /// its highest processed height.
    pub(crate) fn with_ceiling<D>(
        processed: Option<Height>,
        delivered: &[(Height, D)],
        ceiling: Option<Height>,
        max_pending_acks: NonZeroUsize,
    ) -> Self {
        Self {
            min_durable: processed.max(backpressure_floor(delivered, max_pending_acks)),
            max_acked: ceiling,
            first: Height::zero(),
            anchor: None,
        }
    }

    /// The bracket of an incarnation whose durable processed height is at
    /// least `min_durable` and whose application acknowledged up to
    /// `max_acked`, as [`Self::min_durable`] and [`Self::max_acked`] give them.
    pub(crate) const fn between(min_durable: Option<Height>, max_acked: Option<Height>) -> Self {
        Self {
            min_durable,
            max_acked,
            first: Height::zero(),
            anchor: None,
        }
    }

    /// The highest processed height known durable.
    pub(crate) const fn min_durable(&self) -> Option<Height> {
        self.min_durable
    }

    /// The highest height the application acknowledged.
    pub(crate) const fn max_acked(&self) -> Option<Height> {
        self.max_acked
    }

    /// This bracket for a marshal whose start's first height is `first`
    /// ([`StartAt::first`]).
    pub(crate) const fn starting_at(self, first: Height) -> Self {
        Self { first, ..self }
    }

    /// This bracket for a marshal started at an anchor at height `anchor`
    /// (`None` for none): an anchor start records its anchor as processed and
    /// syncs it before its actor serves a call, so the durable processed
    /// height is at least the anchor.
    pub(crate) const fn anchored(self, anchor: Option<Height>) -> Self {
        Self { anchor, ..self }
    }

    /// The first height of the marshal's start.
    pub(crate) const fn first(&self) -> Height {
        self.first
    }

    /// Invariant: recovery_bracket
    ///
    /// The first height node `idx` dispatches after its crash, `from`, is at
    /// least the first height of its start, at least one above `min_durable`
    /// (that first height when nothing was durable) and at most one above
    /// `max_acked` (that first height when nothing above it was acknowledged).
    /// With an anchor ([`Self::anchored`]), `min_durable` is at least the
    /// anchor: a missing or lower durable height fails, and the first height
    /// of the start does not stand in for it.
    pub(crate) fn check(&self, idx: usize, from: Height, stack: &str) {
        if let Some(anchor) = self.anchor {
            assert!(
                self.min_durable >= Some(anchor),
                "Invariant violation: recovery_bracket: node{idx} durable processed height {:?} \
                 is below its anchor at height {}; stack={stack}",
                self.min_durable.map(Height::get),
                anchor.get(),
            );
        }
        assert!(
            from >= self.first,
            "Invariant violation: recovery_bracket: node{idx} recovered height {} is below the \
             first height {} of its start; stack={stack}",
            from.get(),
            self.first.get(),
        );
        let lowest = self.min_durable.map_or(self.first, Height::next);
        assert!(
            from >= lowest,
            "Invariant violation: recovery_bracket: node{idx} recovered height {} is below its \
             durable processed height {:?}; stack={stack}",
            from.get(),
            self.min_durable.map(Height::get),
        );
        let highest = self
            .max_acked
            .map_or(self.first, Height::next)
            .max(self.first);
        assert!(
            from <= highest,
            "Invariant violation: recovery_bracket: node{idx} recovered height {} is above its \
             highest acknowledged delivery {:?}; stack={stack}",
            from.get(),
            self.max_acked.map(Height::get),
        );
    }
}

/// The parent and the embedded consensus parent of a block.
pub(crate) type Parents = (Sha256Digest, Sha256Digest);

/// The parent and the embedded consensus parent of the block `app` was handed
/// at `height`, if any.
pub(crate) fn parents_at<B, D, K>(app: &Application<B>, height: Height) -> Option<Parents>
where
    B: CertifiableBlock<Digest = Sha256Digest, Context = SimplexContext<D, K>>,
    D: ConsensusParentDigest,
    K: Array,
{
    app.blocks()
        .get(&height)
        .map(|block| (block.parent(), block.context().parent.1.block_digest()))
}

/// Where a node's marshal starts: from genesis, or from the block at a height
/// above it that a `Start::Floor` finalization or a `Start::Anchor` block
/// names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StartAt {
    /// `Start::Genesis`.
    Genesis,
    /// `Start::Floor` from the finalization of the block `digest` at `height`.
    Floor {
        height: Height,
        digest: Sha256Digest,
    },
    /// `Start::Anchor` from the block `digest` at `height`.
    Anchor {
        height: Height,
        digest: Sha256Digest,
    },
}

impl StartAt {
    /// The first height the marshal dispatches when nothing above its start is
    /// durable: 0, where a genesis start dispatches the genesis block; the
    /// floor height, whose block a floor start stores and dispatches; or the
    /// height above the anchor, which an anchor start records as processed.
    pub(crate) fn first(&self) -> Height {
        match self {
            Self::Genesis => Height::zero(),
            Self::Floor { height, .. } => *height,
            Self::Anchor { height, .. } => height.next(),
        }
    }

    /// The height an incarnation dispatches first, given `dispatch_from`, one
    /// above the processed height its marshal read back, or 0 when it read
    /// none: a floor start that read none installs its floor and dispatches
    /// the floor height first.
    pub(crate) fn recovered(&self, dispatch_from: Height) -> Height {
        match self {
            Self::Floor { height, .. } if dispatch_from.is_zero() => *height,
            _ => dispatch_from,
        }
    }

    /// The height of the start: 0 for genesis, else the floor's or the
    /// anchor's height. A crash's lead-in counts the heights delivered above
    /// it.
    pub(crate) const fn height(&self) -> Height {
        match self {
            Self::Genesis => Height::zero(),
            Self::Floor { height, .. } | Self::Anchor { height, .. } => *height,
        }
    }

    /// The height of the anchor of an anchor start.
    pub(crate) const fn anchor(&self) -> Option<Height> {
        match self {
            Self::Anchor { height, .. } => Some(*height),
            Self::Genesis | Self::Floor { .. } => None,
        }
    }

    /// Invariant: start_delivery
    ///
    /// Node `idx`, whose marshal started at `self`, was handed `delivered` (in
    /// order), and `first` holds the parents of the block it was handed at the
    /// first height of its start ([`parents_at`]). A floor start delivers
    /// nothing below its floor height, delivers that height first, and
    /// delivers there the block its finalization finalizes. An anchor start
    /// delivers nothing at or below its anchor, delivers the height above it
    /// first, and the block there names the anchor as its parent and as its
    /// embedded consensus parent. A genesis start is judged by
    /// [`check_local_blocks`] alone.
    pub(crate) fn check_delivery(
        &self,
        idx: usize,
        delivered: &[(Height, Sha256Digest)],
        first: Option<Parents>,
        stack: &str,
    ) {
        let (Self::Floor { digest, .. } | Self::Anchor { digest, .. }) = self else {
            return;
        };
        let lowest = self.first();
        for (height, delivered) in delivered {
            assert!(
                *height >= lowest,
                "Invariant violation: start_delivery: node{idx} delivered height {} below the \
                 first height {} of its {self:?}; stack={stack}",
                height.get(),
                lowest.get(),
            );
            if let Self::Floor { height: floor, .. } = self {
                assert!(
                    height != floor || delivered == digest,
                    "Invariant violation: start_delivery: node{idx} delivered {delivered:?} at \
                     its floor height {}, where its floor finalization finalizes {digest:?}; \
                     stack={stack}",
                    floor.get(),
                );
            }
        }
        let Some((height, _)) = delivered.first() else {
            return;
        };
        assert!(
            *height == lowest,
            "Invariant violation: start_delivery: node{idx} first delivered height {}, not the \
             first height {} of its {self:?}; stack={stack}",
            height.get(),
            lowest.get(),
        );
        if let Self::Anchor { .. } = self {
            let Some((parent, consensus_parent)) = first else {
                panic!(
                    "Invariant violation: start_delivery: node{idx} delivered height {} with no \
                     block handed there; stack={stack}",
                    lowest.get(),
                );
            };
            assert!(
                parent == *digest && consensus_parent == *digest,
                "Invariant violation: start_delivery: node{idx} delivered at height {} a block \
                 with parent {parent:?} and embedded consensus parent {consensus_parent:?} above \
                 its anchor {digest:?}; stack={stack}",
                lowest.get(),
            );
        }
    }

    /// Invariant: start_anchor_retained
    ///
    /// Node `idx`, whose marshal started at `self` and restarted, returned the
    /// block whose digest is `restored` at the height of its anchor: an anchor
    /// start stores and syncs its anchor before the actor runs, so a restarted
    /// marshal still holds it.
    pub(crate) fn check_retained(&self, idx: usize, restored: Option<Sha256Digest>, stack: &str) {
        let Self::Anchor { height, digest } = self else {
            return;
        };
        assert!(
            restored == Some(*digest),
            "Invariant violation: start_anchor_retained: node{idx} returned {restored:?} at its \
             anchor height {} after its crash, where its anchor is {digest:?}; stack={stack}",
            height.get(),
        );
    }
}

/// Run block-ordering and agreement invariants.
///
/// `floor` is the height every honest node started from (0 for genesis-started
/// clusters); it anchors [`check_in_order`]'s first-delivery check. `restarts`
/// lists the restarts of each node that restarted (see [`Restart`]). `rejects`
/// is the honest applications' rejection predicate (see
/// [`check_no_rejected_delivery`]).
pub(crate) fn check_all_blocks<B, D, K>(
    honest_apps: &[(usize, Application<B>)],
    genesis: Sha256Digest,
    floor: Height,
    restarts: &[(usize, Vec<Restart>)],
    rejects: &dyn Fn(&SimplexContext<D, K>) -> bool,
    stack: Option<&str>,
) where
    B: CertifiableBlock<Digest = Sha256Digest, Context = SimplexContext<D, K>>,
    D: ConsensusParentDigest,
    K: Array,
{
    check_all_blocks_from(honest_apps, genesis, &|_| floor, restarts, rejects, stack);
}

/// [`check_all_blocks`] where `floor` gives the height each honest node
/// started from, by index.
pub(crate) fn check_all_blocks_from<B, D, K>(
    honest_apps: &[(usize, Application<B>)],
    genesis: Sha256Digest,
    floor: &dyn Fn(usize) -> Height,
    restarts: &[(usize, Vec<Restart>)],
    rejects: &dyn Fn(&SimplexContext<D, K>) -> bool,
    stack: Option<&str>,
) where
    B: CertifiableBlock<Digest = Sha256Digest, Context = SimplexContext<D, K>>,
    D: ConsensusParentDigest,
    K: Array,
{
    let stack = stack.unwrap_or("unspecified");
    for (idx, app) in honest_apps {
        let own = restarts
            .iter()
            .find(|(node, _)| node == idx)
            .map_or(&[][..], |(_, restarts)| restarts.as_slice());
        check_local_blocks(*idx, app, genesis, floor(*idx), own, rejects, stack);
    }
    agreement(honest_apps, stack);
}

/// Run block-ordering, parent-linkage and rejected-delivery invariants for one
/// node.
///
/// `floor` is the height the node started from (0 for a genesis-started node);
/// `restarts` are the node's restarts, in order.
pub(crate) fn check_local_blocks<B, D, K>(
    idx: usize,
    app: &Application<B>,
    genesis: Sha256Digest,
    floor: Height,
    restarts: &[Restart],
    rejects: &dyn Fn(&SimplexContext<D, K>) -> bool,
    stack: &str,
) where
    B: CertifiableBlock<Digest = Sha256Digest, Context = SimplexContext<D, K>>,
    D: ConsensusParentDigest,
    K: Array,
{
    check_in_order(idx, &app.delivered(), floor, restarts, stack);
    check_parent_linkage(idx, &app.blocks(), genesis, floor, stack);
    check_no_rejected_delivery(idx, &app.blocks(), rejects, stack);
}

/// Invariant: no node delivers a finalized block its own application rejects.
///
/// Honest proposers skip the contexts their application rejects, so such a
/// block came from the byzantine node, and its finalization means a
/// certification bypassed the application's verdict. The height-0 anchor
/// predates every verdict.
pub(crate) fn check_no_rejected_delivery<B, D, K>(
    idx: usize,
    blocks: &BTreeMap<Height, Arc<B>>,
    rejects: &dyn Fn(&SimplexContext<D, K>) -> bool,
    stack: &str,
) where
    B: CertifiableBlock<Digest = Sha256Digest, Context = SimplexContext<D, K>>,
    D: Digest,
    K: Array,
{
    for (height, block) in blocks {
        if *height == Height::zero() {
            continue;
        }
        let context = block.context();
        assert!(
            !rejects(&context),
            "node{idx} delivered a block its application rejects: height={} round={} \
             digest={}; stack={stack}",
            height.get(),
            context.round,
            block.digest(),
        );
    }
}

/// Invariant: every pair of consecutively delivered blocks is parent-linked.
///
/// [`check_in_order`] runs first and guarantees that after exact duplicate
/// deliveries are collapsed, the by-height snapshot is one contiguous chain.
/// A chain that starts at a floor above genesis has its root below the floor,
/// so only chains starting elsewhere must be rooted at genesis.
pub(crate) fn check_parent_linkage<B, D, K>(
    idx: usize,
    blocks: &BTreeMap<Height, Arc<B>>,
    genesis: Sha256Digest,
    floor: Height,
    stack: &str,
) where
    B: CertifiableBlock<Digest = Sha256Digest, Context = SimplexContext<D, K>>,
    D: ConsensusParentDigest,
    K: Array,
{
    if let Some((height, block)) = blocks.first_key_value() {
        if *height == Height::zero() {
            assert_eq!(
                block.digest(),
                genesis,
                "node{idx} delivered the wrong genesis block: digest={} expected={genesis}; \
                 stack={stack}",
                block.digest(),
            );
        } else if *height != floor {
            assert_eq!(
                block.parent(),
                genesis,
                "node{idx} delivered a chain not rooted at genesis: first_height={} parent={} \
                 expected={genesis}; stack={stack}",
                height.get(),
                block.parent(),
            );
            assert_eq!(
                block.context().parent.1.block_digest(),
                genesis,
                "node{idx} delivered a chain whose first embedded consensus parent is not \
                 genesis: first_height={} context_parent={} expected={genesis}; stack={stack}",
                height.get(),
                block.context().parent.1.block_digest(),
            );
        }
    }

    for (height, block) in blocks {
        let Some(next_height) = height.get().checked_add(1).map(Height::new) else {
            continue;
        };
        let Some(next) = blocks.get(&next_height) else {
            continue;
        };
        assert_eq!(
            next.parent(),
            block.digest(),
            "node{idx} delivered a chain with a broken parent link: height {} digest={} \
             but height {} parent={}; stack={stack}",
            height.get(),
            block.digest(),
            next_height.get(),
            next.parent(),
        );
        assert_eq!(
            next.context().parent.1.block_digest(),
            block.digest(),
            "node{idx} delivered a chain with a broken embedded consensus parent: height {} \
             digest={} but height {} context_parent={}; stack={stack}",
            height.get(),
            block.digest(),
            next_height.get(),
            next.context().parent.1.block_digest(),
        );
        assert!(
            next.context().round > block.context().round,
            "node{idx} delivered a chain with non-increasing consensus rounds: height {} \
             round={} but height {} round={}; stack={stack}",
            height.get(),
            block.context().round,
            next_height.get(),
            next.context().round,
        );
    }
}

/// Invariant: before height `H` is delivered, every height at or below
/// `H - max_pending_acks` has been acknowledged.
pub(super) fn check_pending_acks<B: Block>(
    validator: usize,
    application: &Application<B>,
    height: Height,
    max_pending_acks: NonZeroUsize,
    stack: &str,
) {
    #[cfg(test)]
    let max_pending_acks = plant::pending_ack_window(max_pending_acks);
    let Some(acknowledged_through) = height.get().checked_sub(max_pending_acks.get() as u64) else {
        return;
    };
    let pending = application.pending_ack_heights();
    assert!(
        pending
            .iter()
            .all(|pending_height| pending_height.get() > acknowledged_through),
        "marshal max_pending_acks backpressure violated: node{validator} delivered height {} \
         while pending heights {pending:?} include a height at or below \
         {acknowledged_through}; max_pending_acks={max_pending_acks}; stack={stack}",
        height.get(),
    );
}

/// Invariant: per-node in-order, gap-free delivery.
///
/// Walks the arrival-ordered delivery log. The first delivery must be either
/// height 0 (the anchor block surfaced on a fresh start) or the node's floor
/// height: a genesis-started node has floor 0, whose first finalized container
/// is height 1, while a node started from a floor at height `H` (via
/// `Start::Floor` or `set_floor`) delivers that anchor block at `H` first. Every
/// subsequent delivery must advance by exactly one or repeat the identical
/// `(height, digest)`. Because delivery is at-least-once, any number of exact
/// duplicates is allowed; an out-of-order delivery, gap, or same-height fork
/// fails the check.
///
/// A [`Restart`] starts a new incarnation at its index. Its first delivery must
/// be at the recovered height exactly, and that height must not be above the
/// last delivery before it plus one (a restart may replay, never skip). A height
/// delivered again after a restart must carry the digest delivered first. Inside
/// an incarnation the rules above hold.
pub(crate) fn check_in_order<D: Debug + PartialEq>(
    idx: usize,
    delivered: &[(Height, D)],
    floor: Height,
    restarts: &[Restart],
    stack: &str,
) {
    // A genesis-started node (floor 0) accepts a first delivery at height 0 or
    // 1; a node started above genesis at floor `H` accepts 0 or `H`. `max(1)`
    // keeps the genesis floor's anchor at 1, so genesis nodes behave exactly as
    // before.
    let anchor = floor.get().max(1);
    let mut first_digests: BTreeMap<Height, &D> = BTreeMap::new();
    for (index, (height, digest)) in delivered.iter().enumerate() {
        let previous = index.checked_sub(1).map(|previous| &delivered[previous]);
        if let Some(restart) = restarts.iter().rfind(|restart| restart.at == index) {
            let from = restart.from.get();
            assert_eq!(
                height.get(),
                from,
                "node{idx} first delivery after the restart at index {index} is not at the \
                 recovered height; sequence={delivered:?}; stack={stack}",
            );
            let ceiling = previous.map_or(anchor, |(height, _)| height.get() + 1);
            assert!(
                from <= ceiling,
                "node{idx} recovered height {from} skips past the last delivery before the \
                 restart at index {index}; sequence={delivered:?}; stack={stack}",
            );
        } else if let Some((height_0, digest_0)) = previous {
            if !(height == height_0 && digest == digest_0) {
                assert!(
                    height_0.get().checked_add(1) == Some(height.get()),
                    "node{idx} violated in-order delivery (out-of-order, gap, or same-height \
                     fork): previous_height={} next_height={}; sequence={delivered:?}; \
                     stack={stack}",
                    height_0.get(),
                    height.get(),
                );
            }
        } else {
            let first = height.get();
            assert!(
                first == 0 || first == anchor,
                "node{idx} first delivery at height {first} is neither genesis (0) nor the \
                 floor anchor {anchor}; sequence={delivered:?}; stack={stack}",
            );
        }
        let recorded = *first_digests.entry(*height).or_insert(digest);
        assert!(
            recorded == digest,
            "node{idx} delivered height {} again with another digest; \
             sequence={delivered:?}; stack={stack}",
            height.get(),
        );
    }
}

/// Invariant: cross-node agreement (safety).
///
/// For every pair of honest nodes, the shorter finalized chain must be a prefix
/// of the longer chain. Marshal can check this stronger block-level property
/// because its application sink retains finalized `(height, digest)` entries;
/// comparing finalized heights alone would not detect conflicting blocks.
///
/// [`check_in_order`] establishes that each node's delivery log is contiguous
/// and permits exact duplicates at one height. Given that, requiring one digest
/// per height across all honest delivery logs and current tips is
/// equivalent to pairwise prefix compatibility and also checks that a tip
/// agrees with any delivered block at the same height. Heights are used instead
/// of raw sequence indexes because a fresh application may surface genesis at
/// height 0 or begin with the first finalized block at height 1.
///
/// This detects conflicting finalization, fork divergence, and recovery that
/// delivers a different block at an already observed height.
pub(crate) fn agreement<B: Block<Digest = Sha256Digest>>(
    honest_apps: &[(usize, Application<B>)],
    stack: &str,
) {
    let mut seen: BTreeMap<Height, (usize, &'static str, Sha256Digest)> = BTreeMap::new();
    for (idx, app) in honest_apps {
        for (height, digest) in app.delivered() {
            if let Some((first_idx, first_source, first_digest)) = seen.get(&height) {
                assert_eq!(
                    *first_digest,
                    digest,
                    "honest fork at height {}: node{first_idx} {first_source} {first_digest:?} \
                     but node{idx} delivered {digest:?}; stack={stack}",
                    height.get(),
                );
            } else {
                seen.insert(height, (*idx, "delivered", digest));
            }
        }
        if let Some((height, digest)) = app.tip() {
            if let Some((first_idx, first_source, first_digest)) = seen.get(&height) {
                assert_eq!(
                    *first_digest,
                    digest,
                    "honest tip disagreement at height {}: node{first_idx} {first_source} \
                     {first_digest:?} but node{idx} reported tip {digest:?}; stack={stack}",
                    height.get(),
                );
            } else {
                seen.insert(height, (*idx, "reported tip", digest));
            }
        }
    }
}

/// The finalizations the Simplex engines of the honest nodes reported, each as
/// its round and the digest of the block it finalized. One record serves every
/// honest engine of a run and outlives their restarts.
#[derive(Clone, Default)]
pub(crate) struct HonestFinalizations(Arc<Mutex<BTreeSet<(Round, Sha256Digest)>>>);

impl HonestFinalizations {
    fn record(&self, round: Round, block: Sha256Digest) {
        #[cfg(test)]
        let block = plant::finalized(round, block);
        self.0.lock().insert((round, block));
    }

    /// The recorded finalizations, by round. Two blocks finalized at one round
    /// are a safety violation of Simplex itself.
    fn by_round(&self, stack: &str) -> BTreeMap<Round, Sha256Digest> {
        let mut by_round = BTreeMap::new();
        for (round, block) in self.0.lock().iter() {
            if let Some(other) = by_round.insert(*round, *block) {
                panic!(
                    "Invariant violation: delivered_blocks_are_finalized: honest engines \
                     reported finalizations of {other:?} and {block:?} at round {round}; \
                     stack={stack}"
                );
            }
        }
        by_round
    }
}

/// The finalized chain below the finalizations of a run, by height, as
/// [`ancestry`] walked it: each block with the round of the finalization whose
/// walk reached it.
#[derive(Debug, Default)]
pub(crate) struct FinalizedAncestry {
    blocks: BTreeMap<Height, (Sha256Digest, Round)>,
}

/// Walks the parents of the blocks `finalizations` finalized, each given as its
/// round and block, from the highest round down, to `lowest` or genesis.
/// `link` returns the height and parent of the block with a digest, or none
/// when no marshal stored it. A walk stops at a block `link` does not know or
/// at one an earlier walk reached; the next finalization whose block no walk
/// reached starts another, so a missing block leaves out only the heights no
/// lower finalization reaches.
///
/// Simplex finalizes a single chain, so a walk that reaches a height another
/// walk reached with another block fails.
fn ancestry(
    finalizations: &BTreeSet<(Round, Sha256Digest)>,
    lowest: Height,
    link: impl Fn(&Sha256Digest) -> Option<Link>,
    stack: &str,
) -> FinalizedAncestry {
    let mut blocks = BTreeMap::new();
    let mut reached = HashSet::new();
    for &(round, start) in finalizations.iter().rev() {
        let mut digest = start;
        while reached.insert(digest) {
            let Some((height, parent)) = link(&digest) else {
                break;
            };
            #[cfg(test)]
            let recorded = plant::ancestor(digest != start, digest);
            #[cfg(not(test))]
            let recorded = digest;
            // An earlier walk reached this height with a block other than this
            // one, which no walk has reached.
            if let Some((other, other_round)) = blocks.insert(height, (recorded, round)) {
                panic!(
                    "Invariant violation: delivered_blocks_are_finalized: the finalizations \
                     of rounds {other_round} and {round} hold {other:?} and {recorded:?} at \
                     height {}; stack={stack}",
                    height.get(),
                );
            }
            if height <= lowest || height.is_zero() {
                break;
            }
            digest = parent;
        }
    }
    FinalizedAncestry { blocks }
}

/// The lowest height above genesis any of `honest_apps` was delivered, the
/// lowest an ancestry walk needs to reach.
fn lowest_delivered<B: Block>(honest_apps: &[(usize, Application<B>)]) -> Option<Height> {
    honest_apps
        .iter()
        .flat_map(|(_, app)| app.delivered())
        .map(|(height, _)| height)
        .filter(|height| !height.is_zero())
        .min()
}

/// A reporter that records every finalization its engine reports into a
/// [`HonestFinalizations`], then forwards the activity unchanged.
#[derive(Clone)]
pub(crate) struct FinalizationTap<R> {
    inner: R,
    finalized: HonestFinalizations,
}

impl<R> FinalizationTap<R> {
    /// Wraps `inner`, the reporter of an honest engine.
    pub(crate) const fn new(inner: R, finalized: HonestFinalizations) -> Self {
        Self { inner, finalized }
    }
}

impl<R, S, D> Reporter for FinalizationTap<R>
where
    R: Reporter<Activity = Activity<S, D>>,
    S: commonware_cryptography::certificate::Attester,
    D: ConsensusParentDigest,
{
    type Activity = R::Activity;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        if let Activity::Finalization(finalization) = &activity {
            self.finalized.record(
                finalization.proposal.round,
                finalization.proposal.payload.block_digest(),
            );
        }
        self.inner.report(activity)
    }
}

/// Invariant: delivered_blocks_are_finalized
///
/// Ties every block an honest node delivered above genesis to a finalization.
/// The finalizations are those the honest Simplex engines reported (also
/// judged by round, see [`check_delivered_finalized`]) and every one a marshal
/// of the run stored whose certificate verifies under the run's scheme, as
/// `log` kept them. The chain below them is walked through the links `log`
/// kept of every block a marshal stored (see [`ancestry`]), and a delivery
/// must be the block the walks reached at its height. A delivery at a height
/// no walk reaches fails: marshal delivers a block only once it is stored at
/// or below a stored finalization, and a block stored without its own
/// finalization is the parent of a stored block or the block of a stored
/// finalization, so every block an honest marshal delivers is on the chain
/// below a finalization it stored.
pub(crate) fn check_finalized_delivery<B, D, K>(
    honest_apps: &[(usize, Application<B>)],
    finalized: &HonestFinalizations,
    log: &FinalizedLog,
    stack: &str,
) where
    B: CertifiableBlock<Digest = Sha256Digest, Context = SimplexContext<D, K>>,
    D: Digest,
    K: Array,
{
    let ancestry = match lowest_delivered(honest_apps) {
        Some(lowest) => {
            let mut finalizations = log.certified();
            finalizations.extend(finalized.0.lock().iter().copied());
            #[cfg(test)]
            plant::finalizations(&mut finalizations);
            ancestry(
                &finalizations,
                lowest,
                |digest| {
                    let link = log.link_of(digest);
                    #[cfg(test)]
                    let link = plant::link(link);
                    link
                },
                stack,
            )
        }
        None => FinalizedAncestry::default(),
    };
    let finalized = finalized.by_round(stack);
    for (idx, app) in honest_apps {
        let chain: Vec<(Round, Sha256Digest)> = app
            .blocks()
            .iter()
            .filter(|(height, _)| !height.is_zero())
            .map(|(_, block)| (block.context().round, block.digest()))
            .collect();
        let delivered: BTreeSet<Sha256Digest> = app
            .delivered()
            .into_iter()
            .map(|(_, digest)| digest)
            .collect();
        check_delivered_finalized(*idx, &chain, &delivered, &finalized, stack);
        check_delivered_ancestry(*idx, &app.delivered(), &ancestry, stack);
    }
}

/// The ancestry part of [`check_finalized_delivery`] for node `idx`, which
/// was handed `delivered`: each delivery above genesis is at a height the
/// walks reached, and is the block there.
fn check_delivered_ancestry(
    idx: usize,
    delivered: &[(Height, Sha256Digest)],
    ancestry: &FinalizedAncestry,
    stack: &str,
) {
    let top = ancestry.blocks.last_key_value().map(|(height, _)| *height);
    for (height, digest) in delivered.iter().filter(|(height, _)| !height.is_zero()) {
        let Some((block, round)) = ancestry.blocks.get(height) else {
            assert!(
                top.is_some_and(|top| *height < top),
                "Invariant violation: delivered_blocks_are_finalized: above every finalized \
                 chain, node{idx} delivered {digest:?} at height {}, where the highest height \
                 a finalized chain reaches is {:?}; stack={stack}",
                height.get(),
                top.map(Height::get),
            );
            panic!(
                "Invariant violation: delivered_blocks_are_finalized: no finalized chain reaches \
                 height {}, where node{idx} delivered {digest:?}; stack={stack}",
                height.get(),
            );
        };
        assert!(
            block == digest,
            "Invariant violation: delivered_blocks_are_finalized: below the finalization \
             of round {:?}, node{idx} delivered {digest:?} at height {}, where the \
             finalized chain holds {block:?}; stack={stack}",
            round,
            height.get(),
        );
    }
}

/// Invariant: finalization_matches_delivery
///
/// A finalization a runner read from a node's marshal finalizes the block
/// every honest node delivered at that height. `reads` holds each read as the
/// reading node, the height and the finalized block's digest; the check runs
/// at the end of the run, so a read that came before the deliveries at its
/// height is still compared.
pub(crate) fn check_finalization_reads<B: Block<Digest = Sha256Digest>>(
    honest_apps: &[(usize, Application<B>)],
    reads: &[(usize, Height, Sha256Digest)],
    stack: &str,
) {
    let nodes: Vec<_> = honest_apps
        .iter()
        .map(|(idx, app)| (*idx, app.delivered()))
        .collect();
    check_reads(reads, &nodes, stack);
}

/// [`check_finalization_reads`] over each honest node's deliveries.
fn check_reads(
    reads: &[(usize, Height, Sha256Digest)],
    nodes: &[(usize, Vec<(Height, Sha256Digest)>)],
    stack: &str,
) {
    for (reader, height, finalized) in reads {
        #[cfg(test)]
        let finalized = &plant::read(*finalized);
        for (idx, delivered) in nodes {
            for (_, digest) in delivered.iter().filter(|(at, _)| at == height) {
                assert!(
                    digest == finalized,
                    "Invariant violation: finalization_matches_delivery: node{reader} returned \
                     a finalization of {finalized:?} at height {}, where node{idx} delivered \
                     {digest:?}; stack={stack}",
                    height.get(),
                );
            }
        }
    }
}

/// [`check_finalized_delivery`] for node `idx`, whose `chain` lists the round
/// and digest of every block it delivered above genesis, in height order, and
/// whose `delivered` holds every digest it was handed.
///
/// A delivered block of a round an honest engine finalized must be the block
/// it finalized. A block an honest engine finalized at a round from that of the
/// node's first delivery above genesis up to, not including, that of its last
/// must be among its deliveries: every block finalized or notarized at a later
/// round descends from it, so the node's last block does, and the node
/// delivers a contiguous chain up to it. A block finalized again at a later
/// round (the boundary block of an epoch) keeps the round it was built at,
/// which is at most that finalization's round, so the rule holds for it too.
fn check_delivered_finalized(
    idx: usize,
    chain: &[(Round, Sha256Digest)],
    delivered: &BTreeSet<Sha256Digest>,
    finalized: &BTreeMap<Round, Sha256Digest>,
    stack: &str,
) {
    for (round, digest) in chain {
        if let Some(block) = finalized.get(round) {
            assert!(
                block == digest,
                "Invariant violation: delivered_blocks_are_finalized: node{idx} delivered \
                 {digest:?} of round {round}, where honest engines finalized {block:?}; \
                 stack={stack}"
            );
        }
    }
    let (Some((first, _)), Some((last, _))) = (chain.first(), chain.last()) else {
        return;
    };
    // Rounds rise along a chain; parent linkage reports a chain where they do
    // not.
    if first >= last {
        return;
    }
    for (round, block) in finalized.range(*first..*last) {
        assert!(
            delivered.contains(block),
            "Invariant violation: delivered_blocks_are_finalized: node{idx} delivered blocks \
             from round {first} to round {last} but not {block:?}, which honest engines \
             finalized at round {round}; stack={stack}"
        );
    }
}

/// Invariant (`inline_rejected_rounds_finalize_boundaries`): under the Inline
/// wrapper no round whose view the honest applications reject (`rejects`)
/// finalizes a block other than the last block of the round's
/// epoch under `epocher`. Inline verifies a block under the consensus context
/// and runs the application on every block but the re-proposal of that last
/// block, and the application's verdict depends on the view alone, so an
/// honest node votes for no other block at such a round, and a finalization
/// needs more votes than the Byzantine nodes give.
///
/// The finalizations are those the honest Simplex engines reported and every
/// one a marshal of the run stored whose certificate verifies, as `log` kept
/// them. A block's height comes from `heights`, the heights of the blocks a
/// fuzz application or a leading Disrupter built or an always-accepting
/// application verified, else from the links `log` kept. A finalized block an application never built nor verified fails when
/// its round is rejected: a finalization needs honest votes, and an honest
/// node votes for a block its own application built, one its application
/// accepted, or the re-proposal of a block it voted for before. So a block's
/// height is known before any engine reports its finalization, even when the
/// run ends before a marshal stores the block.
pub(crate) fn check_inline_rejected_rounds(
    finalized: &HonestFinalizations,
    log: &FinalizedLog,
    heights: impl Fn(&Sha256Digest) -> Option<Height>,
    epocher: &impl Epocher,
    rejects: impl Fn(Round) -> bool,
    stack: &str,
) {
    let mut finalizations = log.certified();
    finalizations.extend(finalized.0.lock().iter().copied());
    for (round, digest) in finalizations {
        #[cfg(test)]
        let rejected = plant::rejected(rejects(round));
        #[cfg(not(test))]
        let rejected = rejects(round);
        if !rejected {
            continue;
        }
        let last = epocher.last(round.epoch());
        let height = heights(&digest).or_else(|| log.link_of(&digest).map(|(height, _)| height));
        assert!(
            height.is_some() && height == last,
            "Invariant violation: inline_rejected_rounds_finalize_boundaries: round {round}, \
             whose view the honest applications reject, finalized {digest:?} at height {:?}, \
             not the last height {:?} of its epoch; stack={stack}",
            height.map(Height::get),
            last.map(Height::get),
        );
        reach::record(INLINE_REJECTED_BOUNDARY);
    }
}

/// Reach label of an epoch's last block finalized at a round the honest
/// applications reject, which [`check_inline_rejected_rounds`] allows.
pub(crate) const INLINE_REJECTED_BOUNDARY: &str = "marshal_inline_rejected_round_boundary";

/// RF-8: no honest node blocked another honest node. `blocked` holds the
/// network's `(blocker, blocked)` pairs, and `honest` tells which indexes of
/// `participants` are honest. A pair with a compromised side passes: a
/// compromised node, or the twin that shares its key, blocks whom it likes,
/// and an honest node blocks a compromised one for what it sent. An honest
/// marshal blocks a peer only for an invalid answer, and an honest node
/// answers only with data it verified.
pub(crate) fn check_no_honest_blocked<K: PartialEq + Debug>(
    blocked: &[(K, K)],
    participants: &[K],
    honest: impl Fn(usize) -> bool,
) {
    let honest_index = |key: &K| {
        participants
            .iter()
            .position(|participant| participant == key)
            .filter(|index| honest(*index))
    };
    for (blocker, peer) in blocked {
        if let (Some(by), Some(index)) = (honest_index(blocker), honest_index(peer)) {
            panic!(
                "RF-8 violated: honest node{index} ({peer:?}) was blocked by honest node{by} \
                 ({blocker:?})"
            );
        }
    }
}

/// [`check_no_honest_blocked`] over the blocks of the network of `oracle`
/// at the end of a run; returns the network's `(blocker, blocked)` pairs.
pub(crate) async fn check_network_blocks<K: Array>(
    oracle: &Oracle<K, deterministic::Context>,
    participants: &[K],
    honest: impl Fn(usize) -> bool,
) -> Vec<(K, K)> {
    #[cfg(test)]
    if let Some(peer) = plant::take_block() {
        let mut honest_indexes = (0..participants.len()).filter(|index| honest(*index));
        let by = honest_indexes.next().expect("a run has honest nodes");
        let of = match peer {
            plant::Peer::Honest => honest_indexes.next(),
            plant::Peer::Compromised => (0..participants.len()).find(|index| !honest(*index)),
            plant::Peer::LastCompromised => {
                (0..participants.len()).rev().find(|index| !honest(*index))
            }
        }
        .expect("the planted peer exists");
        let mut control = oracle.control(participants[by].clone());
        #[allow(clippy::disallowed_methods, reason = "a planted fault")]
        let _ = commonware_p2p::Blocker::block(&mut control, participants[of].clone());
    }
    let pairs = oracle.blocked().await.expect("network is running");
    #[cfg(test)]
    if plant::single_fault() {
        check_no_honest_blocked(&pairs, participants, |index| index != 0);
        return pairs;
    }
    check_no_honest_blocked(&pairs, participants, honest);
    pairs
}

/// Faults planted in what the end-of-run checks read: the honest engines'
/// finalizations and the links of [`check_finalized_delivery`], the Inline
/// round verdicts, the acknowledgement window and the network's blocks, for
/// their live controls. Reachable from tests only, so no fuzz input changes.
#[cfg(test)]
pub(crate) mod plant {
    use super::{BTreeSet, Height, Link, Round, Sha256Digest};
    use std::{cell::Cell, num::NonZeroUsize};

    thread_local! {
        /// `None` when unarmed; armed, the round whose finalizations are
        /// recorded as another block, once the first record names it.
        static OTHER: Cell<Option<Option<Round>>> = const { Cell::new(None) };
    }

    /// Records every finalization of the first finalized round on this thread
    /// as another block, until the returned guard drops, also on unwind.
    pub(crate) fn other_finalization() -> Armed {
        Armed(OTHER.replace(Some(None)))
    }

    /// Guard of [`other_finalization`]: restores the previous plant on drop.
    #[must_use = "the plant is removed when the guard drops"]
    pub(crate) struct Armed(Option<Option<Round>>);

    impl Drop for Armed {
        fn drop(&mut self) {
            OTHER.set(self.0);
        }
    }

    thread_local! {
        /// Whether every block an ancestry walk reaches below the block it
        /// started from is recorded as another block.
        static ANCESTOR: Cell<bool> = const { Cell::new(false) };
        /// Whether every finalization a runner read is recorded as another
        /// block.
        static READ: Cell<bool> = const { Cell::new(false) };
        /// Whether the delivery tie leaves out every finalization.
        static NO_FINALIZATIONS: Cell<bool> = const { Cell::new(false) };
        /// Whether the ancestry walks leave out the link of every block at
        /// height 1.
        static UNLINKED: Cell<bool> = const { Cell::new(false) };
        /// Whether a Twins floor node is checked against the height above its
        /// anchor.
        static SHIFTED_FLOOR: Cell<bool> = const { Cell::new(false) };
        /// Whether the Inline round check treats every round as one the honest
        /// applications reject.
        static REJECTED: Cell<bool> = const { Cell::new(false) };
    }

    thread_local! {
        /// The window the acknowledgement check holds marshal to, in place
        /// of the one marshal runs with.
        static WINDOW: Cell<Option<NonZeroUsize>> = const { Cell::new(None) };
    }

    /// Makes the acknowledgement check on this thread hold every marshal to
    /// `window` in place of the window it runs with, until the returned guard
    /// drops, also on unwind.
    pub(crate) fn checked_window(window: NonZeroUsize) -> Window {
        Window(WINDOW.replace(Some(window)))
    }

    /// The window the acknowledgement check holds a marshal running with
    /// `window` to.
    pub(super) fn pending_ack_window(window: NonZeroUsize) -> NonZeroUsize {
        WINDOW.get().unwrap_or(window)
    }

    /// Guard of [`checked_window`]: restores the previous plant on drop.
    #[must_use = "the plant is removed when the guard drops"]
    pub(crate) struct Window(Option<NonZeroUsize>);

    impl Drop for Window {
        fn drop(&mut self) {
            WINDOW.set(self.0);
        }
    }

    /// The peer a planted block blocks.
    #[derive(Clone, Copy, Debug)]
    pub(crate) enum Peer {
        /// The second-lowest honest participant.
        Honest,
        /// The lowest compromised participant.
        Compromised,
        /// The highest compromised participant.
        LastCompromised,
    }

    thread_local! {
        /// The peer the lowest honest participant blocks before the next
        /// end-of-run block check on this thread.
        static BLOCK: Cell<Option<Peer>> = const { Cell::new(None) };
        /// Whether the end-of-run block checks on this thread take every
        /// participant but the first as honest.
        static SINGLE_FAULT: Cell<bool> = const { Cell::new(false) };
    }

    /// Makes the end-of-run block checks on this thread take every
    /// participant but the first as honest, as if a run had one Byzantine
    /// validator whatever its committee, until the returned guard drops, also
    /// on unwind.
    pub(crate) fn assume_single_fault() -> SingleFault {
        SingleFault(SINGLE_FAULT.replace(true))
    }

    /// Whether [`assume_single_fault`] is armed on this thread.
    pub(super) fn single_fault() -> bool {
        SINGLE_FAULT.get()
    }

    /// Guard of [`assume_single_fault`]: restores the previous setting on
    /// drop.
    #[must_use = "the plant is removed when the guard drops"]
    pub(crate) struct SingleFault(bool);

    impl Drop for SingleFault {
        fn drop(&mut self) {
            SINGLE_FAULT.set(self.0);
        }
    }

    /// Makes the lowest honest participant block `peer` before the next
    /// end-of-run block check on this thread, until the returned guard drops,
    /// also on unwind.
    pub(crate) fn block(peer: Peer) -> Planted {
        Planted(BLOCK.replace(Some(peer)))
    }

    /// The block planted for the next end-of-run block check; it is then
    /// spent.
    pub(super) fn take_block() -> Option<Peer> {
        BLOCK.take()
    }

    /// Guard of [`block`]: restores the previous plant on drop.
    #[must_use = "the plant is removed when the guard drops"]
    pub(crate) struct Planted(Option<Peer>);

    impl Drop for Planted {
        fn drop(&mut self) {
            BLOCK.set(self.0);
        }
    }

    /// Makes the Inline round check on this thread treat every round as one
    /// the honest applications reject, until the returned guard drops.
    pub(crate) fn rejected_rounds() -> Flag {
        Flag(&REJECTED, REJECTED.replace(true))
    }

    /// Whether the Inline round check treats a round as rejected, out of the
    /// applications' verdict `rejected`.
    pub(super) fn rejected(rejected: bool) -> bool {
        rejected || REJECTED.get()
    }

    /// Records every block an ancestry walk on this thread reaches below the
    /// block it started from as another block, until the returned guard drops.
    pub(crate) fn other_ancestor() -> Flag {
        Flag(&ANCESTOR, ANCESTOR.replace(true))
    }

    /// Leaves every finalization out of the delivery tie on this thread, so
    /// every delivery above genesis is above all of them, until the returned
    /// guard drops.
    pub(crate) fn no_finalizations() -> Flag {
        Flag(&NO_FINALIZATIONS, NO_FINALIZATIONS.replace(true))
    }

    /// Leaves the link of every block at height 1 out of the ancestry walks on
    /// this thread, so no walk reaches that height, until the returned guard
    /// drops.
    pub(crate) fn unlinked_first_height() -> Flag {
        Flag(&UNLINKED, UNLINKED.replace(true))
    }

    /// Records every finalization a runner reads on this thread as another
    /// block, until the returned guard drops.
    pub(crate) fn other_read() -> Flag {
        Flag(&READ, READ.replace(true))
    }

    /// Checks the floor node of a coding Twins run on this thread against the
    /// height above its anchor, so its first delivery, the anchor block, is out
    /// of place, until the returned guard drops.
    pub(crate) fn shifted_floor() -> Flag {
        Flag(&SHIFTED_FLOOR, SHIFTED_FLOOR.replace(true))
    }

    /// The height the floor node of a coding Twins run, anchored at `height`,
    /// is checked from.
    pub(crate) fn floor(height: Height) -> Height {
        if SHIFTED_FLOOR.get() {
            height.next()
        } else {
            height
        }
    }

    /// Guard of a boolean plant: restores its previous value on drop.
    #[must_use = "the plant is removed when the guard drops"]
    pub(crate) struct Flag(&'static std::thread::LocalKey<Cell<bool>>, bool);

    impl Drop for Flag {
        fn drop(&mut self) {
            self.0.set(self.1);
        }
    }

    fn other(block: Sha256Digest) -> Sha256Digest {
        let mut bytes = block.0;
        bytes[0] ^= 1;
        Sha256Digest(bytes)
    }

    /// The digest an ancestry walk records for `block`, which is `below`
    /// the finalized block the walk started from or that block itself.
    pub(super) fn ancestor(below: bool, block: Sha256Digest) -> Sha256Digest {
        if below && ANCESTOR.get() {
            other(block)
        } else {
            block
        }
    }

    /// The finalizations the delivery tie walks from, out of `finalizations`.
    pub(super) fn finalizations(finalizations: &mut BTreeSet<(Round, Sha256Digest)>) {
        if NO_FINALIZATIONS.get() {
            finalizations.clear();
        }
    }

    /// The link an ancestry walk sees, out of `link`.
    pub(super) fn link(link: Option<Link>) -> Option<Link> {
        link.filter(|(height, _)| !UNLINKED.get() || height.get() != 1)
    }

    /// The digest a read finalization of `block` is recorded as.
    pub(super) fn read(block: Sha256Digest) -> Sha256Digest {
        if READ.get() { other(block) } else { block }
    }

    /// The block a finalization of `block` at `round` is recorded as.
    pub(super) fn finalized(round: Round, block: Sha256Digest) -> Sha256Digest {
        let Some(planted) = OTHER.get() else {
            return block;
        };
        let target = planted.unwrap_or(round);
        OTHER.set(Some(Some(target)));
        if target != round {
            return block;
        }
        other(block)
    }
}

/// The phase discipline a scenario must keep for its liveness verdict to mean
/// anything.
///
/// GST must leave every directed link up, after it no correct node's message
/// may be withheld, and no answer to the victim's certificate backfill may be
/// withheld at any point: a byzantine answer has to win by delivery order, not
/// by the harness silencing the alternatives.
pub(super) fn check_scenario_phases(outcome: &ScenarioOutcome) {
    assert!(
        outcome.unhealed_links.is_empty(),
        "GST must heal every link, still down={:?}",
        outcome.unhealed_links
    );
    assert_eq!(
        outcome.honest_drops_post_gst, 0,
        "post-GST honest-message drops must be zero, ledger={:?}",
        outcome.ledger
    );
    assert_eq!(
        outcome.resolver_drops, 0,
        "certificate-backfill answers must never be withheld, ledger={:?}",
        outcome.ledger
    );
}

/// What the post-GST check of a scenario run measured.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum ScenarioProgress {
    /// Every correct node below the epoch ceiling at GST made progress.
    Checked,
    /// Every correct node was at the epoch ceiling at GST: the nodes and
    /// their heights. Nothing is measured, so only safety is checked.
    Unmeasured(Vec<(&'static str, u64)>),
}

/// The post-GST measurement of correct nodes that held `baselines` at GST and
/// hold `height` at the end: each node below [`MAX_REQUIRED`] must deliver one
/// more block ([`ScenarioOutcome::target`]); a node at the ceiling cannot and
/// is excluded. Returns the stalled nodes when a measured node falls short.
fn measure_scenario(
    baselines: &[(&'static str, u64)],
    height: impl Fn(&str) -> u64,
) -> Result<ScenarioProgress, Vec<String>> {
    let (measured, saturated): (Vec<_>, Vec<_>) = baselines
        .iter()
        .copied()
        .partition(|(_, baseline)| *baseline < MAX_REQUIRED);
    if measured.is_empty() {
        return Ok(ScenarioProgress::Unmeasured(saturated));
    }
    let stalled: Vec<String> = measured
        .iter()
        .filter_map(|(label, baseline)| {
            let target = ScenarioOutcome::target(*baseline);
            let current = height(label);
            (current < target).then(|| {
                format!("{label}{{baseline={baseline} target={target} current={current}}}")
            })
        })
        .collect();
    if stalled.is_empty() {
        Ok(ScenarioProgress::Checked)
    } else {
        Err(stalled)
    }
}

/// Post-GST liveness, measured from each correct node's height at GST.
///
/// With one byzantine node out of four, quorum three, and every link healed,
/// every correct node must deliver one more finalized block than it held at
/// GST. A run that finalized before GST and stalled afterwards therefore fails
/// here even though its heights are nonzero. A node already at the single-epoch
/// boundary this harness can deliver is excluded, and a run whose every
/// correct node is there measures nothing ([`ScenarioProgress::Unmeasured`]).
/// Returns the stall diagnostic when the window closes short.
pub(super) fn scenario_progress(outcome: &ScenarioOutcome) -> Result<ScenarioProgress, String> {
    let stalled = match measure_scenario(&outcome.baselines, |label| outcome.height(label)) {
        Ok(progress) => return Ok(progress),
        Err(stalled) => stalled,
    };
    Err(format!(
        "no post-GST progress within {SETTLE:?}: template={} actions={} forwarding={:?} \
         byzantine_policy={:?} stalled={stalled:?} heights={:?} baselines={:?} \
         honest_drops(pre/post)={}/{} byzantine_withholds={} attack_payload={:?} \
         victim_attack_view_requests={} observations={}",
        outcome.template.as_str(),
        outcome.actions,
        outcome.forwarding,
        outcome.byzantine_policy,
        outcome.heights,
        outcome.baselines,
        outcome.honest_drops_pre_gst,
        outcome.honest_drops_post_gst,
        outcome.byzantine_withholds,
        outcome.attack_payload,
        outcome.requests.len(),
        outcome.events.len()
    ))
}

/// Panicking form of [`scenario_progress`]: the crash oracle of the scenario
/// target. A measured run records its liveness as checked; a run that measures
/// nothing is reported and recorded as unmeasured
/// ([`super::runner::report_unmeasured`]).
pub(super) fn check_scenario_progress(outcome: &ScenarioOutcome) {
    match scenario_progress(outcome) {
        Ok(ScenarioProgress::Checked) => {
            reach::record(reach::labels::oracle::LIVENESS_CHECKED);
        }
        Ok(ScenarioProgress::Unmeasured(saturated)) => {
            let saturated: Vec<(usize, u64)> = saturated
                .iter()
                .map(|(label, height)| (Role::index_of(label), *height))
                .collect();
            super::runner::report_unmeasured(&saturated);
        }
        Err(diagnostic) => panic!("marshal scenario: {diagnostic}"),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        super::{
            app::{AlwaysAcceptBlockBuilderApp, BuildableBlock, NodeRole},
            coding_stack::{
                CodingB, CodingCtx, CodingSchemeOf, CommitmentOf, FaultScope, FaultyProposer,
                ProposalFault,
            },
            twins::SchemeOf,
        },
        *,
    };
    use commonware_consensus::{
        Application as _,
        simplex::marshal::{
            Update, ancestry,
            coding::types::coding_config_for_participants,
            mocks::block::{Block as MockBlock, EmptyBlock, encode_block, ready},
        },
        types::{Epoch, View},
    };
    use commonware_consensus_fuzz_core::{SimplexCertificateMock, simplex_certificate_mock};
    use commonware_cryptography::{
        Committable as _, Sha256, ed25519::PublicKey as Ed25519PublicKey,
    };
    use commonware_runtime::{Runner as _, Supervisor as _, deterministic};
    use commonware_utils::{Acknowledgement as _, NZUsize, acknowledgement::Exact, test_rng};

    type TestContext = SimplexContext<Sha256Digest, Ed25519PublicKey>;
    type ContextBlock = MockBlock<Sha256Digest, TestContext>;
    type TestCommitment = CommitmentOf<SimplexCertificateMock>;

    /// A scenario's post-GST check measures every correct node below the
    /// epoch ceiling, excludes a node at it, and measures nothing when every
    /// correct node is there.
    #[test]
    fn the_scenario_check_excludes_nodes_at_the_epoch_ceiling() {
        let top = MAX_REQUIRED;
        let at = |below: u64| move |label: &str| if label == "H1" { below } else { top };
        let saturated = vec![("H0", top), ("H1", top), ("V", top)];
        assert_eq!(
            measure_scenario(&saturated, |_| top),
            Ok(ScenarioProgress::Unmeasured(saturated.clone()))
        );
        let mixed = [("H0", top), ("H1", 5), ("V", top)];
        assert_eq!(
            measure_scenario(&mixed, at(6)),
            Ok(ScenarioProgress::Checked)
        );
        let stalled = measure_scenario(&mixed, at(5)).expect_err("H1 made no progress");
        assert_eq!(stalled, ["H1{baseline=5 target=6 current=5}"]);
        let below = [("H0", top - 1), ("H1", top - 1), ("V", top - 1)];
        assert_eq!(
            measure_scenario(&below, |_| top),
            Ok(ScenarioProgress::Checked)
        );
        assert_eq!(
            measure_scenario(&below, |_| top - 1).map_err(|stalled| stalled.len()),
            Err(3)
        );
    }

    fn digest(byte: u8) -> Sha256Digest {
        Sha256Digest([byte; 32])
    }

    /// Runs the Inline round check on `finalized` with the heights
    /// `heights`, epochs of four heights and view 3 the only rejected one.
    fn inline_rounds(finalized: &[(Round, Sha256Digest)], heights: &[(Sha256Digest, u64)]) {
        let record = HonestFinalizations::default();
        for (round, block) in finalized {
            record.record(*round, *block);
        }
        let heights: HashMap<_, _> = heights
            .iter()
            .map(|(block, height)| (*block, Height::new(*height)))
            .collect();
        check_inline_rejected_rounds(
            &record,
            &FinalizedLog::default(),
            |block| heights.get(block).copied(),
            &commonware_consensus::types::FixedEpocher::new(commonware_utils::NZU64!(4)),
            |round| round.view() == View::new(3),
            "test",
        );
    }

    /// A rejected round may finalize the last block of its epoch, which no
    /// marshal stored, and an accepted round any block.
    #[test]
    fn an_inline_rejected_round_may_finalize_its_epochs_last_block() {
        reach::reset();
        inline_rounds(
            &[
                (Round::new(Epoch::new(1), View::new(2)), digest(1)),
                (Round::new(Epoch::new(1), View::new(3)), digest(2)),
            ],
            &[(digest(1), 5), (digest(2), 7)],
        );
        assert_eq!(reach::count(INLINE_REJECTED_BOUNDARY), 1);
    }

    /// A rejected round that finalizes a block below its epoch's last height
    /// fails.
    #[test]
    #[should_panic(expected = "inline_rejected_rounds_finalize_boundaries: round")]
    fn an_inline_rejected_round_that_finalizes_a_lower_block_fails() {
        inline_rounds(
            &[(Round::new(Epoch::new(1), View::new(3)), digest(2))],
            &[(digest(2), 6)],
        );
    }

    /// The boundary is the last height of the round's own epoch: the last
    /// block of the epoch before fails.
    #[test]
    #[should_panic(expected = "inline_rejected_rounds_finalize_boundaries: round")]
    fn an_inline_rejected_round_that_finalizes_the_previous_boundary_fails() {
        inline_rounds(
            &[(Round::new(Epoch::new(1), View::new(3)), digest(2))],
            &[(digest(2), 3)],
        );
    }

    /// A rejected round that finalizes a block no application built or
    /// verified, and no marshal stored, fails.
    #[test]
    #[should_panic(expected = "inline_rejected_rounds_finalize_boundaries: round")]
    fn an_inline_rejected_round_that_finalizes_an_unseen_block_fails() {
        inline_rounds(&[(Round::new(Epoch::new(1), View::new(3)), digest(2))], &[]);
    }

    fn leader() -> Ed25519PublicKey {
        simplex_certificate_mock::fixture_with::<false, true, true, _>(
            &mut test_rng(),
            b"marshal-invariants",
            1,
        )
        .participants
        .remove(0)
    }

    fn context(view: u64, parent: Sha256Digest) -> TestContext {
        TestContext {
            round: Round::new(Epoch::zero(), View::new(view)),
            leader: leader(),
            parent: (View::new(view.saturating_sub(1)), parent),
        }
    }

    fn commitment(byte: u8) -> TestCommitment {
        TestCommitment::from((
            digest(byte),
            digest(byte.wrapping_add(1)),
            digest(byte.wrapping_add(2)),
            commonware_consensus::simplex::marshal::mocks::harness::GENESIS_CODING_CONFIG,
        ))
    }

    fn coding_context(view: u64, parent: TestCommitment) -> CodingCtx<SimplexCertificateMock> {
        SimplexContext {
            round: Round::new(Epoch::zero(), View::new(view)),
            leader: leader(),
            parent: (View::new(view.saturating_sub(1)), parent),
        }
    }

    fn block(
        view: u64,
        context_parent: Sha256Digest,
        parent: Sha256Digest,
        height: u64,
    ) -> ContextBlock {
        ContextBlock::new::<Sha256>(
            context(view, context_parent),
            parent,
            Height::new(height),
            height,
        )
    }

    fn round(view: u64) -> Round {
        Round::new(Epoch::zero(), View::new(view))
    }

    /// A chain of rounds 2, 3 and 5 whose blocks are 0x2, 0x3 and 0x5.
    fn finalized_chain() -> (Vec<(Round, Sha256Digest)>, BTreeSet<Sha256Digest>) {
        let chain = vec![
            (round(2), digest(2)),
            (round(3), digest(3)),
            (round(5), digest(5)),
        ];
        let delivered = chain.iter().map(|(_, digest)| *digest).collect();
        (chain, delivered)
    }

    #[test]
    fn deliveries_tied_to_their_finalizations_pass() {
        let (chain, delivered) = finalized_chain();
        // Round 3 delivered through its descendant, round 5 above the last
        // delivery's round is not required, and round 1 below the first is not
        // either.
        let finalized = BTreeMap::from([
            (round(1), digest(1)),
            (round(2), digest(2)),
            (round(5), digest(5)),
            (round(7), digest(7)),
        ]);
        check_delivered_finalized(0, &chain, &delivered, &finalized, "test");
        check_delivered_finalized(0, &[], &BTreeSet::new(), &finalized, "test");
    }

    #[test]
    #[should_panic(
        expected = "Invariant violation: delivered_blocks_are_finalized: node0 delivered"
    )]
    fn a_delivery_other_than_its_rounds_finalization_fails() {
        let (chain, delivered) = finalized_chain();
        let finalized = BTreeMap::from([(round(3), digest(0x33))]);
        check_delivered_finalized(0, &chain, &delivered, &finalized, "test");
    }

    #[test]
    #[should_panic(expected = "but not")]
    fn a_finalized_block_missing_from_the_delivered_range_fails() {
        let (chain, delivered) = finalized_chain();
        // A block finalized at round 4, between the deliveries of rounds 3 and
        // 5, that the node did not deliver.
        let finalized = BTreeMap::from([(round(4), digest(4))]);
        check_delivered_finalized(0, &chain, &delivered, &finalized, "test");
    }

    /// The prefix a node delivered ends below the only finalization, which
    /// came through a descendant no node delivered: the round checks see
    /// nothing, and the ancestry catches the wrong block.
    #[test]
    #[should_panic(
        expected = "Invariant violation: delivered_blocks_are_finalized: below the finalization"
    )]
    fn a_wrong_prefix_below_an_undelivered_finalization_fails() {
        let chain = vec![(round(2), digest(0x22))];
        let delivered: BTreeSet<_> = [digest(0x22)].into();
        let finalized = BTreeMap::from([(round(5), digest(5))]);
        check_delivered_finalized(0, &chain, &delivered, &finalized, "test");
        let ancestry = FinalizedAncestry {
            blocks: BTreeMap::from([
                (Height::new(1), (digest(2), round(5))),
                (Height::new(2), (digest(5), round(5))),
            ]),
        };
        check_delivered_ancestry(0, &[(Height::new(1), digest(0x22))], &ancestry, "test");
    }

    /// The walks start at the highest finalization and follow parents down
    /// to the lowest delivered height; a lower finalization starts another
    /// walk where a missing block ended one, and one already reached starts
    /// none.
    #[test]
    fn the_ancestry_walks_follow_parents_from_each_finalization() {
        let finalizations = BTreeSet::from([(round(3), digest(3)), (round(7), digest(7))]);
        let chain = [
            (digest(7), (Height::new(4), digest(6))),
            (digest(6), (Height::new(3), digest(3))),
            (digest(3), (Height::new(2), digest(1))),
            (digest(1), (Height::new(1), digest(0))),
        ];
        let walk = |lowest: u64, missing: &[u8]| {
            let store: BTreeMap<_, _> = chain
                .iter()
                .filter(|(block, _)| !missing.iter().any(|byte| *block == digest(*byte)))
                .copied()
                .collect();
            let fetches = std::cell::Cell::new(0);
            let ancestry = ancestry(
                &finalizations,
                Height::new(lowest),
                |block| {
                    fetches.set(fetches.get() + 1);
                    store.get(block).copied()
                },
                "test",
            );
            (ancestry.blocks, fetches.get())
        };
        let at =
            |height: u64, byte: u8, view: u64| (Height::new(height), (digest(byte), round(view)));
        // One walk from round 7 reaches round 3's block, so that starts none.
        let (blocks, fetches) = walk(2, &[]);
        assert_eq!(
            blocks,
            BTreeMap::from([at(2, 3, 7), at(3, 6, 7), at(4, 7, 7)])
        );
        assert_eq!(fetches, 3);
        // Below height 1 the store holds nothing, so the walk stops there.
        assert_eq!(walk(0, &[]).0.len(), 4);
        // The highest block is missing: round 3's walk still covers its chain.
        assert_eq!(walk(0, &[7]).0, BTreeMap::from([at(1, 1, 3), at(2, 3, 3)]));
        // A block missing in the middle: round 3 resumes below the gap.
        assert_eq!(
            walk(0, &[6]).0,
            BTreeMap::from([at(1, 1, 3), at(2, 3, 3), at(4, 7, 7)])
        );
        let none = ancestry(&BTreeSet::new(), Height::zero(), |_| None, "test");
        assert!(none.blocks.is_empty());
    }

    /// Two finalizations whose chains hold different blocks at one height
    /// fail where their walks meet; a lower finalization on the walked chain
    /// does not.
    #[test]
    #[should_panic(
        expected = "Invariant violation: delivered_blocks_are_finalized: the finalizations of rounds"
    )]
    fn walks_holding_different_blocks_at_one_height_fail() {
        // Round 7 finalizes 0x7 at height 3, on 0x5 at height 2 and 0x1 at
        // height 1; 0x4 is another block at height 2.
        let links = BTreeMap::from([
            (digest(7), (Height::new(3), digest(5))),
            (digest(5), (Height::new(2), digest(1))),
            (digest(4), (Height::new(2), digest(1))),
            (digest(1), (Height::new(1), digest(0))),
        ]);
        let link = |block: &Sha256Digest| links.get(block).copied();
        let on_chain = BTreeSet::from([(round(4), digest(5)), (round(7), digest(7))]);
        assert_eq!(
            ancestry(&on_chain, Height::new(1), link, "test")
                .blocks
                .len(),
            3
        );
        let conflicting = BTreeSet::from([(round(4), digest(4)), (round(7), digest(7))]);
        ancestry(&conflicting, Height::new(1), link, "test");
    }

    /// A delivery above the highest height a finalized chain reaches fails;
    /// genesis needs no finalization.
    #[test]
    #[should_panic(
        expected = "Invariant violation: delivered_blocks_are_finalized: above every finalized chain"
    )]
    fn a_delivery_above_every_finalized_chain_fails() {
        let ancestry = FinalizedAncestry {
            blocks: BTreeMap::from([
                (Height::new(1), (digest(1), round(3))),
                (Height::new(2), (digest(2), round(3))),
            ]),
        };
        let delivered = [
            (Height::zero(), digest(0)),
            (Height::new(1), digest(1)),
            (Height::new(2), digest(2)),
        ];
        check_delivered_ancestry(0, &delivered, &ancestry, "test");
        check_delivered_ancestry(0, &[(Height::new(3), digest(3))], &ancestry, "test");
    }

    /// A delivery at a height every walk skipped fails, even below the
    /// highest height a finalized chain reaches.
    #[test]
    #[should_panic(
        expected = "Invariant violation: delivered_blocks_are_finalized: no finalized chain reaches height"
    )]
    fn a_height_no_finalized_chain_reaches_fails() {
        let ancestry = FinalizedAncestry {
            blocks: BTreeMap::from([
                (Height::new(1), (digest(1), round(2))),
                (Height::new(3), (digest(3), round(5))),
            ]),
        };
        check_delivered_ancestry(0, &[(Height::new(2), digest(2))], &ancestry, "test");
    }

    /// A finalization read before any node delivered its height is still
    /// compared with the delivery that comes later.
    #[test]
    #[should_panic(expected = "Invariant violation: finalization_matches_delivery: node1 returned")]
    fn a_finalization_read_before_its_delivery_is_compared_later() {
        let reads = [(1, Height::new(3), digest(3))];
        let matching = [(2, vec![(Height::new(3), digest(3))]), (3, vec![])];
        check_reads(&reads, &matching, "test");
        let differing = [(2, vec![(Height::new(3), digest(0x33))])];
        check_reads(&reads, &differing, "test");
    }

    #[test]
    #[should_panic(expected = "reported finalizations of")]
    fn two_finalizations_of_one_round_fail() {
        let finalized = HonestFinalizations::default();
        finalized.record(round(2), digest(2));
        finalized.record(round(2), digest(3));
        finalized.by_round("test");
    }

    #[test]
    fn exact_duplicate_delivery_is_allowed() {
        check_in_order(
            0,
            &[
                (Height::new(1), digest(0xA)),
                (Height::new(1), digest(0xA)),
                (Height::new(2), digest(0xB)),
            ],
            Height::zero(),
            &[],
            "test",
        );
    }

    #[test]
    fn repeated_duplicate_delivery_is_allowed() {
        check_in_order(
            0,
            &[
                (Height::new(1), digest(0xA)),
                (Height::new(1), digest(0xA)),
                (Height::new(1), digest(0xA)),
            ],
            Height::zero(),
            &[],
            "test",
        );
    }

    #[test]
    #[should_panic(expected = "same-height fork")]
    fn same_height_different_digest_is_rejected() {
        check_in_order(
            0,
            &[(Height::new(1), digest(0xA)), (Height::new(1), digest(0xB))],
            Height::zero(),
            &[],
            "test",
        );
    }

    #[test]
    #[should_panic(expected = "in-order delivery")]
    fn delivery_gap_is_rejected() {
        check_in_order(
            0,
            &[(Height::new(1), digest(0xA)), (Height::new(3), digest(0xB))],
            Height::zero(),
            &[],
            "test",
        );
    }

    #[test]
    fn floor_started_delivery_from_floor_is_allowed() {
        // A node started from a floor at height 5 delivers its anchor block at
        // height 5 first, then advances contiguously.
        check_in_order(
            0,
            &[
                (Height::new(5), digest(0xA)),
                (Height::new(6), digest(0xB)),
                (Height::new(7), digest(0xC)),
            ],
            Height::new(5),
            &[],
            "test",
        );
    }

    #[test]
    #[should_panic(expected = "in-order delivery")]
    fn floor_started_gap_above_floor_is_rejected() {
        // First delivery at the floor is accepted; the jump to height 7 skips 6.
        check_in_order(
            0,
            &[(Height::new(5), digest(0xA)), (Height::new(7), digest(0xB))],
            Height::new(5),
            &[],
            "test",
        );
    }

    #[test]
    #[should_panic(expected = "floor anchor")]
    fn floor_started_delivery_below_floor_is_rejected() {
        // A node with floor 5 must not deliver first below its floor.
        check_in_order(
            0,
            &[(Height::new(3), digest(0xA)), (Height::new(4), digest(0xB))],
            Height::new(5),
            &[],
            "test",
        );
    }

    #[test]
    fn genesis_started_delivery_is_unchanged() {
        // Floor 0 accepts a first delivery at genesis (0) or the first finalized
        // container (1), exactly as before the floor generalization.
        check_in_order(
            0,
            &[(Height::zero(), digest(0xA)), (Height::new(1), digest(0xB))],
            Height::zero(),
            &[],
            "test",
        );
        check_in_order(
            0,
            &[(Height::new(1), digest(0xA)), (Height::new(2), digest(0xB))],
            Height::zero(),
            &[],
            "test",
        );
    }

    /// Heights 1 to `to` with digests `0x10 + height`, the log of one node.
    fn chain(to: u64) -> Vec<(Height, Sha256Digest)> {
        (1..=to)
            .map(|height| (Height::new(height), digest(0x10 + height as u8)))
            .collect()
    }

    /// `chain(to)` then, from a restart at its end, the same chain from `from`.
    fn replayed(to: u64, from: u64, until: u64) -> (Vec<(Height, Sha256Digest)>, Restart) {
        let mut delivered = chain(to);
        let restart = Restart {
            at: delivered.len(),
            from: Height::new(from),
        };
        delivered.extend(chain(until).into_iter().skip(from as usize - 1));
        (delivered, restart)
    }

    #[test]
    fn replay_from_the_recovered_height_after_a_restart_is_allowed() {
        // The old incarnation delivered 1 to 3; the new one recovered at 3 (the
        // last delivery was not processed) or at 4, and goes on.
        for from in [1, 3, 4] {
            let (delivered, restart) = replayed(3, from, 6);
            check_in_order(0, &delivered, Height::zero(), &[restart], "test");
        }
    }

    #[test]
    #[should_panic(expected = "in-order delivery")]
    fn rewind_inside_one_incarnation_is_rejected() {
        let (delivered, _) = replayed(3, 2, 5);
        check_in_order(0, &delivered, Height::zero(), &[], "test");
    }

    #[test]
    #[should_panic(expected = "not at the recovered height")]
    fn replay_below_the_recovered_height_is_rejected() {
        // The node recovered at 8 but its new incarnation starts again at 1.
        let (mut delivered, mut restart) = replayed(8, 1, 9);
        restart.from = Height::new(8);
        delivered.truncate(restart.at + 2);
        check_in_order(0, &delivered, Height::zero(), &[restart], "test");
    }

    #[test]
    #[should_panic(expected = "skips past the last delivery")]
    fn recovered_height_above_the_last_delivery_is_rejected() {
        // The node delivered 1 to 3 but recovered at 5: height 4 is never delivered.
        let (delivered, restart) = replayed(3, 5, 6);
        check_in_order(0, &delivered, Height::zero(), &[restart], "test");
    }

    #[test]
    #[should_panic(expected = "again with another digest")]
    fn replay_with_another_digest_is_rejected() {
        let (mut delivered, restart) = replayed(3, 2, 5);
        delivered[restart.at + 1].1 = digest(0xEE);
        check_in_order(0, &delivered, Height::zero(), &[restart], "test");
    }

    #[test]
    #[should_panic(expected = "in-order delivery")]
    fn gap_after_a_restart_is_rejected() {
        let (mut delivered, restart) = replayed(3, 3, 6);
        delivered.remove(restart.at + 1);
        check_in_order(0, &delivered, Height::zero(), &[restart], "test");
    }

    #[test]
    #[should_panic(expected = "skips past the last delivery")]
    fn restart_before_any_delivery_above_the_anchor_is_rejected() {
        let restart = Restart {
            at: 0,
            from: Height::new(3),
        };
        let delivered = [(Height::new(3), digest(0xA))];
        check_in_order(0, &delivered, Height::zero(), &[restart], "test");
    }

    #[test]
    fn restart_before_any_delivery_starts_at_genesis_or_the_anchor() {
        let restart = Restart {
            at: 0,
            from: Height::zero(),
        };
        let delivered = [(Height::zero(), digest(0xA)), (Height::new(1), digest(0xB))];
        check_in_order(0, &delivered, Height::zero(), &[restart], "test");
    }

    #[test]
    #[should_panic(expected = "not rooted at genesis")]
    fn wrong_chain_root_is_rejected() {
        let genesis = digest(0xA);
        let first = block(1, genesis, digest(0xB), 1);
        let blocks = BTreeMap::from([(Height::new(1), Arc::new(first))]);

        check_parent_linkage(0, &blocks, genesis, Height::zero(), "test");
    }

    #[test]
    #[should_panic(expected = "broken embedded consensus parent")]
    fn embedded_parent_linkage_is_checked() {
        let genesis = digest(0xA);
        let first = block(1, genesis, genesis, 1);
        let second = block(2, digest(0xB), first.digest(), 2);
        let blocks = BTreeMap::from([
            (Height::new(1), Arc::new(first)),
            (Height::new(2), Arc::new(second)),
        ]);

        check_parent_linkage(0, &blocks, genesis, Height::zero(), "test");
    }

    #[test]
    #[should_panic(expected = "non-increasing consensus rounds")]
    fn consensus_rounds_must_increase() {
        let genesis = digest(0xA);
        let first = block(2, genesis, genesis, 1);
        let second = block(2, first.digest(), first.digest(), 2);
        let blocks = BTreeMap::from([
            (Height::new(1), Arc::new(first)),
            (Height::new(2), Arc::new(second)),
        ]);

        check_parent_linkage(0, &blocks, genesis, Height::zero(), "test");
    }

    #[test]
    fn pending_ack_boundary_below_window_is_vacuous() {
        type TestBlock = EmptyBlock<Sha256>;

        let mut application = Application::<TestBlock>::manual_ack();
        let block = TestBlock::new(digest(0), Height::zero(), 0);
        let (ack, _waiter) = Exact::handle();
        application.report(Update::Block(ready(block), ack));

        check_pending_acks(0, &application, Height::new(1), NZUsize!(2), "test");
    }

    #[test]
    #[should_panic(expected = "max_pending_acks backpressure violated")]
    fn pending_ack_at_window_boundary_is_rejected() {
        type TestBlock = EmptyBlock<Sha256>;

        let mut application = Application::<TestBlock>::manual_ack();
        let block = TestBlock::new(digest(0), Height::zero(), 0);
        let (ack, _waiter) = Exact::handle();
        application.report(Update::Block(ready(block), ack));

        check_pending_acks(0, &application, Height::new(2), NZUsize!(2), "test");
    }

    #[test]
    #[should_panic(expected = "max_pending_acks backpressure violated")]
    fn pending_ack_deep_window_is_reachable() {
        type TestBlock = EmptyBlock<Sha256>;

        let mut application = Application::<TestBlock>::manual_ack();
        let block = TestBlock::new(digest(0), Height::zero(), 0);
        let (ack, _waiter) = Exact::handle();
        application.report(Update::Block(ready(block), ack));

        check_pending_acks(0, &application, Height::new(8), NZUsize!(8), "test");
    }

    #[test]
    fn registered_block_contexts_pass_and_a_missing_one_fails_the_honest_check() {
        let invariant = || {
            HeaderMismatchInvariant::<SimplexCertificateMock, ()>::new(
                ApplicationChoice::AlwaysAccept,
                (),
                |_, _, _| false,
                BlockContextRegistry::default(),
                MarshalChoice::Deferred,
                "test".into(),
            )
        };
        let nodes = [invariant(), invariant()];
        check_block_contexts_registered(&nodes);
        check_block_contexts_registered::<SimplexCertificateMock, (), Sha256Digest>(&[]);

        nodes[1].check_certification(Round::zero(), digest(0xA), false);
        let message = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            check_block_contexts_registered(&nodes)
        }))
        .expect_err("a missing context fails the check");
        let message = message
            .downcast_ref::<String>()
            .cloned()
            .unwrap_or_default();
        assert!(
            message.starts_with(UNREGISTERED_BLOCK_CONTEXTS),
            "{message}"
        );
        assert!(message.contains("[(1, 1)]"), "{message}");
    }

    #[test]
    fn a_planted_unregistered_refusal_counts_one_missing_context() {
        let registry = BlockContextRegistry::default();
        let payload = digest(0xA);
        registry.record(payload, context(2, digest(0xB)));
        let invariant = HeaderMismatchInvariant::<SimplexCertificateMock, ()>::new(
            ApplicationChoice::AlwaysAccept,
            (),
            |_, _, _| false,
            registry,
            MarshalChoice::Deferred,
            "test".into(),
        );
        invariant.check_certification(round(2), payload, true);
        assert_eq!(invariant.missing_block_contexts(), 0);
        let _planted = seams::plant_unregistered_refusal();
        invariant.check_certification(round(2), payload, true);
        invariant.check_certification(round(2), payload, true);
        assert_eq!(invariant.missing_block_contexts(), 1);
    }

    #[test]
    fn missing_block_context_is_an_incomplete_observation() {
        let invariant = HeaderMismatchInvariant::<SimplexCertificateMock, ()>::new(
            ApplicationChoice::AlwaysAccept,
            (),
            |_, _, _| false,
            BlockContextRegistry::default(),
            MarshalChoice::Deferred,
            "test".into(),
        );

        assert!(!invariant.observed_mismatch(Round::zero(), digest(0xA)));
        assert_eq!(invariant.missing_block_contexts(), 1);
    }

    #[test]
    fn certification_mismatch_ignores_parent_digest_reproposal() {
        let registry = BlockContextRegistry::default();
        let payload = digest(0xA);
        let embedded = context(2, digest(0xB));
        registry.record(payload, embedded.clone());
        let invariant = HeaderMismatchInvariant::<SimplexCertificateMock, ()>::new(
            ApplicationChoice::AlwaysAccept,
            (),
            |_, _, _| false,
            registry,
            MarshalChoice::Deferred,
            "test".into(),
        );
        let mut reproposal = embedded;
        reproposal.parent.0 = View::zero();
        reproposal.parent.1 = payload;
        invariant.record_verify(reproposal, payload);

        assert!(!invariant.observed_mismatch(Round::new(Epoch::zero(), View::new(2)), payload,));
    }

    #[test]
    fn certification_mismatch_is_deferred_only() {
        let registry = BlockContextRegistry::default();
        let payload = digest(0xA);
        let embedded = context(2, digest(0xB));
        registry.record(payload, embedded.clone());
        let invariant = HeaderMismatchInvariant::<SimplexCertificateMock, ()>::new(
            ApplicationChoice::AlwaysAccept,
            (),
            |_, _, _| false,
            registry,
            MarshalChoice::Inline,
            "test".into(),
        );
        let mut mutated = embedded;
        mutated.parent.0 = View::zero();
        invariant.record_verify(mutated, payload);

        assert!(!invariant.observed_mismatch(Round::new(Epoch::zero(), View::new(2)), payload,));
    }

    #[test]
    fn certification_mismatch_detects_deferred_header_poison() {
        let registry = BlockContextRegistry::default();
        let payload = digest(0xA);
        let embedded = context(2, digest(0xB));
        registry.record(payload, embedded.clone());
        let invariant = HeaderMismatchInvariant::<SimplexCertificateMock, ()>::new(
            ApplicationChoice::AlwaysAccept,
            (),
            |_, _, _| false,
            registry,
            MarshalChoice::Deferred,
            "test".into(),
        );
        let mut mutated = embedded;
        mutated.parent.0 = View::zero();
        invariant.record_verify(mutated, payload);

        assert!(invariant.observed_mismatch(Round::new(Epoch::zero(), View::new(2)), payload,));
    }

    #[test]
    fn certification_mismatch_detects_coding_header_poison() {
        let registry = BlockContextRegistry::default();
        let payload = commitment(0xA);
        let embedded = coding_context(2, commitment(0xB));
        registry.record(payload.block(), embedded.clone());
        let invariant =
            HeaderMismatchInvariant::<SimplexCertificateMock, (), TestCommitment>::coding(
                ApplicationChoice::AlwaysAccept,
                (),
                |_, _, _| false,
                registry,
                "test".into(),
            );
        let mut mutated = embedded;
        mutated.parent.0 = View::zero();
        invariant.record_verify(mutated, payload);

        assert!(invariant.observed_mismatch(Round::new(Epoch::zero(), View::new(2)), payload,));
    }

    type TestCodingBlock = CodingB<SimplexCertificateMock>;

    /// The commitment the coding stack gives `block` for four participants: it
    /// binds the block's digest, its shards and its embedded context.
    fn commitment_of(block: &TestCodingBlock) -> TestCommitment {
        encode_block::<_, CodingSchemeOf, Sha256>(block.clone(), coding_config_for_participants(4))
            .commitment()
    }

    /// Records a coded genesis block, its child of view 1, and a block of view 2
    /// whose embedded context names that child as its parent and which carries
    /// `parent` (the child when `None`) and `height`. Returns the invariant over
    /// that registry, the commitment of the view-2 block and a view-2 header
    /// that differs from its embedded one.
    fn coded_chain(
        parent: Option<Sha256Digest>,
        height: u64,
    ) -> (
        HeaderMismatchInvariant<SimplexCertificateMock, (), TestCommitment>,
        TestCommitment,
        CodingCtx<SimplexCertificateMock>,
    ) {
        let registry = BlockContextRegistry::default();
        let genesis = TestCodingBlock::build(
            coding_context(0, commitment(0)),
            digest(0),
            Height::zero(),
            0,
        );
        registry.record_block(&genesis);
        let first = TestCodingBlock::build(
            coding_context(1, commitment_of(&genesis)),
            genesis.digest(),
            Height::new(1),
            1,
        );
        registry.record_block(&first);
        let embedded = coding_context(2, commitment_of(&first));
        let block = TestCodingBlock::build(
            embedded.clone(),
            parent.unwrap_or_else(|| first.digest()),
            Height::new(height),
            height,
        );
        registry.record_block(&block);
        let mut header = embedded;
        header.parent = (View::zero(), commitment_of(&genesis));
        let invariant = HeaderMismatchInvariant::coding(
            ApplicationChoice::AlwaysAccept,
            (),
            |_, _, _| false,
            registry,
            "test".into(),
        );
        (invariant, commitment_of(&block), header)
    }

    #[test]
    fn refused_skipped_height_after_a_header_mismatch_passes() {
        let (invariant, payload, header) = coded_chain(None, 3);
        invariant.record_verify(header, payload);

        invariant.check_certification(round(2), payload, false);
    }

    #[test]
    fn refused_wrong_parent_after_a_header_mismatch_passes() {
        let (invariant, payload, header) = coded_chain(Some(digest(0xEE)), 2);
        invariant.record_verify(header, payload);

        invariant.check_certification(round(2), payload, false);
    }

    #[test]
    #[should_panic(
        expected = "marshal invariant violated: certification reused a header-scoped verification rejection"
    )]
    fn refused_valid_block_after_a_header_mismatch_is_rejected() {
        let (invariant, payload, header) = coded_chain(None, 2);
        invariant.record_verify(header, payload);

        invariant.check_certification(round(2), payload, false);
    }

    /// The view-2 proposal of a compromised proposer with `fault` over a
    /// view-1 block, with only what the proposer and its inner application record.
    /// Returns the invariant over that registry, the proposal's commitment
    /// and a view-2 header other than its embedded one.
    fn faulty_proposal(
        fault: Option<ProposalFault>,
    ) -> (
        HeaderMismatchInvariant<SimplexCertificateMock, (), TestCommitment>,
        TestCommitment,
        CodingCtx<SimplexCertificateMock>,
    ) {
        deterministic::Runner::default().start(|context| async move {
            let genesis = TestCodingBlock::build(
                coding_context(0, commitment(0)),
                digest(0),
                Height::zero(),
                0,
            );
            let first = TestCodingBlock::build(
                coding_context(1, commitment_of(&genesis)),
                genesis.digest(),
                Height::new(1),
                1,
            );
            let registry = BlockContextRegistry::default();
            let inner = AlwaysAcceptBlockBuilderApp::<
                CodingCtx<SimplexCertificateMock>,
                SchemeOf<SimplexCertificateMock>,
                TestCodingBlock,
            >::new(NodeRole::Compromised, Handoff::Wait, None)
            .with_block_contexts(registry.clone());
            let mut proposer = FaultyProposer::<SimplexCertificateMock, _>::new(
                inner,
                fault,
                FaultScope::Term,
                TermLength::new(commonware_utils::NZU32!(1)),
                registry.clone(),
            );
            let embedded = coding_context(2, commitment_of(&first));
            let block = proposer
                .propose(
                    (context.child("propose"), embedded.clone()),
                    ancestry::from_iter([ready(first)]),
                    (),
                )
                .await
                .expect("the proposer builds on its parent");
            let mut header = embedded;
            header.parent = (View::zero(), commitment_of(&genesis));
            let invariant = HeaderMismatchInvariant::coding(
                ApplicationChoice::AlwaysAccept,
                (),
                |_, _, _| false,
                registry,
                "test".into(),
            );
            (invariant, commitment_of(block.inner()), header)
        })
    }

    #[test]
    fn refused_faulty_proposals_after_a_header_mismatch_pass() {
        for fault in [ProposalFault::SkippedHeight, ProposalFault::WrongParent] {
            let (invariant, payload, header) = faulty_proposal(Some(fault));
            invariant.record_verify(header, payload);

            invariant.check_certification(round(2), payload, false);
        }
    }

    #[test]
    #[should_panic(
        expected = "marshal invariant violated: certification reused a header-scoped verification rejection"
    )]
    fn refused_honest_proposal_after_a_header_mismatch_is_rejected() {
        let (invariant, payload, header) = faulty_proposal(None);
        invariant.record_verify(header, payload);

        invariant.check_certification(round(2), payload, false);
    }

    #[test]
    #[should_panic(expected = "delivered a block its application rejects")]
    fn rejected_delivery_is_rejected() {
        let genesis = digest(0xA);
        let first = block(1, genesis, genesis, 1);
        let second = block(2, first.digest(), first.digest(), 2);
        let blocks = BTreeMap::from([
            (Height::new(1), Arc::new(first)),
            (Height::new(2), Arc::new(second)),
        ]);

        check_no_rejected_delivery(
            0,
            &blocks,
            &|context: &TestContext| context.round.view() == View::new(2),
            "test",
        );
    }

    #[test]
    fn rejected_genesis_anchor_is_allowed() {
        let genesis = digest(0xA);
        let anchor = block(0, genesis, genesis, 0);
        let blocks = BTreeMap::from([(Height::zero(), Arc::new(anchor))]);

        check_no_rejected_delivery(0, &blocks, &|_: &TestContext| true, "test");
    }

    /// Every sampled handoff, term length and lookahead checks progress: the
    /// marshal elector is a cyclic round robin.
    #[test]
    fn liveness_sampled_matches_protocol_contract() {
        for handoff in [Handoff::Wait, Handoff::Stage(()), Handoff::Vote(())] {
            for views in 1..=4u32 {
                let term = TermLength::new(commonware_utils::NZU32!(views));
                for lookahead in (0..=u64::from(views) + 2).map(ViewDelta::new) {
                    assert_eq!(
                        Liveness::sampled(handoff, lookahead, term),
                        Liveness::Checked,
                        "{handoff:?} {lookahead:?} {term:?}"
                    );
                }
            }
        }
    }

    /// A marshal run keeps the table's decision: a rejecting application, a
    /// forged workload, a channel cut past GST or pruned epochs make a `Vote`
    /// run safety-only, and the run without them is checked.
    #[test]
    fn liveness_keeps_the_table_decision() {
        let three = TermLength::new(commonware_utils::NZU32!(3));
        let base = Liveness::mode(Handoff::Vote(()), ViewDelta::new(2), three);
        assert_eq!(Liveness::decide(base), Liveness::Checked);
        let unsafe_modes = [
            ModeLivenessInput {
                accepting_application: false,
                ..base
            },
            ModeLivenessInput {
                forged_workload: true,
                ..base
            },
            ModeLivenessInput {
                channel_cut_liveness_safe: false,
                ..base
            },
            ModeLivenessInput {
                hetero_liveness_safe: false,
                ..base
            },
            ModeLivenessInput {
                prune_completed_epochs: true,
                ..base
            },
        ];
        for mode in unsafe_modes {
            assert_eq!(Liveness::decide(mode), Liveness::SafetyOnly, "{mode:?}");
        }
    }

    #[test]
    fn single_certifier_term_start_is_counted() {
        let three = TermLength::new(commonware_utils::NZU32!(3));
        let invariant =
            CertificationAgreementInvariant::new("test".into(), MarshalChoice::Deferred, three);
        let parent = (Round::new(Epoch::zero(), View::new(3)), digest(0xA));
        let child = Round::new(Epoch::zero(), View::new(4));
        reach::reset();
        // No certifier yet, then one, then two; only the middle state counts, and
        // only at a term start.
        invariant.record_notarized(child, digest(0xB), parent);
        invariant.check_certify_agreement(1, parent.0, parent.1, true);
        invariant.record_notarized(Round::new(Epoch::zero(), View::new(5)), digest(0xB), parent);
        invariant.record_notarized(child, digest(0xB), parent);
        invariant.check_certify_agreement(2, parent.0, parent.1, true);
        invariant.record_notarized(child, digest(0xB), parent);
        assert_eq!(reach::count(SINGLE_CERTIFIER_TERM_START), 1);
        assert_eq!(reach::count(SINGLE_CERTIFIER_QUORUM), 0);
    }

    #[test]
    fn single_certifier_quorum_is_counted() {
        let three = TermLength::new(commonware_utils::NZU32!(3));
        let invariant =
            CertificationAgreementInvariant::new("test".into(), MarshalChoice::Deferred, three);
        let parent = (Round::new(Epoch::zero(), View::new(3)), digest(0xA));
        let child = Round::new(Epoch::zero(), View::new(4));
        let payload = digest(0xB);
        reach::reset();
        // The leader votes early; one voter certified the parent first, the
        // other votes before certifying.
        invariant.record_early_vote(1, child, payload);
        invariant.check_certify_agreement(2, parent.0, parent.1, true);
        invariant.record_vote(2, child, payload, parent);
        invariant.record_vote(3, child, payload, parent);
        invariant.record_notarized(child, payload, parent);
        assert_eq!(reach::count(SINGLE_CERTIFIER_QUORUM), 1);
        // The same certifier count without an early vote is an ordinary quorum.
        reach::reset();
        let ordinary = digest(0xC);
        for voter in 1..=3 {
            invariant.record_vote(voter, child, ordinary, parent);
        }
        invariant.record_notarized(child, ordinary, parent);
        assert_eq!(reach::count(SINGLE_CERTIFIER_QUORUM), 0);
        // Two certified voters behind an early vote are not the composition.
        invariant.check_certify_agreement(3, parent.0, parent.1, true);
        let later = digest(0xD);
        invariant.record_early_vote(1, child, later);
        invariant.record_vote(2, child, later, parent);
        invariant.record_vote(3, child, later, parent);
        invariant.record_notarized(child, later, parent);
        assert_eq!(reach::count(SINGLE_CERTIFIER_QUORUM), 0);
    }

    #[test]
    fn inline_certification_disagreement_is_allowed() {
        let invariant = CertificationAgreementInvariant::new(
            "test".into(),
            MarshalChoice::Inline,
            TermLength::ONE,
        );
        invariant.check_certify_agreement(0, Round::zero(), digest(0xA), true);
        invariant.check_certify_agreement(1, Round::zero(), digest(0xA), false);
    }

    #[test]
    #[should_panic(expected = "certify agreement violated")]
    fn deferred_certification_disagreement_is_rejected() {
        let invariant = CertificationAgreementInvariant::new(
            "test".into(),
            MarshalChoice::Deferred,
            TermLength::ONE,
        );
        invariant.check_certify_agreement(0, Round::zero(), digest(0xA), true);
        invariant.check_certify_agreement(1, Round::zero(), digest(0xA), false);
    }

    #[test]
    #[should_panic(expected = "certify agreement violated")]
    fn coding_certification_disagreement_is_rejected() {
        let invariant = CertificationAgreementInvariant::coding("test".into(), TermLength::ONE);
        invariant.check_certify_agreement(0, Round::zero(), commitment(0xA), true);
        invariant.check_certify_agreement(1, Round::zero(), commitment(0xA), false);
    }

    #[test]
    #[should_panic(expected = "certified its own proposal as false")]
    fn inline_self_proposal_clause_remains_unconditional() {
        let invariant = CertificationAgreementInvariant::new(
            "test".into(),
            MarshalChoice::Inline,
            TermLength::ONE,
        );
        invariant.record_proposal(0, Round::zero(), digest(0xA));
        invariant.check_certify_agreement(0, Round::zero(), digest(0xA), false);
    }

    /// Heights `0..=last`, delivered in order.
    fn delivered_through(last: u64) -> Vec<(Height, Sha256Digest)> {
        (0..=last)
            .map(|height| (Height::new(height), digest(height as u8)))
            .collect()
    }

    #[test]
    fn recovery_bracket_accepts_every_height_between_its_bounds() {
        // Heights 0..=5 delivered, the last two unacknowledged: 3 is the highest
        // acknowledged height; with a window of two, 3 is also durable.
        let bracket = RecoveryBracket::new(None, &delivered_through(5), 2, NZUsize!(2));
        bracket.check(0, Height::new(4), "test");
        // A processed height answered before the cut raises the lower bound.
        let bracket =
            RecoveryBracket::new(Some(Height::new(1)), &delivered_through(3), 1, NZUsize!(8));
        for from in 2..=3 {
            bracket.check(0, Height::new(from), "test");
        }
    }

    #[test]
    fn recovery_bracket_accepts_a_crash_before_any_delivery() {
        let bracket = RecoveryBracket::new(None, &delivered_through(0)[..0], 0, NZUsize!(1));
        bracket.check(0, Height::zero(), "test");
    }

    #[test]
    #[should_panic(
        expected = "node0 recovered height 0 is below its durable processed height Some(3)"
    )]
    fn recovery_bracket_rejects_a_restart_from_zero_after_a_durable_height() {
        let bracket =
            RecoveryBracket::new(Some(Height::new(3)), &delivered_through(5), 0, NZUsize!(8));
        bracket.check(0, Height::zero(), "test");
    }

    #[test]
    #[should_panic(
        expected = "node0 recovered height 2 is below its durable processed height Some(3)"
    )]
    fn recovery_bracket_rejects_a_height_below_the_backpressure_floor() {
        // Heights 0..=5 with a window of two: dispatching 5 needed 3 synced.
        let bracket = RecoveryBracket::new(None, &delivered_through(5), 2, NZUsize!(2));
        bracket.check(0, Height::new(2), "test");
    }

    #[test]
    #[should_panic(
        expected = "node0 recovered height 5 is above its highest acknowledged delivery Some(3)"
    )]
    fn recovery_bracket_rejects_a_height_past_the_acknowledged_ones() {
        let bracket = RecoveryBracket::new(None, &delivered_through(5), 2, NZUsize!(2));
        bracket.check(0, Height::new(5), "test");
    }

    #[test]
    #[should_panic(
        expected = "node0 recovered height 1 is above its highest acknowledged delivery None"
    )]
    fn recovery_bracket_rejects_processing_without_an_acknowledgement() {
        let bracket = RecoveryBracket::new(None, &delivered_through(0), 1, NZUsize!(1));
        bracket.check(0, Height::new(1), "test");
    }

    /// Heights `first..=last`, delivered in order.
    fn delivered_from(first: u64, last: u64) -> Vec<(Height, Sha256Digest)> {
        (first..=last)
            .map(|height| (Height::new(height), digest(height as u8)))
            .collect()
    }

    /// A marshal started at height 2 that crashed before any durable progress
    /// recovers height 2 and nothing else; one that acknowledged 2 and 3
    /// recovers 3 or 4, as a genesis start does above its durable height.
    #[test]
    fn recovery_bracket_starts_at_the_first_height_of_its_start() {
        let first = Height::new(2);
        let none: [(Height, Sha256Digest); 0] = [];
        let bracket = RecoveryBracket::new(None, &none, 0, NZUsize!(4)).starting_at(first);
        assert_eq!(bracket.first(), first);
        bracket.check(0, first, "test");
        let bracket =
            RecoveryBracket::new(Some(Height::new(2)), &delivered_from(2, 3), 0, NZUsize!(4))
                .starting_at(first);
        for from in 3..=4 {
            bracket.check(0, Height::new(from), "test");
        }
        assert_eq!(
            RecoveryBracket::new(None, &none, 0, NZUsize!(4)).first(),
            Height::zero()
        );
    }

    #[test]
    #[should_panic(expected = "node0 recovered height 0 is below the first height 3 of its start")]
    fn recovery_bracket_rejects_a_restart_below_its_start() {
        let none: [(Height, Sha256Digest); 0] = [];
        RecoveryBracket::new(Some(Height::new(2)), &none, 0, NZUsize!(4))
            .starting_at(Height::new(3))
            .check(0, Height::zero(), "test");
    }

    #[test]
    #[should_panic(
        expected = "node0 recovered height 3 is above its highest acknowledged delivery"
    )]
    fn recovery_bracket_rejects_a_floor_restart_past_an_unacknowledged_floor() {
        RecoveryBracket::new(None, &delivered_from(2, 2), 1, NZUsize!(4))
            .starting_at(Height::new(2))
            .check(0, Height::new(3), "test");
    }

    /// The block a floor or anchor start of these tests names.
    const START_DIGEST: Sha256Digest = Sha256Digest([0xaa; 32]);
    const FLOOR: StartAt = StartAt::Floor {
        height: Height::new(2),
        digest: START_DIGEST,
    };
    const ANCHOR: StartAt = StartAt::Anchor {
        height: Height::new(2),
        digest: START_DIGEST,
    };

    /// The first height of each start, and the height a restart recovers: a
    /// floor start that read back no processed height dispatches its floor,
    /// every other start the height it read back.
    #[test]
    fn a_start_recovers_its_first_height_or_the_processed_one() {
        assert_eq!(StartAt::Genesis.first(), Height::zero());
        assert_eq!(FLOOR.first(), Height::new(2));
        assert_eq!(ANCHOR.first(), Height::new(3));
        assert_eq!(FLOOR.recovered(Height::zero()), Height::new(2));
        assert_eq!(FLOOR.recovered(Height::new(4)), Height::new(4));
        for start in [StartAt::Genesis, ANCHOR] {
            for from in [0, 3, 4] {
                assert_eq!(start.recovered(Height::new(from)), Height::new(from));
            }
        }
        assert_eq!(ANCHOR.anchor(), Some(Height::new(2)));
        assert_eq!(FLOOR.anchor(), None);
        assert_eq!(StartAt::Genesis.height(), Height::zero());
        assert_eq!(FLOOR.height(), Height::new(2));
        assert_eq!(ANCHOR.height(), Height::new(2));
    }

    /// The deliveries of a floor start from its finalized block up, of an
    /// anchor start from the block above its anchor up, and of a genesis start
    /// from genesis, pass; so do no deliveries at all.
    #[test]
    fn start_delivery_accepts_each_start_from_its_first_height() {
        let mut floor = delivered_from(2, 4);
        floor[0].1 = START_DIGEST;
        FLOOR.check_delivery(0, &floor, None, "test");
        let anchor = Some((START_DIGEST, START_DIGEST));
        ANCHOR.check_delivery(0, &delivered_from(3, 5), anchor, "test");
        StartAt::Genesis.check_delivery(0, &delivered_through(3), None, "test");
        for start in [FLOOR, ANCHOR] {
            start.check_delivery(0, &[], None, "test");
        }
        ANCHOR.check_retained(0, Some(START_DIGEST), "test");
        FLOOR.check_retained(0, None, "test");
    }

    #[test]
    #[should_panic(expected = "Invariant violation: start_delivery: node0 delivered height 0")]
    fn start_delivery_rejects_genesis_under_a_floor() {
        FLOOR.check_delivery(0, &delivered_through(2), None, "test");
    }

    #[test]
    #[should_panic(expected = "Invariant violation: start_delivery: node0 delivered")]
    fn start_delivery_rejects_another_block_at_the_floor() {
        FLOOR.check_delivery(0, &delivered_from(2, 3), None, "test");
    }

    #[test]
    #[should_panic(expected = "Invariant violation: start_delivery: node0 delivered height 2")]
    fn start_delivery_rejects_the_anchor_delivered() {
        ANCHOR.check_delivery(0, &delivered_from(2, 3), None, "test");
    }

    #[test]
    #[should_panic(
        expected = "Invariant violation: start_delivery: node0 first delivered height 4"
    )]
    fn start_delivery_rejects_a_first_delivery_past_the_start() {
        ANCHOR.check_delivery(0, &delivered_from(4, 5), None, "test");
    }

    #[test]
    #[should_panic(expected = "Invariant violation: start_delivery: node0 delivered at height 3")]
    fn start_delivery_rejects_a_block_above_another_anchor() {
        let parents = Some((START_DIGEST, Sha256Digest([9; 32])));
        ANCHOR.check_delivery(0, &delivered_from(3, 4), parents, "test");
    }

    #[test]
    #[should_panic(
        expected = "Invariant violation: start_delivery: node0 delivered height 3 with \
                               no block handed there"
    )]
    fn start_delivery_rejects_an_anchor_delivery_without_its_block() {
        ANCHOR.check_delivery(0, &delivered_from(3, 4), None, "test");
    }

    /// The bracket of an anchor start at height 2 that delivered and
    /// acknowledged height 3, whose durable processed height is
    /// `min_durable`, judging the anchor's durability when `anchored`.
    fn anchor_bracket(min_durable: Option<u64>, anchored: bool) -> RecoveryBracket {
        let delivered = [(Height::new(3), ())];
        RecoveryBracket::new(min_durable.map(Height::new), &delivered, 0, NZUsize!(4))
            .starting_at(ANCHOR.first())
            .anchored(anchored.then(|| ANCHOR.height()))
    }

    /// An anchored bracket passes a recovery above a durable anchor; a
    /// bracket that does not judge the anchor, as for a marshal that stopped
    /// before the cut, passes a recovery at the first height of its start
    /// with nothing durable.
    #[test]
    fn an_anchored_bracket_accepts_a_durable_anchor() {
        for durable in [2, 3] {
            anchor_bracket(Some(durable), true).check(0, Height::new(durable + 1), "test");
        }
        anchor_bracket(None, false).check(0, Height::new(3), "test");
    }

    /// An anchored bracket with no durable processed height fails, even for a
    /// recovery at the first height of its start.
    #[test]
    #[should_panic(
        expected = "Invariant violation: recovery_bracket: node0 durable processed \
                               height None is below its anchor at height 2"
    )]
    fn an_anchored_bracket_rejects_a_missing_durable_height() {
        anchor_bracket(None, true).check(0, Height::new(3), "test");
    }

    #[test]
    #[should_panic(
        expected = "Invariant violation: recovery_bracket: node0 durable processed \
                               height Some(1) is below its anchor at height 2"
    )]
    fn an_anchored_bracket_rejects_a_durable_height_below_the_anchor() {
        anchor_bracket(Some(1), true).check(0, Height::new(3), "test");
    }

    #[test]
    #[should_panic(expected = "Invariant violation: start_anchor_retained: node0")]
    fn start_anchor_retained_rejects_a_lost_anchor() {
        ANCHOR.check_retained(0, None, "test");
    }
}
