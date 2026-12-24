//! Per-leader vote pools and local leader finality.
//!
//! Each leader block has its own pool of authenticated votes. If a leader equivocates, a signer
//! can appear in several pools for one view. Pool membership is independent of the messages
//! selected for that view's V-QC.
//!
//! A pool of `n - f` votes finalizes its leader block locally. The node can assemble an L-QC
//! later to prove that result to other replicas.
//!
//! # Claims
//!
//! Observing a vote, V-QC, or L-QC reserves a place in each affected pool before verification.
//! A verified vote waits until all earlier claims on its pool have settled. This preserves
//! observation order even when verification finishes out of order.
//!
//! Each pool keeps the first verified vote from each signer. A later vote can supply the full
//! witness for the same body. The original choice remains part of the finality evidence.
//!
//! # Capacity
//!
//! Each pool's owner is the scheduled leader of its view. Pools live in three tiers:
//!
//! - Primary: `f + 1` slots, at most one unfinalized pool per owner.
//! - Best-effort: the remaining bounded space, for pools of other leader digests.
//! - Pinned: finalized and certificate-referenced pools, held outside the bounded tiers until
//!   their view retires, so ordering work cannot evict a live owner's pool.
//!
//! # Signing floor
//!
//! The highest admitted L-QC above the durable signing floor can raise it even after the node
//! leaves that view. A late L-QC still proves finality and retires the signing authority below
//! the new floor.

use super::{
    artifact::{Held, VoteKind},
    capability::{Capabilities, Capability, CryptoJob},
    job::{Admit, Generation, IdSequence, Issued, JobTable, SequenceId},
    util::OneOrMany,
    verification::Observation,
    view::LeaderHistory,
};
use crate::{
    Epochable, Viewable,
    multimmit::{
        algebra::{
            CertificateDerivations, DerivedVqc, FinalTips, PoolExtractor, ValidatedLqc,
            VerifiedVote, validate_lqc, vote_evidence,
        },
        config::Profile,
        scheme::{CertificateVotes, Error as SchemeError, Scheme},
        types::{
            Artifact, ArtifactId, CodecConfig, DigestedLeader, FinalityFact, FinalityId,
            LeaderBlock, Lqc, LqcProof, PoolSummary, Vote, VoteBody, Vqc,
        },
    },
    types::{Attributable, Height, Participant, Round, View},
};
use commonware_cryptography::{Digest, Hasher};
use core::{
    convert::Infallible,
    mem::{replace, take},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

/// Domain separator for the digest that commits to a pool's finality evidence.
const FINALITY_EVIDENCE_NAMESPACE: &[u8] = b"_COMMONWARE_CONSENSUS_MULTIMMIT_FINALITY_EVIDENCE";

/// The complete votes an L-QC aggregates, in participant order.
type VoteArtifacts<S, D> = Arc<[Held<VoteKind, S, D>]>;

/// Identifies the finality pool of one designated leader block.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct PoolKey<D: Digest> {
    round: Round,
    leader: D,
}

impl<D: Digest> PoolKey<D> {
    const fn new(round: Round, leader: D) -> Self {
        Self { round, leader }
    }

    const fn view(&self) -> View {
        self.round.view()
    }
}

/// A verified L-QC released in claim order. It may advance the signing floor.
pub(super) struct FinalityOutput<S: Scheme, D: Digest> {
    /// The certificate's earliest observation.
    pub(super) observation: Observation,
    /// The verified L-QC artifact.
    pub(super) certificate: Arc<Artifact<S, D>>,
    /// The exact proof's worker derivations, after its votes settle into the pool.
    pub(super) validated: Option<ValidatedLqc<S, D>>,
}

impl<S: Scheme, D: Digest> FinalityOutput<S, D> {
    fn lqc(
        observation: Observation,
        certificate: &Arc<Artifact<S, D>>,
        derivations: Option<CertificateDerivations<S, D>>,
    ) -> Self {
        let validated = match derivations {
            Some(CertificateDerivations::Lqc(validated)) => Some(validated),
            _ => None,
        };
        Self {
            observation,
            certificate: Arc::clone(certificate),
            validated,
        }
    }
}

/// The L-QCs one finality transition releases, in claim order.
type FinalityOutputs<S, D> = Vec<FinalityOutput<S, D>>;

/// One per-leader vote slot an artifact claims before cryptographic verification.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct VoteClaim<D: Digest> {
    pool: PoolKey<D>,
    signer: Participant,
}

/// Visits every vote slot `artifact` claims, in ascending signer order.
///
/// A certificate's tallied signers all vote for its designated leader, so `leader` can pass a
/// digest the caller already holds and skip re-encoding the leader block.
fn visit_vote_claims<H, S, D>(
    artifact: &Artifact<S, D>,
    leader: Option<D>,
    mut visit: impl FnMut(VoteClaim<D>),
) where
    H: Hasher<Digest = D>,
    S: Scheme,
    D: Digest,
{
    match artifact {
        Artifact::Vote(vote) => visit(VoteClaim {
            pool: PoolKey::new(vote.body().round(), vote.body().leader()),
            signer: vote.signer(),
        }),
        Artifact::Vqc(certificate) => {
            let round = certificate.leader().round();
            let designated = leader.unwrap_or_else(|| certificate.leader().digest::<H>());
            let mut tally = certificate.tally().signers().iter().peekable();
            let mut conflicting = certificate.conflicting_votes().iter().peekable();
            loop {
                let next_conflicting = conflicting.peek().map(|vote| vote.signer());
                match (tally.peek().copied(), next_conflicting) {
                    (Some(signer), other) if other.is_none_or(|other| signer < other) => {
                        tally.next();
                        visit(VoteClaim {
                            pool: PoolKey::new(round, designated),
                            signer,
                        });
                    }
                    (None, None) => break,
                    _ => {
                        let vote = conflicting
                            .next()
                            .expect("a peeked conflicting vote must be present");
                        visit(VoteClaim {
                            pool: PoolKey::new(round, vote.leader()),
                            signer: vote.signer(),
                        });
                    }
                }
            }
        }
        Artifact::Lqc(certificate) => {
            let round = certificate.leader().round();
            let designated = leader.unwrap_or_else(|| certificate.leader().digest::<H>());
            for signer in certificate.tally().signers().iter() {
                visit(VoteClaim {
                    pool: PoolKey::new(round, designated),
                    signer,
                });
            }
        }
        Artifact::TransactionBlock(_)
        | Artifact::DaVote(_)
        | Artifact::DaCertificate(_)
        | Artifact::LeaderBlock(_)
        | Artifact::NoVote(_)
        | Artifact::Nullify(_)
        | Artifact::Nullification(_) => {}
    }
}

/// Returns the finality pool of `leader`, reusing `cached` as its digest when the caller holds it.
fn pool_key<H, S, D>(leader: &LeaderBlock<S, D>, cached: Option<D>) -> PoolKey<D>
where
    H: Hasher<Digest = D>,
    S: Scheme,
    D: Digest,
{
    PoolKey::new(
        leader.round(),
        cached.unwrap_or_else(|| leader.digest::<H>()),
    )
}

/// Returns the finality pool of the leader `artifact` proposes or certifies.
///
/// `cached` is the leader digest when the caller already derived it.
fn leader_key<H, S, D>(artifact: &Artifact<S, D>, cached: Option<D>) -> Option<PoolKey<D>>
where
    H: Hasher<Digest = D>,
    S: Scheme,
    D: Digest,
{
    artifact
        .designated_leader()
        .map(|leader| pool_key::<H, S, D>(leader, cached))
}

/// A leader's local finality fact: a change to its direct pool's fact, or a verified L-QC with
/// the fact it proves.
pub(super) enum FinalityUpdate<S: Scheme, D: Digest> {
    /// The direct pool first reached a view quorum.
    Finalized(FinalityFact<D>),
    /// The final tips of an already finalized direct pool changed.
    Advanced(FinalityFact<D>),
    /// A verified L-QC proved this fact.
    Certified(FinalityFact<D>, LqcProof<S, D>),
}

impl<S: Scheme, D: Digest> FinalityUpdate<S, D> {
    /// Returns the finality fact of the update.
    const fn fact(&self) -> &FinalityFact<D> {
        match self {
            Self::Finalized(fact) | Self::Advanced(fact) | Self::Certified(fact, _) => fact,
        }
    }
}

/// Everything retained for one leader's finality pool.
///
/// The entry is removed once every part is empty. The direct pool and certified fact are boxed,
/// so pools that hold only unsettled votes stay small in the map.
struct PoolEntry<S: Scheme, D: Digest> {
    /// The pool of authenticated votes, once the leader block itself is known.
    direct: Option<Box<DirectPool<S, D>>>,
    /// The earliest verified L-QC fact for the leader.
    certified: Option<Box<CertifiedRecord<D>>>,
    /// Artifacts that reserved the pool before verification.
    claims: BTreeSet<ArtifactId<D>>,
    /// Authenticated votes and unverified vote claims not yet settled into the direct pool.
    pending: PendingPool<S, D>,
}

impl<S: Scheme, D: Digest> Default for PoolEntry<S, D> {
    fn default() -> Self {
        Self {
            direct: None,
            certified: None,
            claims: BTreeSet::new(),
            pending: PendingPool::default(),
        }
    }
}

impl<S: Scheme, D: Digest> PoolEntry<S, D> {
    /// Returns whether the pool knows its leader, directly or through an L-QC.
    const fn has_leader(&self) -> bool {
        self.direct.is_some() || self.certified.is_some()
    }

    fn is_empty(&self) -> bool {
        !self.has_leader() && self.claims.is_empty() && self.pending.is_empty()
    }
}

/// Finality state for one epoch.
pub(crate) struct FinalityState<S: Scheme, D: Digest> {
    /// The epoch's codec configuration.
    config: CodecConfig,
    /// The bounded pool tiers.
    capacity: FinalityPoolCapacity<D>,
    /// Every retained pool, by leader.
    pools: BTreeMap<PoolKey<D>, PoolEntry<S, D>>,
    /// Artifacts holding pool reservations, by identifier.
    claims: BTreeMap<ArtifactId<D>, FinalityClaim<S, D>>,
    /// Each owner's liveness-critical claims, in arrival order.
    claim_order: BTreeMap<Participant, BTreeSet<(Observation, ArtifactId<D>)>>,
    /// Finalized pools whose L-QC waits for an aggregation job, by the observation at which it
    /// became ready.
    pub(super) ready_lqcs: BTreeSet<(Observation, PoolKey<D>)>,
    /// Outstanding L-QC aggregation jobs.
    pub(super) lqc_aggregate_jobs: JobTable<LqcAggregateId, AggregateRecord<S, D>>,
    /// The L-QC aggregation identifier sequence.
    lqc_aggregate_ids: IdSequence<LqcAggregateId>,
    /// Work issued since the last take.
    capabilities: Capabilities<S, D>,
    /// Finality updates recorded since the last drain.
    updates: Vec<FinalityUpdate<S, D>>,
    /// The leaders of the pools whose finality fact changed since they were last taken. They may
    /// now report their history record.
    histories: Vec<LeaderHistory<D>>,
    /// The highest final block height a finality update reported, by chain index.
    finalized: Vec<Height>,
    /// Views at or below this one are retired. It is zero before any retirement, since no
    /// finality artifact has the genesis view.
    retired_through: View,
    /// The highest admitted L-QC not yet consumed by the durable signing floor.
    ///
    /// Finality evidence owns its proof because it can outlive its general ready-artifact cache
    /// entry. Equal-view arrivals retain the first proof.
    proof: Option<FinalityProof<S, D>>,
}

/// An admitted L-QC and the projections of its exact transcript.
pub(super) struct FinalityProof<S: Scheme, D: Digest> {
    /// The L-QC's view.
    view: View,
    /// The admitted L-QC.
    artifact: Arc<Artifact<S, D>>,
    /// The V-QC projection of the L-QC's transcript.
    pub(super) anchor: DerivedVqc<S, D>,
    /// The transcript's final tips, when the worker derived them.
    pub(super) tips: Option<FinalTips<D>>,
}

/// The verification verdict of one finality claim.
#[derive(Copy, Clone)]
enum ClaimVerdict {
    /// Verification has not completed.
    Pending,
    /// Verification rejected the artifact.
    Rejected,
    /// Verification accepted the artifact.
    Valid,
}

/// One pool a finality claim reserves.
#[derive(Copy, Clone)]
struct PoolReservation<D: Digest> {
    /// The scheduled leader of the pool's view.
    owner: Participant,
    /// The reserved pool.
    key: PoolKey<D>,
    /// Whether the reservation is liveness-critical.
    liveness: bool,
    /// Whether a capacity tier holds the pool for this claim.
    retained: bool,
}

/// A pool an artifact would reserve, and whether the reservation is liveness-critical.
#[derive(Copy, Clone)]
struct ReservationKey<D: Digest> {
    key: PoolKey<D>,
    liveness: bool,
}

/// Adds `key` to the pools an artifact reserves, merging a repeated pool's liveness.
fn push_reservation_key<D: Digest>(
    keys: &mut Option<OneOrMany<ReservationKey<D>>>,
    key: PoolKey<D>,
    liveness: bool,
) {
    let Some(keys) = keys else {
        *keys = Some(OneOrMany::One(ReservationKey { key, liveness }));
        return;
    };
    match keys
        .as_mut_slice()
        .iter_mut()
        .find(|existing| existing.key == key)
    {
        Some(existing) => existing.liveness |= liveness,
        None => keys.push(ReservationKey { key, liveness }),
    }
}

/// The pools one finality claim reserves. Almost every claim reserves exactly one.
struct PoolReservations<D: Digest>(OneOrMany<PoolReservation<D>>);

impl<D: Digest> PoolReservations<D> {
    fn as_slice(&self) -> &[PoolReservation<D>] {
        self.0.as_slice()
    }

    fn as_mut_slice(&mut self) -> &mut [PoolReservation<D>] {
        self.0.as_mut_slice()
    }

    fn owner(&self) -> Participant {
        self.as_slice()
            .iter()
            .next()
            .expect("a finality claim must reserve at least one pool")
            .owner
    }

    fn retains(&self, key: PoolKey<D>) -> bool {
        self.as_slice()
            .iter()
            .any(|reservation| reservation.key == key && reservation.retained)
    }

    fn ordered(&self) -> bool {
        self.as_slice()
            .iter()
            .any(|reservation| reservation.liveness)
    }

    fn retain(&mut self, key: PoolKey<D>) {
        if let Some(reservation) = self
            .as_mut_slice()
            .iter_mut()
            .find(|reservation| reservation.key == key)
        {
            reservation.retained = true;
        }
    }
}

/// An artifact holding finality pool reservations while it awaits or passes verification.
pub(super) struct FinalityClaim<S: Scheme, D: Digest> {
    /// The artifact's earliest observation.
    pub(super) observation: Observation,
    /// The claiming artifact.
    pub(super) artifact: Arc<Artifact<S, D>>,
    /// The pools the claim reserves.
    reservations: PoolReservations<D>,
    /// The verification verdict, once known.
    verdict: ClaimVerdict,
    /// Vote and tip derivations produced while verifying a certificate. Observing the claim
    /// reuses them and skips re-expanding and hashing its attested votes.
    derivations: Option<CertificateDerivations<S, D>>,
}

impl<S: Scheme, D: Digest> FinalityClaim<S, D> {
    const fn new(
        observation: Observation,
        artifact: Arc<Artifact<S, D>>,
        reservations: PoolReservations<D>,
    ) -> Self {
        Self {
            observation,
            artifact,
            reservations,
            verdict: ClaimVerdict::Pending,
            derivations: None,
        }
    }

    fn owner(&self) -> Participant {
        self.reservations.owner()
    }

    fn retains(&self, key: PoolKey<D>) -> bool {
        self.reservations.retains(key)
    }

    /// Returns the leader-block digest off-pool verification already derived for this claim.
    const fn derived_leader(&self) -> Option<D> {
        match self.derivations.as_ref() {
            Some(CertificateDerivations::Vqc { leader, .. }) => Some(*leader),
            Some(CertificateDerivations::Lqc(validated)) => Some(validated.leader),
            None => None,
        }
    }

    fn ordered(&self) -> bool {
        self.reservations.ordered()
    }
}

/// Where the capacity tiers placed a pool.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum PoolAdmission<D: Digest> {
    /// A capacity tier holds the pool.
    Admitted,
    /// The pool is already pinned.
    Pinned,
    /// No tier had room for the pool.
    Dropped,
    /// The pool took a primary slot by evicting this pool, and no tier had room to keep it.
    Replaced(PoolKey<D>),
}

/// The primary pool of one owner, with the observation that placed it and whether a
/// liveness-critical claim activated it.
#[derive(Copy, Clone)]
struct PrimaryPool<D: Digest> {
    key: PoolKey<D>,
    observation: Observation,
    active: bool,
}

/// Finality-pool ownership under the protocol's `<= f` fault model.
///
/// Unfinalized pools reserve `f + 1` slots for distinct scheduled leaders. Secondary digests use
/// only the remaining best-effort space. Finalized and certificate-referenced pools move outside
/// that bounded partition so ordering work cannot consume a live identity's slot.
pub(super) struct FinalityPoolCapacity<D: Digest> {
    primary_limit: usize,
    best_effort_limit: usize,
    primary_by_owner: BTreeMap<Participant, PrimaryPool<D>>,
    primary_by_key: BTreeMap<PoolKey<D>, Participant>,
    best_effort: BTreeSet<PoolKey<D>>,
    pinned: BTreeSet<PoolKey<D>>,
}

impl<D: Digest> FinalityPoolCapacity<D> {
    /// Splits `max_pools` into the primary, best-effort, and pinned tiers.
    pub(super) fn new(primary_limit: usize, max_pools: usize, pinned_reserve: usize) -> Self {
        let best_effort_limit = max_pools
            .checked_sub(primary_limit)
            .and_then(|remaining| remaining.checked_sub(pinned_reserve))
            .expect("profile validation must reserve the primary and pinned tiers");
        Self {
            primary_limit,
            best_effort_limit,
            primary_by_owner: BTreeMap::new(),
            primary_by_key: BTreeMap::new(),
            best_effort: BTreeSet::new(),
            pinned: BTreeSet::new(),
        }
    }

    /// Reserves a slot for `key` before its claim is verified.
    fn reserve_unverified(
        &mut self,
        owner: Participant,
        key: PoolKey<D>,
        observation: Observation,
        liveness: bool,
    ) -> PoolAdmission<D> {
        if self.pinned.contains(&key) || self.primary_by_key.contains_key(&key) {
            return PoolAdmission::Admitted;
        }

        if self.best_effort.contains(&key) {
            if liveness
                && !self.primary_by_owner.contains_key(&owner)
                && self.primary_by_owner.len() < self.primary_limit
            {
                self.best_effort.remove(&key);
                self.insert_primary(owner, key, observation, false);
            }
            return PoolAdmission::Admitted;
        }

        if !liveness || self.primary_by_owner.contains_key(&owner) {
            return self.admit_best_effort(key);
        }

        if self.primary_by_owner.len() < self.primary_limit {
            self.insert_primary(owner, key, observation, false);
            return PoolAdmission::Admitted;
        }

        self.admit_best_effort(key)
    }

    /// Places the unfinalized pool of a verified claim, evicting a primary pool when a
    /// liveness-critical claim needs its slot.
    fn activate_unfinalized(
        &mut self,
        owner: Participant,
        key: PoolKey<D>,
        observation: Observation,
        liveness: bool,
    ) -> PoolAdmission<D> {
        if self.pinned.contains(&key) {
            return PoolAdmission::Pinned;
        }
        if let Some(primary_owner) = self.primary_by_key.get(&key).copied() {
            if liveness {
                let primary = self
                    .primary_by_owner
                    .get_mut(&primary_owner)
                    .expect("the primary indexes must agree");
                primary.active = true;
            }
            return PoolAdmission::Admitted;
        }
        if !liveness {
            return self.reserve_unverified(owner, key, observation, false);
        }

        if let Some(existing) = self.primary_by_owner.get(&owner).copied() {
            if existing.key.view() >= key.view() {
                return self.reserve_unverified(owner, key, observation, false);
            }
            return self.replace_primary(owner, existing, owner, key, observation);
        }

        if self.primary_by_owner.len() < self.primary_limit {
            self.best_effort.remove(&key);
            self.insert_primary(owner, key, observation, true);
            return PoolAdmission::Admitted;
        }

        let (&evicted_owner, &evicted) = self
            .primary_by_owner
            .iter()
            .min_by_key(|(owner, primary)| {
                (
                    primary.active,
                    primary.key.view(),
                    primary.observation,
                    **owner,
                )
            })
            .expect("a full primary tier must contain a victim");
        if evicted.active && evicted.key.view() >= key.view() {
            return self.reserve_unverified(owner, key, observation, false);
        }
        self.replace_primary(evicted_owner, evicted, owner, key, observation)
    }

    /// Moves `key` outside the bounded partition.
    ///
    /// Quorum evidence remains pinned until its view leaves the retained diagnostic window.
    fn pin(&mut self, key: PoolKey<D>) {
        if self.pinned.contains(&key) {
            return;
        }
        self.release_unfinalized(key);
        self.pinned.insert(key);
    }

    fn retire_through(&mut self, floor: View) {
        let primary = self
            .primary_by_key
            .keys()
            .filter(|key| key.view() <= floor)
            .copied()
            .collect::<Vec<_>>();
        for key in primary {
            self.release_unfinalized(key);
        }
        self.best_effort.retain(|key| key.view() > floor);
        self.pinned.retain(|key| key.view() > floor);
    }

    fn release_unfinalized(&mut self, key: PoolKey<D>) {
        self.best_effort.remove(&key);
        let Some(owner) = self.primary_by_key.remove(&key) else {
            return;
        };
        self.primary_by_owner.remove(&owner);
    }

    fn admit_best_effort(&mut self, key: PoolKey<D>) -> PoolAdmission<D> {
        if self.best_effort.len() >= self.best_effort_limit {
            return PoolAdmission::Dropped;
        }
        self.best_effort.insert(key);
        PoolAdmission::Admitted
    }

    fn insert_primary(
        &mut self,
        owner: Participant,
        key: PoolKey<D>,
        observation: Observation,
        active: bool,
    ) {
        self.primary_by_owner.insert(
            owner,
            PrimaryPool {
                key,
                observation,
                active,
            },
        );
        self.primary_by_key.insert(key, owner);
    }

    /// Replaces `evicted_owner`'s primary pool with `owner`'s pool at `key`, demoting the evicted
    /// pool to best-effort space when it fits.
    fn replace_primary(
        &mut self,
        evicted_owner: Participant,
        evicted: PrimaryPool<D>,
        owner: Participant,
        key: PoolKey<D>,
        observation: Observation,
    ) -> PoolAdmission<D> {
        self.remove_primary(evicted_owner, evicted.key);
        self.best_effort.remove(&key);
        self.insert_primary(owner, key, observation, true);
        if matches!(self.admit_best_effort(evicted.key), PoolAdmission::Dropped) {
            return PoolAdmission::Replaced(evicted.key);
        }
        PoolAdmission::Admitted
    }

    fn remove_primary(&mut self, owner: Participant, key: PoolKey<D>) {
        let removed = self.primary_by_owner.remove(&owner);
        debug_assert!(removed.is_some_and(|primary| primary.key == key));
        self.primary_by_key.remove(&key);
    }

    fn retain_earlier_observation(&mut self, key: PoolKey<D>, observation: Observation) {
        if let Some(owner) = self.primary_by_key.get(&key) {
            let primary = self
                .primary_by_owner
                .get_mut(owner)
                .expect("the primary indexes must agree");
            primary.observation = primary.observation.min(observation);
        }
    }

    /// Checks that the tiers are within their limits, index each pool once, and hold a slot only
    /// for a pool that `used` accepts.
    #[cfg(any(test, feature = "mocks"))]
    fn assert_consistent(&self, used: impl Fn(&PoolKey<D>) -> bool) {
        assert!(
            self.primary_by_owner.len() <= self.primary_limit,
            "primary pools must fit their tier"
        );
        assert!(
            self.best_effort.len() <= self.best_effort_limit,
            "best-effort pools must fit their tier"
        );
        assert_eq!(
            self.primary_by_owner.len(),
            self.primary_by_key.len(),
            "the primary indexes must name the same pools"
        );
        for (owner, primary) in &self.primary_by_owner {
            assert_eq!(
                self.primary_by_key.get(&primary.key),
                Some(owner),
                "the primary indexes must agree on the owner of {:?}",
                primary.key
            );
        }
        for key in self.primary_by_key.keys().chain(&self.best_effort) {
            let tiers = usize::from(self.primary_by_key.contains_key(key))
                + usize::from(self.best_effort.contains(key))
                + usize::from(self.pinned.contains(key));
            assert_eq!(tiers, 1, "pool {key:?} must hold a slot in one tier");
            assert!(used(key), "pool {key:?} must not hold a slot nothing uses");
        }
    }
}

/// Identifies one L-QC aggregation request within a process generation.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct LqcAggregateId(u64);

impl LqcAggregateId {
    /// Returns the generation-local sequence.
    pub(crate) const fn get(self) -> u64 {
        self.0
    }
}

impl SequenceId for LqcAggregateId {
    fn at(sequence: u64) -> Self {
        Self(sequence)
    }
}

/// Immutable work for assembling one L-QC from a machine-selected vote set.
#[derive(Clone, Debug)]
pub(crate) struct LqcAggregateJob<S: Scheme, D: Digest> {
    issued: Issued<LqcAggregateId>,
    leader: LeaderBlock<S, D>,
    votes: VoteArtifacts<S, D>,
}

impl<S: Scheme, D: Digest> LqcAggregateJob<S, D> {
    /// Returns the job's identity and issuing generation.
    pub(crate) const fn issued(&self) -> Issued<LqcAggregateId> {
        self.issued
    }

    /// Returns the unsigned leader finalized by the selected votes.
    pub(crate) const fn leader(&self) -> &LeaderBlock<S, D> {
        &self.leader
    }

    /// Returns the selected complete votes in ascending participant order.
    pub(crate) fn votes(&self) -> impl ExactSizeIterator<Item = &Vote<S, D>> {
        self.votes.iter().map(Held::get)
    }

    /// Returns whether `certificate` aggregates exactly this job's leader and votes.
    fn matches<H: Hasher<Digest = D>>(&self, certificate: &Lqc<S, D>, config: CodecConfig) -> bool {
        if certificate.leader() != self.leader()
            || certificate.tally().signers().count() != config.view_quorum()
        {
            return false;
        }
        let votes = self.votes().collect::<Vec<_>>();
        let signers = votes.iter().map(|vote| vote.signer()).collect::<Vec<_>>();
        if certificate.tally().signers().iter().collect::<Vec<_>>() != signers {
            return false;
        }
        let Ok(expanded) = certificate.expand_votes(certificate.leader().digest::<H>(), config)
        else {
            return false;
        };
        expanded
            .iter()
            .zip(votes)
            .all(|((_, body), vote)| body == vote.body())
    }
}

/// Completion of one L-QC aggregation request.
#[derive(Clone, Debug)]
pub(crate) struct LqcAggregateCompletion<S: Scheme, D: Digest> {
    issued: Issued<LqcAggregateId>,
    certificate: Lqc<S, D>,
    validated: ValidatedLqc<S, D>,
}

impl<S: Scheme, D: Digest> LqcAggregateCompletion<S, D> {
    /// Validates the aggregated `certificate` against `job` in the aggregation worker and keeps
    /// its projections.
    pub(crate) fn prepare<H: Hasher<Digest = D>>(
        job: &LqcAggregateJob<S, D>,
        certificate: Lqc<S, D>,
        config: CodecConfig,
    ) -> Result<Self, SchemeError> {
        let leader = certificate.leader().digest::<H>();
        let designated = job
            .votes()
            .map(|vote| (vote.signer(), vote.body().clone()))
            .collect();
        let validated = validate_lqc::<H, S, D>(
            &certificate,
            config,
            CertificateVotes {
                leader,
                designated,
                conflicting: Vec::new(),
            },
        )
        .map_err(|_| SchemeError::Transcript)?;
        Ok(Self {
            issued: job.issued,
            certificate,
            validated,
        })
    }

    /// Returns the aggregated certificate.
    pub(crate) const fn certificate(&self) -> &Lqc<S, D> {
        &self.certificate
    }
}

/// One authenticated vote in a pool, with its complete artifact once a witness is held.
#[derive(Clone, Debug)]
struct VoteRecord<S: Scheme, D: Digest> {
    id: ArtifactId<D>,
    observation: Observation,
    body: VoteBody<D>,
    evidence: D,
    artifact: Option<Held<VoteKind, S, D>>,
}

/// One pending vote candidate and the artifacts that contribute it.
///
/// A raw vote and a certificate copy of the same vote body merge into one candidate so repeated
/// certificates stay bounded. Tracking each source separately lets releasing one artifact keep the
/// other when it is still retained.
#[derive(Clone, Debug)]
struct PendingCandidate<S: Scheme, D: Digest> {
    record: VoteRecord<S, D>,
    raw: Option<(ArtifactId<D>, Observation)>,
    certificate: Option<(ArtifactId<D>, Observation)>,
}

impl<S: Scheme, D: Digest> PendingCandidate<S, D> {
    const fn new(record: VoteRecord<S, D>) -> Self {
        let source = (record.id, record.observation);
        let (raw, certificate) = if record.artifact.is_some() {
            (Some(source), None)
        } else {
            (None, Some(source))
        };
        Self {
            record,
            raw,
            certificate,
        }
    }

    fn earliest(&self) -> Option<(ArtifactId<D>, Observation)> {
        [self.raw, self.certificate]
            .into_iter()
            .flatten()
            .min_by_key(|&(id, observation)| (observation, id))
    }
}

/// Unverified vote claims and authenticated votes not yet settled into a pool, in arrival
/// order.
///
/// Certificates repeat votes without end, so a pool keeps one record of each vote: its earliest
/// observation, with the signer's own artifact once a copy brings it. Two different votes prove the
/// signer faulty, so a third is not kept.
pub(super) struct PendingPool<S: Scheme, D: Digest> {
    claims: BTreeMap<Participant, BTreeMap<ArtifactId<D>, Observation>>,
    claim_order: BTreeSet<(Observation, Participant, ArtifactId<D>)>,
    candidates: BTreeMap<Participant, Vec<PendingCandidate<S, D>>>,
    candidate_order: BTreeSet<(Observation, Participant, ArtifactId<D>)>,
}

impl<S: Scheme, D: Digest> Default for PendingPool<S, D> {
    fn default() -> Self {
        Self {
            claims: BTreeMap::new(),
            claim_order: BTreeSet::new(),
            candidates: BTreeMap::new(),
            candidate_order: BTreeSet::new(),
        }
    }
}

impl<S: Scheme, D: Digest> PendingPool<S, D> {
    fn claim(&mut self, signer: Participant, id: ArtifactId<D>, observation: Observation) {
        let claims = self.claims.entry(signer).or_default();
        if let Some(previous) = claims.insert(id, observation) {
            self.claim_order.remove(&(previous, signer, id));
        }
        self.claim_order.insert((observation, signer, id));
    }

    fn remove_claim(&mut self, signer: Participant, id: ArtifactId<D>) {
        let Some(claims) = self.claims.get_mut(&signer) else {
            return;
        };
        if let Some(observation) = claims.remove(&id) {
            self.claim_order.remove(&(observation, signer, id));
        }
        if claims.is_empty() {
            self.claims.remove(&signer);
        }
    }

    fn insert_candidate(&mut self, signer: Participant, candidate: VoteRecord<S, D>) {
        let held = self.candidates.entry(signer).or_default();
        if let Some(same) = held
            .iter_mut()
            .find(|held| held.record.body == candidate.body)
        {
            if let Some(artifact) = candidate.artifact {
                if same
                    .raw
                    .is_none_or(|(_, observation)| candidate.observation < observation)
                {
                    same.record.artifact = Some(artifact);
                    same.raw = Some((candidate.id, candidate.observation));
                }
            } else if same
                .certificate
                .is_none_or(|(_, observation)| candidate.observation < observation)
            {
                same.certificate = Some((candidate.id, candidate.observation));
            }
            if let Some((id, observation)) = same.earliest()
                && (observation, id) != (same.record.observation, same.record.id)
            {
                self.candidate_order
                    .remove(&(same.record.observation, signer, same.record.id));
                same.record.observation = observation;
                same.record.id = id;
                self.candidate_order
                    .insert((same.record.observation, signer, same.record.id));
            }
            return;
        }
        if held.len() == 2 {
            return;
        }
        self.candidate_order
            .insert((candidate.observation, signer, candidate.id));
        held.push(PendingCandidate::new(candidate));
    }

    fn release_candidate(&mut self, signer: Participant, id: ArtifactId<D>) {
        let Some(held) = self.candidates.get_mut(&signer) else {
            return;
        };
        let Some(index) = held.iter().position(|candidate| {
            candidate.raw.is_some_and(|(raw, _)| raw == id)
                || candidate
                    .certificate
                    .is_some_and(|(certificate, _)| certificate == id)
        }) else {
            return;
        };
        let candidate = &mut held[index];
        if candidate.raw.is_some_and(|(raw, _)| raw == id) {
            candidate.raw = None;
            candidate.record.artifact = None;
        }
        if candidate
            .certificate
            .is_some_and(|(certificate, _)| certificate == id)
        {
            candidate.certificate = None;
        }
        match candidate.earliest() {
            Some((next_id, next_observation)) => {
                if (next_observation, next_id)
                    != (candidate.record.observation, candidate.record.id)
                {
                    self.candidate_order.remove(&(
                        candidate.record.observation,
                        signer,
                        candidate.record.id,
                    ));
                    candidate.record.observation = next_observation;
                    candidate.record.id = next_id;
                    self.candidate_order.insert((
                        candidate.record.observation,
                        signer,
                        candidate.record.id,
                    ));
                }
            }
            None => {
                let candidate = held.swap_remove(index);
                self.candidate_order.remove(&(
                    candidate.record.observation,
                    signer,
                    candidate.record.id,
                ));
                if held.is_empty() {
                    self.candidates.remove(&signer);
                }
            }
        }
    }

    fn take_candidate(
        &mut self,
        signer: Participant,
        id: ArtifactId<D>,
    ) -> Option<VoteRecord<S, D>> {
        let held = self.candidates.get_mut(&signer)?;
        let index = held
            .iter()
            .position(|candidate| candidate.record.id == id)?;
        let candidate = held.swap_remove(index);
        if held.is_empty() {
            self.candidates.remove(&signer);
        }
        self.candidate_order
            .remove(&(candidate.record.observation, signer, id));
        Some(candidate.record)
    }

    fn clear_signer(&mut self, signer: Participant) {
        for candidate in self.candidates.remove(&signer).unwrap_or_default() {
            self.candidate_order.remove(&(
                candidate.record.observation,
                signer,
                candidate.record.id,
            ));
        }
        if let Some(claims) = self.claims.remove(&signer) {
            for (claim_id, observation) in claims {
                self.claim_order.remove(&(observation, signer, claim_id));
            }
        }
    }

    fn is_empty(&self) -> bool {
        self.claims.is_empty() && self.candidates.is_empty()
    }
}

/// Where a direct pool is in its lifecycle.
#[derive(Clone, Debug)]
enum PoolPhase<D: Digest> {
    /// The pool holds fewer than a view quorum of votes.
    ///
    /// `certified` records whether an L-QC for the leader was already observed, and whether its
    /// votes all carried the same body.
    Collecting { certified: Option<bool> },
    /// The pool holds a view quorum of votes, so the leader is final.
    Finalized {
        /// The leader's final tips.
        tips: FinalTips<D>,
        /// Commits to every vote the pool holds.
        evidence: D,
        /// Progress toward the L-QC the pool owes other replicas.
        lqc: LqcProgress,
    },
}

/// Progress toward the L-QC a finalized direct pool owes other replicas.
#[derive(Copy, Clone, Debug)]
enum LqcProgress {
    /// The pool holds fewer than a view quorum of raw votes.
    ///
    /// A vote learned only from a certificate counts toward finality, but nobody can aggregate
    /// it again.
    Awaiting,
    /// The pool holds a view quorum of raw votes and waits for an aggregation job.
    /// `upgrade` marks the one-shot uniform superseding job after an earlier non-uniform L-QC.
    Ready {
        observation: Observation,
        upgrade: bool,
    },
    /// An aggregation job is outstanding. `uniform` records whether every vote in that job
    /// carries the same body.
    Pending { id: LqcAggregateId, uniform: bool },
    /// An L-QC for the leader is held, locally assembled or observed.
    ///
    /// When `uniform` is false, a single superseding aggregation is allowed once a view quorum of
    /// raw votes sharing one identical body is held.
    Complete { uniform: bool },
}

/// How a direct pool took one vote.
enum Inserted {
    /// The extractor rejected the vote.
    Rejected,
    /// The pool holds the vote and still lacks a view quorum.
    Collecting,
    /// The pool holds the vote and a view quorum.
    Quorum,
}

/// The first authenticated vote of each participant for one leader block.
struct DirectPool<S: Scheme, D: Digest> {
    /// The leader block the votes answer.
    leader: LeaderBlock<S, D>,
    /// The earliest observation of the leader block.
    leader_observation: Observation,
    /// Each participant's first vote, indexed by participant.
    votes: Vec<Option<VoteRecord<S, D>>>,
    /// Derives the final tips from the held votes.
    extractor: PoolExtractor<D>,
    /// The pool's lifecycle phase.
    phase: PoolPhase<D>,
}

impl<S: Scheme, D: Digest> DirectPool<S, D> {
    fn new<H: Hasher<Digest = D>>(
        leader: LeaderBlock<S, D>,
        observation: Observation,
        config: CodecConfig,
    ) -> Result<Self, FinalityError> {
        let extractor =
            PoolExtractor::new::<H, S>(&leader, config).map_err(|_| FinalityError::Invariant)?;
        Ok(Self {
            leader,
            leader_observation: observation,
            votes: vec![None; config.participants()],
            extractor,
            phase: PoolPhase::Collecting { certified: None },
        })
    }

    /// Inserts the first vote of `signer`. The pool must hold no vote from `signer` yet.
    fn insert<H: Hasher<Digest = D>>(
        &mut self,
        signer: Participant,
        vote: VoteRecord<S, D>,
        config: CodecConfig,
    ) -> Inserted {
        if self
            .extractor
            .insert::<H, S>(&self.leader, signer, &vote.body)
            .is_err()
        {
            return Inserted::Rejected;
        }
        self.votes[usize::from(signer)] = Some(vote);
        if self.extractor.len() >= config.view_quorum() {
            Inserted::Quorum
        } else {
            Inserted::Collecting
        }
    }

    /// Records the final tips and evidence of a pool holding a view quorum.
    ///
    /// Returns the update to report when the tips changed.
    fn finalize<H: Hasher<Digest = D>>(
        &mut self,
        leader: D,
        config: CodecConfig,
    ) -> Result<Option<FinalityUpdate<S, D>>, FinalityError> {
        let tips = self
            .extractor
            .final_tips()
            .map_err(|_| FinalityError::Invariant)?;
        let evidence = self.evidence::<H>();
        let first = match &mut self.phase {
            PoolPhase::Finalized {
                tips: current,
                evidence: held,
                ..
            } => {
                *held = evidence;
                if *current == tips {
                    return Ok(None);
                }
                *current = tips;
                false
            }
            PoolPhase::Collecting { certified } => {
                let lqc = certified.map_or(LqcProgress::Awaiting, |uniform| {
                    LqcProgress::Complete { uniform }
                });
                self.phase = PoolPhase::Finalized {
                    tips,
                    evidence,
                    lqc,
                };
                true
            }
        };
        let fact = self
            .finality_fact(leader, config)?
            .expect("the pool must be finalized above");
        Ok(Some(if first {
            FinalityUpdate::Finalized(fact)
        } else {
            FinalityUpdate::Advanced(fact)
        }))
    }

    /// Groups held raw votes by identical body, largest class first, breaking ties by lowest
    /// participant index.
    fn raw_body_classes(&self) -> Vec<(&VoteBody<D>, Vec<usize>)> {
        let mut classes: Vec<(&VoteBody<D>, Vec<usize>)> = Vec::new();
        for (index, vote) in self.votes.iter().enumerate() {
            let Some(vote) = vote.as_ref().filter(|vote| vote.artifact.is_some()) else {
                continue;
            };
            if let Some((_, members)) = classes.iter_mut().find(|(body, _)| *body == &vote.body) {
                members.push(index);
            } else {
                classes.push((&vote.body, vec![index]));
            }
        }
        classes.sort_by_key(|(_, members)| core::cmp::Reverse(members.len()));
        classes
    }

    /// Readies the L-QC once the pool holds a view quorum of raw votes, or readies a one-shot
    /// uniform superseding L-QC if an earlier non-uniform certificate is now outperformed by a
    /// uniform view quorum of raw votes.
    ///
    /// Returns the observation at which the L-QC became ready to aggregate.
    fn stage_lqc(&mut self, view_quorum: usize) -> Option<Observation> {
        let (observation, upgrade) = match &self.phase {
            PoolPhase::Finalized {
                lqc: LqcProgress::Awaiting,
                ..
            } => {
                let mut held = 0;
                let mut observation = self.leader_observation;
                for vote in self.votes.iter().flatten() {
                    if vote.artifact.is_some() {
                        held += 1;
                        observation = observation.max(vote.observation);
                    }
                }
                if held < view_quorum {
                    return None;
                }
                (observation, false)
            }
            PoolPhase::Finalized {
                lqc: LqcProgress::Complete { uniform: false },
                ..
            } => {
                let classes = self.raw_body_classes();
                let (_, members) = classes.first()?;
                if members.len() < view_quorum {
                    return None;
                }
                let observation = members.iter().take(view_quorum).fold(
                    self.leader_observation,
                    |latest, &index| {
                        latest.max(
                            self.votes[index]
                                .as_ref()
                                .expect("selected raw vote must exist")
                                .observation,
                        )
                    },
                );
                (observation, true)
            }
            _ => return None,
        };
        if let PoolPhase::Finalized { lqc, .. } = &mut self.phase {
            *lqc = LqcProgress::Ready {
                observation,
                upgrade,
            };
        }
        Some(observation)
    }

    /// Returns the `view_quorum` raw votes the pool's L-QC aggregates, in participant order, and
    /// whether every selected vote shares one identical body.
    ///
    /// Votes are drawn from the largest identical-body classes first so a prompt deviating voter
    /// cannot strip extension finality or settledness from the portable L-QC when a uniform honest
    /// quorum is held.
    fn lqc_votes(&self, view_quorum: usize) -> (VoteArtifacts<S, D>, bool) {
        let classes = self.raw_body_classes();
        let uniform = classes
            .first()
            .is_some_and(|(_, members)| members.len() >= view_quorum);
        let mut chosen: Vec<usize> = classes
            .into_iter()
            .flat_map(|(_, members)| members)
            .take(view_quorum)
            .collect();
        chosen.sort_unstable();
        let votes = chosen
            .into_iter()
            .map(|index| {
                self.votes[index]
                    .as_ref()
                    .and_then(|vote| vote.artifact.clone())
                    .expect("selected raw vote must hold its signed artifact")
            })
            .collect();
        (votes, uniform)
    }

    /// Marks an L-QC for the leader as held, returning the progress it replaces.
    ///
    /// A non-uniform observed certificate neither downgrades a held uniform L-QC nor cancels an
    /// in-flight uniform superseding job.
    const fn complete_lqc(&mut self, uniform: bool) -> Option<LqcProgress> {
        match &mut self.phase {
            PoolPhase::Collecting { certified } => {
                *certified = Some(match *certified {
                    Some(previous) => previous || uniform,
                    None => uniform,
                });
                None
            }
            PoolPhase::Finalized { lqc, .. } => match *lqc {
                LqcProgress::Complete { uniform: true } => None,
                LqcProgress::Pending { uniform: true, .. } if !uniform => None,
                _ => Some(replace(lqc, LqcProgress::Complete { uniform })),
            },
        }
    }

    /// Returns the outstanding aggregation progress, if the pool is finalized.
    const fn lqc(&self) -> Option<&LqcProgress> {
        match &self.phase {
            PoolPhase::Collecting { .. } => None,
            PoolPhase::Finalized { lqc, .. } => Some(lqc),
        }
    }

    const fn lqc_mut(&mut self) -> Option<&mut LqcProgress> {
        match &mut self.phase {
            PoolPhase::Collecting { .. } => None,
            PoolPhase::Finalized { lqc, .. } => Some(lqc),
        }
    }

    const fn finalized(&self) -> bool {
        matches!(self.phase, PoolPhase::Finalized { .. })
    }

    /// Returns whether the pool holds finality evidence: a view quorum or an observed L-QC.
    const fn holds_evidence(&self) -> bool {
        !matches!(self.phase, PoolPhase::Collecting { certified: None })
    }

    /// Commits to the evidence of every vote the pool holds, in participant order.
    fn evidence<H: Hasher<Digest = D>>(&self) -> D {
        let mut transcript = Vec::with_capacity(self.extractor.len() + 1);
        transcript.push(FINALITY_EVIDENCE_NAMESPACE);
        transcript.extend(
            self.votes
                .iter()
                .flatten()
                .map(|vote| vote.evidence.as_ref()),
        );
        H::hash(&transcript)
    }

    /// Returns the direct finality fact of a finalized pool.
    fn finality_fact(
        &self,
        leader_digest: D,
        config: CodecConfig,
    ) -> Result<Option<FinalityFact<D>>, FinalityError> {
        let PoolPhase::Finalized { tips, evidence, .. } = &self.phase else {
            return Ok(None);
        };
        tips.fact(
            FinalityId::Direct(*evidence),
            DigestedLeader::with_digest(&self.leader, leader_digest),
            self.extractor.len(),
            config,
        )
        .map(Some)
        .map_err(|_| FinalityError::Invariant)
    }
}

/// An outstanding L-QC aggregation job and the pool it serves.
#[derive(Clone, Debug)]
pub(super) struct AggregateRecord<S: Scheme, D: Digest> {
    key: PoolKey<D>,
    observation: Observation,
    uniform: bool,
    upgrade: bool,
    job: LqcAggregateJob<S, D>,
}

/// The finality fact of the earliest verified L-QC for a leader.
struct CertifiedRecord<D: Digest> {
    observation: Observation,
    fact: FinalityFact<D>,
}

/// A locally prepared L-QC awaiting canonical self-admission.
pub(crate) struct PreparedLqc<S: Scheme, D: Digest> {
    /// The aggregation job that produced the L-QC.
    pub(crate) issued: Issued<LqcAggregateId>,
    /// The L-QC artifact.
    pub(crate) artifact: Arc<Artifact<S, D>>,
    /// The artifact's identifier.
    pub(crate) artifact_id: ArtifactId<D>,
    /// The artifact's encoded length in bytes.
    pub(crate) encoded_len: usize,
    /// The observation at which the pool's L-QC became ready to aggregate.
    pub(crate) observation: Observation,
    /// The worker's validation, taken when the certificate is admitted.
    pub(crate) validated: Option<ValidatedLqc<S, D>>,
}

/// A finality operation that cannot proceed.
#[derive(Copy, Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum FinalityError {
    /// The L-QC aggregation identifier space is exhausted.
    #[error("finality aggregation identifiers exhausted")]
    IdentifierExhausted,
    /// An aggregation completion does not match the job it names.
    #[error("finality completion does not match its job")]
    CompletionMismatch,
    /// Finality indexes disagree, or a validated input failed to re-derive.
    #[error("finality state invariant violated")]
    Invariant,
}

impl<S: Scheme, D: Digest> FinalityState<S, D> {
    /// Creates the finality state for the profile's epoch.
    pub(crate) fn new(profile: &Profile<D>) -> Self {
        let config = profile.codec();
        Self {
            config,
            capacity: FinalityPoolCapacity::new(
                config.safe_rank(),
                profile.resources().max_finality_pools(),
                profile.pinned_finality_pools(),
            ),
            pools: BTreeMap::new(),
            claims: BTreeMap::new(),
            claim_order: BTreeMap::new(),
            ready_lqcs: BTreeSet::new(),
            lqc_aggregate_jobs: JobTable::new(),
            lqc_aggregate_ids: IdSequence::new(),
            capabilities: Vec::new(),
            updates: Vec::new(),
            histories: Vec::new(),
            finalized: Vec::new(),
            retired_through: View::zero(),
            proof: None,
        }
    }

    /// Retains an admitted L-QC as the finality proof when it is above the one already held.
    ///
    /// Returns whether the retained proof changed.
    pub(crate) fn retain_proof<H: Hasher<Digest = D>>(
        &mut self,
        artifact: &Arc<Artifact<S, D>>,
        validated: Option<ValidatedLqc<S, D>>,
    ) -> Result<bool, FinalityError> {
        let Artifact::Lqc(certificate) = artifact.as_ref() else {
            return Err(FinalityError::Invariant);
        };
        if self
            .proof
            .as_ref()
            .is_some_and(|proof| proof.view >= certificate.view())
        {
            return Ok(false);
        }
        let (anchor, tips) = match validated {
            Some(validated) => (validated.derived, Some(validated.tips)),
            None => (
                DerivedVqc::from_lqc::<H>(certificate, self.config)
                    .map_err(|_| FinalityError::Invariant)?,
                None,
            ),
        };
        self.proof = Some(FinalityProof {
            view: certificate.view(),
            artifact: Arc::clone(artifact),
            anchor,
            tips,
        });
        Ok(true)
    }

    /// Returns the highest admitted L-QC above the durable signing floor, whether or not it
    /// covers the current view.
    pub(crate) fn signing_floor_candidate(&self, floor: View) -> Option<Arc<Artifact<S, D>>> {
        self.proof
            .as_ref()
            .and_then(|proof| (proof.view > floor).then(|| Arc::clone(&proof.artifact)))
    }

    /// Returns the retained proof when it is exactly `artifact`.
    ///
    /// A different L-QC for the same view or leader can have different final tips, so the match
    /// is by identity.
    pub(super) fn finality_proof(
        &self,
        artifact: &Arc<Artifact<S, D>>,
    ) -> Option<&FinalityProof<S, D>> {
        self.proof
            .as_ref()
            .filter(|proof| Arc::ptr_eq(&proof.artifact, artifact))
    }

    /// Returns whether the retained finality proof depends on the derived V-QC `id`.
    pub(crate) fn pins_vqc(&self, id: ArtifactId<D>) -> bool {
        self.proof
            .as_ref()
            .is_some_and(|proof| proof.anchor.artifact_id == id)
    }

    /// Drops the retained proof once the signing floor reaches its view.
    pub(crate) fn retire_proofs_through(&mut self, floor: View) {
        if self.proof.as_ref().is_some_and(|proof| proof.view <= floor) {
            self.proof = None;
        }
    }

    /// Reserves the pools `artifact` votes in before its verification completes.
    ///
    /// A repeated claim on the same artifact keeps the earlier observation.
    pub(crate) fn claim_finality<H: Hasher<Digest = D>>(
        &mut self,
        id: ArtifactId<D>,
        observation: Observation,
        artifact: Arc<Artifact<S, D>>,
        profile: &Profile<H::Digest>,
    ) -> Result<(), FinalityError> {
        if self.is_retired(&artifact) {
            return Ok(());
        }

        // Artifact identity is content-addressed, so a duplicate claim reconciles the exact
        // object to the minimum observation. Overwriting the pending claim would strand its
        // owner-order entry.
        if let Some(existing) = self.claims.get(&id) {
            if observation < existing.observation {
                self.reobserve_finality_claim::<H>(id, observation)?;
            }
            return Ok(());
        }
        let Some(keys) = self.reservation_keys::<H>(&artifact) else {
            return Ok(());
        };
        let reservations =
            PoolReservations(keys.try_map(|key| self.reserve_pool(profile, key, observation))?);

        let claim = FinalityClaim::new(observation, Arc::clone(&artifact), reservations);
        let owner = claim.owner();
        debug_assert!(
            claim
                .reservations
                .as_slice()
                .iter()
                .all(|reservation| reservation.owner == owner),
            "one artifact must not span views"
        );
        if claim.ordered() {
            self.claim_order
                .entry(owner)
                .or_default()
                .insert((observation, id));
        }
        self.register_finality_claims::<H>(id, observation, &artifact, &claim, None);
        self.claims.insert(id, claim);
        Ok(())
    }

    fn reserve_pool(
        &mut self,
        profile: &Profile<D>,
        reservation: ReservationKey<D>,
        observation: Observation,
    ) -> Result<PoolReservation<D>, FinalityError> {
        let owner = profile.protocol().leader(reservation.key.view());
        let admission = self.capacity.reserve_unverified(
            owner,
            reservation.key,
            observation,
            reservation.liveness,
        );
        Ok(PoolReservation {
            owner,
            key: reservation.key,
            liveness: reservation.liveness,
            retained: !matches!(admission, PoolAdmission::Dropped),
        })
    }

    /// Emits and removes a parked, already-verified L-QC evicted from the future cache.
    ///
    /// Returns `None` if `id` is still pending, already drained, or not an L-QC.
    pub(super) fn evict_verified_lqc<H: Hasher<Digest = D>>(
        &mut self,
        id: ArtifactId<D>,
    ) -> Result<Option<FinalityOutputs<S, D>>, FinalityError> {
        let is_valid_lqc = self.claims.get(&id).is_some_and(|claim| {
            matches!(claim.verdict, ClaimVerdict::Valid)
                && matches!(claim.artifact.as_ref(), Artifact::Lqc(_))
        });
        if !is_valid_lqc {
            return Ok(None);
        }
        let claim = self.claims.remove(&id).expect("checked valid L-QC claim");
        let owner = claim.owner();
        let observation = claim.observation;
        self.remove_claim_order(owner, observation, id);
        self.reject_finality::<H>(id, &claim.artifact)?;
        Ok(Some(vec![self.emit_retired_lqc::<H>(
            id,
            observation,
            &claim.artifact,
            claim.derivations,
        )]))
    }

    /// Resolves a claim whose artifact failed verification, releasing its reservations.
    pub(super) fn reject_finality_claim<H: Hasher<Digest = D>>(
        &mut self,
        id: ArtifactId<D>,
        observation: Observation,
        artifact: &Arc<Artifact<S, D>>,
        profile: &Profile<H::Digest>,
    ) -> Result<FinalityOutputs<S, D>, FinalityError> {
        self.resolve_finality_claim::<H>(
            id,
            observation,
            artifact,
            ClaimVerdict::Rejected,
            profile,
            None,
        )
    }

    /// Resolves a claim whose artifact passed verification, settling its votes into their pools
    /// and releasing the L-QCs now due in claim order.
    pub(super) fn validate_finality_claim<H: Hasher<Digest = D>>(
        &mut self,
        id: ArtifactId<D>,
        observation: Observation,
        artifact: &Arc<Artifact<S, D>>,
        profile: &Profile<H::Digest>,
        derivations: Option<CertificateDerivations<S, D>>,
    ) -> Result<FinalityOutputs<S, D>, FinalityError> {
        if matches!(artifact.as_ref(), Artifact::Lqc(_)) && self.is_retired(artifact) {
            return Ok(vec![self.emit_retired_lqc::<H>(
                id,
                observation,
                artifact,
                derivations,
            )]);
        }
        self.resolve_finality_claim::<H>(
            id,
            observation,
            artifact,
            ClaimVerdict::Valid,
            profile,
            derivations,
        )
    }

    /// Records the placement update and output for a verified L-QC whose view has already retired.
    ///
    /// Diagnostic retention discards pools and claims through `retired_through`, but a verified
    /// L-QC remains portable consensus evidence and must still reach the durable signing-floor
    /// transition and advance placement.
    fn emit_retired_lqc<H: Hasher<Digest = D>>(
        &mut self,
        id: ArtifactId<D>,
        observation: Observation,
        artifact: &Arc<Artifact<S, D>>,
        derivations: Option<CertificateDerivations<S, D>>,
    ) -> FinalityOutput<S, D> {
        let fact = self.lqc_fact::<H>(id, artifact, derivations.as_ref());
        if let Some((fact, proof)) = fact.zip(LqcProof::new(id.certificate(), Arc::clone(artifact)))
        {
            self.updates.push(FinalityUpdate::Certified(fact, proof));
        }
        FinalityOutput::lqc(observation, artifact, derivations)
    }

    /// Returns the finality fact of a verified L-QC, reusing its validation's derivations.
    ///
    /// Without derivations, as during recovery, the fact is derived from the certificate's votes.
    fn lqc_fact<H: Hasher<Digest = D>>(
        &self,
        id: ArtifactId<D>,
        artifact: &Artifact<S, D>,
        derivations: Option<&CertificateDerivations<S, D>>,
    ) -> Option<FinalityFact<D>> {
        let Artifact::Lqc(certificate) = artifact else {
            return None;
        };
        let block = certificate.leader();
        if let Some(CertificateDerivations::Lqc(validated)) = derivations {
            let leader = DigestedLeader::with_digest(block, validated.leader);
            return validated
                .tips
                .fact(
                    FinalityId::Lqc(id.certificate()),
                    leader,
                    validated.votes.len(),
                    self.config,
                )
                .ok();
        }
        let digest = block.digest::<H>();
        let expanded = certificate.expand_votes(digest, self.config).ok()?;
        let tips = FinalTips::from_pool::<H, S, _>(
            block,
            expanded.iter().map(|(signer, body)| (*signer, body)),
            self.config,
        )
        .ok()?;
        let leader = DigestedLeader::with_digest(block, digest);
        tips.fact(
            FinalityId::Lqc(id.certificate()),
            leader,
            expanded.len(),
            self.config,
        )
        .ok()
    }

    fn resolve_finality_claim<H: Hasher<Digest = D>>(
        &mut self,
        id: ArtifactId<D>,
        observation: Observation,
        artifact: &Arc<Artifact<S, D>>,
        verdict: ClaimVerdict,
        profile: &Profile<H::Digest>,
        derivations: Option<CertificateDerivations<S, D>>,
    ) -> Result<FinalityOutputs<S, D>, FinalityError> {
        let Some(claim) = self.claims.get(&id) else {
            // A discarded artifact may already have drained its claim as valid. The rejection that
            // accompanies its removal must still release every registered claim it holds, or the
            // dropped artifact pins finality capacity forever.
            if matches!(verdict, ClaimVerdict::Rejected) {
                self.reject_finality::<H>(id, artifact.as_ref())?;
            }
            return Ok(Vec::new());
        };

        // The identifier hashes the exact encoding, so the retained claim holds this artifact.
        // Comparing the values would force both copies' lazy signature decodes on every verdict.
        debug_assert!(
            artifact.as_ref() == claim.artifact.as_ref(),
            "two artifacts must not share one identifier"
        );

        // Validation is content-addressed, so duplicate completions share one verdict while the
        // claim retains its earliest observation for deterministic arrival ordering.
        if observation < claim.observation {
            self.reobserve_finality_claim::<H>(id, observation)?;
        }
        let claim = self
            .claims
            .get_mut(&id)
            .expect("the reconciled finality claim must remain retained");
        claim.verdict = verdict;
        if derivations.is_some() {
            claim.derivations = derivations;
        }
        if !claim.ordered() {
            let claim = self
                .claims
                .remove(&id)
                .expect("the resolved finality claim must remain retained");
            let mut outputs = Vec::new();
            self.apply_finality_claim::<H>(id, claim, profile, &mut outputs)?;
            return Ok(outputs);
        }
        let owner = claim.owner();
        self.drain_finality_claims::<H>(owner, profile)
    }

    fn reobserve_finality_claim<H: Hasher<Digest = D>>(
        &mut self,
        id: ArtifactId<D>,
        observation: Observation,
    ) -> Result<(), FinalityError> {
        let claim = self
            .claims
            .get(&id)
            .expect("the finality claim must exist, as checked above");
        let previous = claim.observation;
        let owner = claim.owner();
        let ordered = claim.ordered();
        if ordered {
            let Some(order) = self.claim_order.get(&owner) else {
                return Err(FinalityError::Invariant);
            };
            if !order.contains(&(previous, id)) || order.contains(&(observation, id)) {
                return Err(FinalityError::Invariant);
            }
        }

        let Self {
            capacity,
            pools,
            claims,
            claim_order,
            ..
        } = self;
        let claim = claims
            .get_mut(&id)
            .expect("the finality claim must remain retained");
        if ordered {
            let order = claim_order
                .get_mut(&owner)
                .expect("the owner order must exist, as checked above");
            order.remove(&(previous, id));
            order.insert((observation, id));
        }
        claim.observation = observation;
        for reservation in claim
            .reservations
            .as_slice()
            .iter()
            .filter(|reservation| reservation.retained)
        {
            capacity.retain_earlier_observation(reservation.key, observation);
        }
        visit_vote_claims::<H, S, D>(&claim.artifact, claim.derived_leader(), |vote| {
            if claim.retains(vote.pool) {
                pools
                    .entry(vote.pool)
                    .or_default()
                    .pending
                    .claim(vote.signer, id, observation);
            }
        });
        Ok(())
    }

    fn drain_finality_claims<H: Hasher<Digest = D>>(
        &mut self,
        owner: Participant,
        profile: &Profile<H::Digest>,
    ) -> Result<FinalityOutputs<S, D>, FinalityError> {
        let mut outputs = Vec::new();
        loop {
            let Some((observation, id)) = self
                .claim_order
                .get(&owner)
                .and_then(BTreeSet::first)
                .copied()
            else {
                return Ok(outputs);
            };
            let Some(claim) = self.claims.get(&id) else {
                return Err(FinalityError::Invariant);
            };
            if matches!(claim.verdict, ClaimVerdict::Pending) {
                return Ok(outputs);
            }
            if claim.observation != observation || claim.owner() != owner {
                return Err(FinalityError::Invariant);
            }

            let claim = self
                .claims
                .remove(&id)
                .expect("a ready finality claim must remain retained");
            self.remove_claim_order(owner, observation, id);

            self.apply_finality_claim::<H>(id, claim, profile, &mut outputs)?;
        }
    }

    fn apply_finality_claim<H: Hasher<Digest = D>>(
        &mut self,
        id: ArtifactId<D>,
        mut claim: FinalityClaim<S, D>,
        profile: &Profile<H::Digest>,
        outputs: &mut FinalityOutputs<S, D>,
    ) -> Result<(), FinalityError> {
        let observation = claim.observation;
        match claim.verdict {
            ClaimVerdict::Rejected => {
                self.reject_finality::<H>(id, claim.artifact.as_ref())?;
            }
            ClaimVerdict::Valid => {
                let certificate_key =
                    if matches!(claim.artifact.as_ref(), Artifact::Vqc(_) | Artifact::Lqc(_)) {
                        leader_key::<H, S, D>(&claim.artifact, claim.derived_leader())
                    } else {
                        None
                    };
                if let Some(key) = certificate_key {
                    self.pin_claimed_pool(key, &mut claim.reservations);
                }
                for reservation in claim.reservations.as_mut_slice() {
                    if Some(reservation.key) == certificate_key && reservation.liveness {
                        continue;
                    }
                    let admission = self.capacity.activate_unfinalized(
                        reservation.owner,
                        reservation.key,
                        observation,
                        reservation.liveness,
                    );
                    if let PoolAdmission::Replaced(evicted) = admission {
                        self.discard_replaced_pool(evicted)?;
                    }
                    reservation.retained = !matches!(admission, PoolAdmission::Dropped);
                }

                // The certificate key already resolved the leader digest, so the rest of the
                // lifecycle reuses it and skips re-encoding the leader block.
                let leader = certificate_key.map(|key| key.leader);
                self.remove_dropped_claims::<H>(id, claim.artifact.as_ref(), &claim, leader)?;
                self.register_finality_claims::<H>(
                    id,
                    observation,
                    &claim.artifact,
                    &claim,
                    leader,
                );
                self.observe_finality::<H>(id, observation, &mut claim, profile)?;
                if matches!(claim.artifact.as_ref(), Artifact::Lqc(_)) {
                    outputs.push(FinalityOutput::lqc(
                        observation,
                        &claim.artifact,
                        claim.derivations.take(),
                    ));
                }
            }
            ClaimVerdict::Pending => unreachable!("pending claims must not drain"),
        }
        for reservation in claim.reservations.as_slice() {
            self.release_capacity_if_unused(reservation.key);
        }
        Ok(())
    }

    fn reservation_keys<H: Hasher<Digest = D>>(
        &self,
        artifact: &Artifact<S, D>,
    ) -> Option<OneOrMany<ReservationKey<D>>> {
        let mut keys = None;
        let leader = leader_key::<H, S, D>(artifact, None);
        if let Some(key) = leader {
            push_reservation_key(&mut keys, key, true);
        }
        visit_vote_claims::<H, S, D>(artifact, leader.map(|key| key.leader), |claim| {
            push_reservation_key(&mut keys, claim.pool, false)
        });
        keys
    }

    fn register_finality_claims<H: Hasher<Digest = D>>(
        &mut self,
        id: ArtifactId<D>,
        observation: Observation,
        artifact: &Artifact<S, D>,
        batch: &FinalityClaim<S, D>,
        leader: Option<D>,
    ) {
        let leader_key = leader_key::<H, S, D>(artifact, leader);
        if let Some(key) = leader_key.filter(|key| batch.retains(*key)) {
            self.pools.entry(key).or_default().claims.insert(id);
        }
        let certificate = matches!(artifact, Artifact::Vqc(_) | Artifact::Lqc(_));
        let Ok(()) = self.for_each_distinct_pool::<H, Infallible>(
            artifact,
            leader_key.map(|key| key.leader),
            |state, key| {
                let retained = batch.retains(key);
                if retained && certificate {
                    state.pools.entry(key).or_default().claims.insert(id);
                }
                retained
            },
            |state, claim| {
                state.pools.entry(claim.pool).or_default().pending.claim(
                    claim.signer,
                    id,
                    observation,
                );
                Ok(())
            },
        );
    }

    /// Visits the vote claims of `artifact` whose pool `settle` accepts.
    ///
    /// A certificate's tallied signers all share its designated pool, so `settle` and its side
    /// effects run once per run of equal pools, not once per signer. Visiting stops at the first
    /// error `visit` returns.
    fn for_each_distinct_pool<H, E>(
        &mut self,
        artifact: &Artifact<S, D>,
        leader: Option<D>,
        mut settle: impl FnMut(&mut Self, PoolKey<D>) -> bool,
        mut visit: impl FnMut(&mut Self, VoteClaim<D>) -> Result<(), E>,
    ) -> Result<(), E>
    where
        H: Hasher<Digest = D>,
    {
        let mut result = Ok(());
        let mut settled: Option<(PoolKey<D>, bool)> = None;
        visit_vote_claims::<H, S, D>(artifact, leader, |claim| {
            if result.is_err() {
                return;
            }
            let accepted = match settled {
                Some((previous, accepted)) if previous == claim.pool => accepted,
                _ => {
                    let accepted = settle(self, claim.pool);
                    settled = Some((claim.pool, accepted));
                    accepted
                }
            };
            if accepted {
                result = visit(self, claim);
            }
        });
        result
    }

    fn reject_finality<H: Hasher<Digest = D>>(
        &mut self,
        id: ArtifactId<D>,
        artifact: &Artifact<S, D>,
    ) -> Result<(), FinalityError> {
        if self.is_retired(artifact) {
            return Ok(());
        }
        self.release_unretained_finality::<H, _>(id, artifact, None, |_| false)
    }

    fn remove_dropped_claims<H: Hasher<Digest = D>>(
        &mut self,
        id: ArtifactId<D>,
        artifact: &Artifact<S, D>,
        claim: &FinalityClaim<S, D>,
        leader: Option<D>,
    ) -> Result<(), FinalityError> {
        self.release_unretained_finality::<H, _>(id, artifact, leader, |key| claim.retains(key))
    }

    /// Releases what `id` claims in every pool `retained` rejects, and the slot of each of those
    /// pools that nothing uses any longer.
    fn release_unretained_finality<H, F>(
        &mut self,
        id: ArtifactId<D>,
        artifact: &Artifact<S, D>,
        leader: Option<D>,
        retained: F,
    ) -> Result<(), FinalityError>
    where
        H: Hasher<Digest = D>,
        F: Fn(PoolKey<D>) -> bool,
    {
        if let Artifact::LeaderBlock(block) = artifact {
            let key = pool_key::<H, S, D>(block.block(), leader);
            if retained(key) {
                return Ok(());
            }
            self.release_pool_claim(key, id);
            self.settle_pool::<H>(key)?;
            self.prune(key);
            self.release_capacity_if_unused(key);
        }

        self.for_each_distinct_pool::<H, _>(
            artifact,
            leader,
            |state, key| {
                let release = !retained(key);
                if release {
                    state.release_pool_claim(key, id);
                }
                release
            },
            |state, claim| {
                if let Some(entry) = state.pools.get_mut(&claim.pool) {
                    entry.pending.remove_claim(claim.signer, id);
                    entry.pending.release_candidate(claim.signer, id);
                }
                state.settle_pool::<H>(claim.pool)?;
                state.prune(claim.pool);
                state.release_capacity_if_unused(claim.pool);
                Ok(())
            },
        )
    }

    fn observe_finality<H: Hasher<Digest = D>>(
        &mut self,
        id: ArtifactId<D>,
        observation: Observation,
        claim: &mut FinalityClaim<S, D>,
        profile: &Profile<H::Digest>,
    ) -> Result<(), FinalityError> {
        let artifact = Arc::clone(&claim.artifact);
        if artifact.epoch() != profile.protocol().epoch() {
            return Err(FinalityError::Invariant);
        }
        if self.is_retired(&artifact) {
            return Ok(());
        }
        if let Some(vote) = Held::<VoteKind, S, D>::try_new(&artifact) {
            let key = Self::pool_key_and_signer(vote.get()).0;
            if claim.retains(key) {
                self.observe_vote::<H>(id, observation, vote)?;
            }
            return Ok(());
        }
        match artifact.as_ref() {
            Artifact::LeaderBlock(block) => {
                let key = pool_key::<H, S, D>(block.block(), None);
                self.observe_leader::<H>(
                    id,
                    observation,
                    block.block(),
                    Some(key.leader),
                    claim.retains(key),
                )?;
            }
            Artifact::Vqc(certificate) => {
                let derived = claim.derived_leader();
                self.observe_leader::<H>(id, observation, certificate.leader(), derived, true)?;
                let derivations = claim.derivations.take();
                self.observe_vqc::<H>(id, observation, certificate, claim, derivations)?;
            }
            Artifact::Lqc(certificate) => {
                let derived = claim.derived_leader();
                self.observe_leader::<H>(id, observation, certificate.leader(), derived, true)?;
                let proof = LqcProof::new(id.certificate(), Arc::clone(&artifact))
                    .ok_or(FinalityError::Invariant)?;
                self.observe_lqc::<H>(
                    id,
                    observation,
                    certificate,
                    proof,
                    claim.derivations.as_mut(),
                )?;
            }
            Artifact::TransactionBlock(_)
            | Artifact::DaVote(_)
            | Artifact::DaCertificate(_)
            | Artifact::NoVote(_)
            | Artifact::Nullify(_)
            | Artifact::Nullification(_) => {}
            Artifact::Vote(_) => unreachable!("votes must be observed above"),
        }
        Ok(())
    }

    /// Issues aggregation jobs for up to `job_slots` ready L-QCs, earliest first.
    ///
    /// Uniform upgrades whose view already lies below `retired_view` cannot commit and are dropped
    /// without issuing a job.
    pub(crate) fn drive_aggregate(
        &mut self,
        generation: Generation,
        mut job_slots: usize,
        retired_view: View,
    ) -> Result<(), FinalityError> {
        while job_slots > 0 {
            let Some((observation, key)) = self.ready_lqcs.pop_first() else {
                break;
            };
            let Some(pool) = self.direct_pool(key) else {
                continue;
            };
            let Some(LqcProgress::Ready {
                observation: current,
                upgrade,
            }) = pool.lqc()
            else {
                continue;
            };
            if *current != observation {
                continue;
            }
            let upgrade = *upgrade;
            if upgrade && key.view() < retired_view {
                if let Some(lqc) = self.direct_pool_mut(key).and_then(DirectPool::lqc_mut) {
                    *lqc = LqcProgress::Complete { uniform: true };
                }
                continue;
            }
            job_slots -= 1;
            let leader = pool.leader.clone();
            let (votes, uniform) = pool.lqc_votes(self.config.view_quorum());
            let id = self
                .lqc_aggregate_ids
                .issue()
                .ok_or(FinalityError::IdentifierExhausted)?;
            let issued = Issued::new(id, generation);
            let job = LqcAggregateJob {
                issued,
                leader,
                votes,
            };
            self.lqc_aggregate_jobs.insert(
                issued,
                AggregateRecord {
                    key,
                    observation,
                    uniform,
                    upgrade,
                    job: job.clone(),
                },
            );
            *self
                .direct_pool_mut(key)
                .and_then(DirectPool::lqc_mut)
                .expect("the selected direct pool must remain retained") =
                LqcProgress::Pending { id, uniform };
            self.capabilities
                .push(Capability::Crypto(CryptoJob::AggregateLqc(job)));
        }
        Ok(())
    }

    /// Returns whether a pool waits for an aggregation job.
    pub(crate) fn has_ready_aggregate(&self) -> bool {
        !self.ready_lqcs.is_empty()
    }

    /// Returns whether a local pool above `floor` already reached finality and owes an L-QC.
    ///
    /// Such a pool holds every vote the certificate needs, so the aggregate arrives without any
    /// network round trip and a peer request for the same evidence would be wasted.
    pub(crate) fn assembling_above(&self, floor: View) -> bool {
        self.ready_lqcs.iter().any(|(_, key)| key.view() > floor)
            || self
                .lqc_aggregate_jobs
                .values()
                .any(|record| record.key.view() > floor)
    }

    /// Takes the work issued since the last call.
    pub(crate) fn take_capabilities(&mut self) -> Capabilities<S, D> {
        take(&mut self.capabilities)
    }

    /// Returns the number of aggregation jobs in flight.
    pub(crate) fn aggregate_reservations(&self) -> usize {
        self.lqc_aggregate_jobs.len()
    }

    /// Prepares an L-QC aggregation completion, or consumes a stale completion.
    ///
    /// A stale completion returns `None`. A matching job from an earlier generation is released
    /// and its pool returns to the ready set, so a completion that cannot commit never strands the
    /// pool in a pending state that blocks re-aggregation.
    pub(crate) fn prepare_lqc<H: Hasher<Digest = D>>(
        &mut self,
        profile: &Profile<H::Digest>,
        completion: LqcAggregateCompletion<S, D>,
        generation: Generation,
    ) -> Result<Option<PreparedLqc<S, D>>, FinalityError> {
        let record = match self.lqc_aggregate_jobs.admit(completion.issued, generation) {
            Admit::Current(record) => record,
            Admit::Stale => return Ok(None),
            Admit::Abandoned(record) => {
                self.release_lqc(record);
                return Ok(None);
            }
        };
        if !record
            .job
            .matches::<H>(&completion.certificate, profile.codec())
        {
            return Err(FinalityError::CompletionMismatch);
        }
        let artifact = Arc::new(Artifact::Lqc(completion.certificate));
        Ok(Some(PreparedLqc {
            issued: completion.issued,
            artifact_id: artifact.id::<H>(),
            encoded_len: artifact.encoded_len(),
            artifact,
            observation: record.observation,
            validated: Some(completion.validated),
        }))
    }

    /// Returns whether the aggregation `issued` is still outstanding as issued.
    pub(crate) fn lqc_aggregation_is_current(&self, issued: Issued<LqcAggregateId>) -> bool {
        self.lqc_aggregate_jobs
            .get(issued.id())
            .is_some_and(|record| record.job.issued == issued)
    }

    /// Releases a committed aggregation job and marks its pool's L-QC complete.
    ///
    /// Returns `true` when a non-uniform aggregate finished for a view at or above
    /// `retired_view` after a uniform view quorum of raw votes had already arrived and the pool is
    /// now ready for its one-shot uniform upgrade.
    pub(crate) fn finish_lqc(&mut self, id: LqcAggregateId, retired_view: View) -> bool {
        let Some(record) = self.lqc_aggregate_jobs.remove(id) else {
            return false;
        };
        let view_quorum = self.config.view_quorum();
        let live = record.key.view() >= retired_view && record.key.view() > self.retired_through;
        let Some(pool) = self.direct_pool_mut(record.key) else {
            return false;
        };
        if let Some(lqc) = pool.lqc_mut()
            && matches!(lqc, LqcProgress::Pending { id: current, .. } if *current == id)
        {
            *lqc = LqcProgress::Complete {
                uniform: record.uniform,
            };
            if live
                && !record.uniform
                && let Some(observation) = pool.stage_lqc(view_quorum)
            {
                self.ready_lqcs.insert((observation, record.key));
                return true;
            }
        }
        false
    }

    /// Releases an aggregation reservation without a certificate and re-readies its pool.
    ///
    /// The raw votes survive the job, so the pool aggregates again on the next drive.
    pub(crate) fn abandon_lqc(&mut self, id: LqcAggregateId) {
        if let Some(record) = self.lqc_aggregate_jobs.remove(id) {
            self.release_lqc(record);
        }
    }

    fn release_lqc(&mut self, record: AggregateRecord<S, D>) {
        let id = record.job.issued.id();
        if let Some(lqc) = self
            .direct_pool_mut(record.key)
            .and_then(DirectPool::lqc_mut)
            && matches!(lqc, LqcProgress::Pending { id: current, .. } if *current == id)
        {
            *lqc = LqcProgress::Ready {
                observation: record.observation,
                upgrade: record.upgrade,
            };
            self.ready_lqcs.insert((record.observation, record.key));
        }
    }

    /// Returns each pool's direct finality fact, then its certified one, in pool order.
    pub(crate) fn facts(&self) -> Vec<FinalityFact<D>> {
        self.pools
            .iter()
            .flat_map(|(key, entry)| {
                let direct = entry.direct.as_ref().and_then(|pool| {
                    pool.finality_fact(key.leader, self.config)
                        .expect("direct finality must have been validated when the pool finalized")
                });
                let certified = entry
                    .certified
                    .as_ref()
                    .map(|certified| certified.fact.clone());
                direct.into_iter().chain(certified)
            })
            .collect()
    }

    /// Returns a summary of every pool that knows its leader block.
    pub(crate) fn pools(&self) -> Vec<PoolSummary<D>> {
        self.pools
            .iter()
            .filter_map(|(key, entry)| {
                let pool = entry.direct.as_ref()?;
                Some(PoolSummary::new(
                    pool.leader.round(),
                    key.leader,
                    pool.extractor.len(),
                    pool.finalized(),
                    matches!(
                        pool.lqc(),
                        Some(LqcProgress::Ready { .. } | LqcProgress::Pending { .. })
                    ),
                ))
            })
            .collect()
    }

    /// Retires finality diagnostics outside the retained view window.
    ///
    /// This bounds local evidence by age. It does not infer that a higher-view certificate
    /// dominates the retired chain-local facts.
    pub(super) fn retire_through<H: Hasher<Digest = D>>(
        &mut self,
        profile: &Profile<H::Digest>,
        floor: View,
    ) -> Result<FinalityOutputs<S, D>, FinalityError> {
        if floor <= self.retired_through {
            return Ok(Vec::new());
        }
        self.retired_through = floor;
        self.capacity.retire_through(floor);

        let retired_claims = self
            .claims
            .iter()
            .filter_map(|(id, claim)| {
                claim
                    .artifact
                    .view()
                    .is_some_and(|claim_view| claim_view <= floor)
                    .then_some((*id, claim.observation, claim.owner()))
            })
            .collect::<Vec<_>>();
        let mut released_owners = BTreeSet::new();
        let mut retired_lqcs = Vec::new();
        for (id, observation, owner) in retired_claims {
            if let Some(claim) = self.claims.remove(&id)
                && matches!(claim.verdict, ClaimVerdict::Valid)
                && matches!(claim.artifact.as_ref(), Artifact::Lqc(_))
            {
                retired_lqcs.push((observation, id, claim));
            }
            released_owners.insert(owner);
            self.remove_claim_order(owner, observation, id);
        }

        let retained = |key: &PoolKey<D>| key.view() > floor;
        self.pools.retain(|key, _| retained(key));
        self.ready_lqcs.retain(|(_, key)| retained(key));
        self.lqc_aggregate_jobs
            .retain(|record| retained(&record.key));
        self.capabilities.retain(|capability| {
            !matches!(
                capability,
                Capability::Crypto(CryptoJob::AggregateLqc(job))
                    if job.leader().round().view() <= floor
            )
        });

        if retired_lqcs.len() > 1 {
            retired_lqcs.sort_by_key(|(observation, id, _)| (*observation, *id));
        }
        let mut outputs = Vec::with_capacity(retired_lqcs.len());
        for (observation, id, claim) in retired_lqcs {
            outputs.push(self.emit_retired_lqc::<H>(
                id,
                observation,
                &claim.artifact,
                claim.derivations,
            ));
        }
        for owner in released_owners {
            outputs.extend(self.drain_finality_claims::<H>(owner, profile)?);
        }
        Ok(outputs)
    }

    fn observe_leader<H: Hasher<Digest = D>>(
        &mut self,
        source: ArtifactId<D>,
        observation: Observation,
        leader: &LeaderBlock<S, D>,
        digest: Option<D>,
        retained: bool,
    ) -> Result<(), FinalityError> {
        let key = pool_key::<H, S, D>(leader, digest);
        if !retained {
            // Without a direct pool or another claim, nothing can settle the pool's pending
            // votes.
            if let Some(entry) = self.pools.get_mut(&key) {
                entry.claims.remove(&source);
                if entry.direct.is_none() && entry.claims.is_empty() {
                    entry.pending = PendingPool::default();
                }
            }
            self.prune(key);
            return Ok(());
        }

        if let Some(pool) = self.direct_pool_mut(key) {
            // The pool key binds the leader's digest, which commits to its whole encoding.
            debug_assert!(super::util::same_encoding(&pool.leader, leader));
            pool.leader_observation = pool.leader_observation.min(observation);
            self.release_pool_claim(key, source);
            return Ok(());
        }

        let direct = DirectPool::new::<H>(leader.clone(), observation, self.config)?;
        let entry = self.pools.entry(key).or_default();
        entry.direct = Some(Box::new(direct));
        entry.claims.remove(&source);
        self.settle_pool::<H>(key)
    }

    fn pin_claimed_pool(&mut self, key: PoolKey<D>, reservations: &mut PoolReservations<D>) {
        self.capacity.pin(key);
        reservations.retain(key);
    }

    fn observe_vote<H: Hasher<Digest = D>>(
        &mut self,
        id: ArtifactId<D>,
        observation: Observation,
        artifact: Held<VoteKind, S, D>,
    ) -> Result<(), FinalityError> {
        let vote = artifact.get();
        let (key, signer) = Self::pool_key_and_signer(vote);
        let pending = &mut self.pools.entry(key).or_default().pending;
        pending.remove_claim(signer, id);
        pending.insert_candidate(
            signer,
            VoteRecord {
                id,
                observation,
                body: vote.body().clone(),
                evidence: vote_evidence::<H, D>(signer, vote.body()),
                artifact: Some(artifact),
            },
        );
        self.settle_pool::<H>(key)
    }

    fn observe_vqc<H: Hasher<Digest = D>>(
        &mut self,
        id: ArtifactId<D>,
        observation: Observation,
        certificate: &Vqc<S, D>,
        claim: &FinalityClaim<S, D>,
        derivations: Option<CertificateDerivations<S, D>>,
    ) -> Result<(), FinalityError> {
        let votes = match derivations {
            Some(CertificateDerivations::Vqc { votes, .. }) => votes,
            _ => Self::expand_vqc_votes::<H>(certificate, self.config)?,
        };
        for vote in votes {
            if claim.retains(PoolKey::new(vote.body.round(), vote.body.leader())) {
                self.observe_aggregate_vote::<H>(
                    id,
                    observation,
                    vote.signer,
                    vote.body,
                    vote.evidence,
                )?;
            }
        }
        Ok(())
    }

    /// Rebuilds every attested vote of a V-QC in place. Recovery needs this because no
    /// compute-pool derivation accompanies the certificate there.
    fn expand_vqc_votes<H: Hasher<Digest = D>>(
        certificate: &Vqc<S, D>,
        config: CodecConfig,
    ) -> Result<Vec<VerifiedVote<D>>, FinalityError> {
        let designated = certificate
            .expand_votes(certificate.leader().digest::<H>(), config)
            .map_err(|_| FinalityError::Invariant)?;
        let conflicting = certificate
            .conflicting_bodies()
            .map_err(|_| FinalityError::Invariant)?;
        Ok(designated
            .into_iter()
            .chain(conflicting)
            .map(|(signer, body)| VerifiedVote::new::<H>(signer, body))
            .collect())
    }

    fn observe_aggregate_vote<H: Hasher<Digest = D>>(
        &mut self,
        id: ArtifactId<D>,
        observation: Observation,
        signer: Participant,
        body: VoteBody<D>,
        evidence: D,
    ) -> Result<(), FinalityError> {
        let key = PoolKey::new(body.round(), body.leader());
        let entry = self.pools.entry(key).or_default();
        entry.pending.remove_claim(signer, id);
        entry.pending.insert_candidate(
            signer,
            VoteRecord {
                id,
                observation,
                evidence,
                body,
                artifact: None,
            },
        );
        entry.claims.remove(&id);
        self.settle_pool::<H>(key)
    }

    fn observe_lqc<H: Hasher<Digest = D>>(
        &mut self,
        id: ArtifactId<D>,
        observation: Observation,
        certificate: &Lqc<S, D>,
        proof: LqcProof<S, D>,
        derivations: Option<&mut CertificateDerivations<S, D>>,
    ) -> Result<(), FinalityError> {
        let leader = certificate.leader();
        let recovered;
        let (leader_digest, tips, votes) = match derivations {
            Some(CertificateDerivations::Lqc(validated)) => (
                validated.leader,
                &validated.tips,
                take(&mut validated.votes),
            ),
            _ => {
                // On recovery, no compute-pool derivation accompanies the certificate.
                let leader_digest = leader.digest::<H>();
                let expanded = certificate
                    .expand_votes(leader_digest, self.config)
                    .map_err(|_| FinalityError::Invariant)?;
                recovered = FinalTips::from_pool::<H, S, _>(
                    leader,
                    expanded.iter().map(|(signer, body)| (*signer, body)),
                    self.config,
                )
                .map_err(|_| FinalityError::Invariant)?;
                let votes = expanded
                    .into_iter()
                    .map(|(signer, body)| VerifiedVote::new::<H>(signer, body))
                    .collect();
                (leader_digest, &recovered, votes)
            }
        };
        let key = PoolKey::new(leader.round(), leader_digest);
        let fact = tips
            .fact(
                FinalityId::Lqc(id.certificate()),
                DigestedLeader::with_digest(leader, key.leader),
                votes.len(),
                self.config,
            )
            .map_err(|_| FinalityError::Invariant)?;
        let entry = self
            .pools
            .get_mut(&key)
            .filter(|entry| entry.has_leader())
            .ok_or(FinalityError::Invariant)?;
        if entry
            .certified
            .as_ref()
            .is_none_or(|record| observation < record.observation)
        {
            entry.certified = Some(Box::new(CertifiedRecord {
                observation,
                fact: fact.clone(),
            }));
        }

        // The observed certificate supersedes any local aggregation, except a non-uniform peer
        // certificate does not cancel an in-flight uniform upgrade or prevent a held uniform raw
        // quorum from producing one.
        let uniform = votes.windows(2).all(|pair| pair[0].body == pair[1].body);
        match entry
            .direct
            .as_deref_mut()
            .and_then(|pool| pool.complete_lqc(uniform))
        {
            Some(LqcProgress::Ready { observation, .. }) => {
                self.ready_lqcs.remove(&(observation, key));
            }
            Some(LqcProgress::Pending { id, .. }) => {
                self.lqc_aggregate_jobs.remove(id);
            }
            Some(LqcProgress::Awaiting | LqcProgress::Complete { .. }) | None => {}
        }
        if !uniform
            && let Some(observation) = entry
                .direct
                .as_deref_mut()
                .and_then(|pool| pool.stage_lqc(self.config.view_quorum()))
        {
            self.ready_lqcs.insert((observation, key));
        }

        // Each L-QC's votes can settle chains that the pool's first vote per signer leaves
        // unsettled, so every verified certificate reports its own fact.
        self.updates.push(FinalityUpdate::Certified(fact, proof));

        for vote in votes {
            self.observe_aggregate_vote::<H>(
                id,
                observation,
                vote.signer,
                vote.body,
                vote.evidence,
            )?;
        }
        Ok(())
    }

    /// Settles pending votes into the direct pool in arrival order.
    ///
    /// Settling stops at the first candidate an earlier unverified claim on the pool precedes,
    /// since that claim may still carry an earlier vote from the same signer.
    fn settle_pool<H: Hasher<Digest = D>>(&mut self, key: PoolKey<D>) -> Result<(), FinalityError> {
        let Self {
            config,
            capacity,
            pools,
            ready_lqcs,
            updates,
            histories,
            finalized,
            ..
        } = self;
        let Some(PoolEntry {
            direct: Some(pool),
            pending,
            ..
        }) = pools.get_mut(&key)
        else {
            return Ok(());
        };
        while let Some(next) = pending.candidate_order.first().copied() {
            if pending
                .claim_order
                .first()
                .is_some_and(|claim| *claim < next)
            {
                break;
            }
            let (_, signer, id) = next;
            let candidate = pending
                .take_candidate(signer, id)
                .expect("the candidate must exist, as checked above");
            let signer_index = usize::from(signer);
            let selected = pool
                .votes
                .get(signer_index)
                .ok_or(FinalityError::Invariant)?;
            match selected {
                Some(selected) if selected.artifact.is_some() => {
                    pending.clear_signer(signer);
                    continue;
                }
                Some(selected) if selected.body != candidate.body => continue,
                _ => {}
            }
            let witnessing = selected.is_some();
            if witnessing {
                if let Some(witness) = candidate.artifact {
                    pool.votes[signer_index]
                        .as_mut()
                        .expect("the signer's vote must exist, as checked above")
                        .artifact = Some(witness);
                    if let Some(observation) = pool.stage_lqc(config.view_quorum()) {
                        ready_lqcs.insert((observation, key));
                    }
                    pending.clear_signer(signer);
                }
                continue;
            }
            match pool.insert::<H>(signer, candidate, *config) {
                Inserted::Rejected => {}
                Inserted::Collecting => pending.clear_signer(signer),
                Inserted::Quorum => {
                    capacity.pin(key);
                    if let Some(update) = pool.finalize::<H>(key.leader, *config)? {
                        for block in update.fact().blocks() {
                            let index = block.chain().index();
                            if finalized.len() <= index {
                                finalized.resize(index + 1, Height::zero());
                            }
                            finalized[index] = finalized[index].max(block.height());
                        }
                        histories.push(LeaderHistory::new(&pool.leader, key.leader));
                        updates.push(update);
                    }
                    if let Some(observation) = pool.stage_lqc(config.view_quorum()) {
                        ready_lqcs.insert((observation, key));
                    }
                    pending.clear_signer(signer);
                }
            }
        }
        Ok(())
    }

    /// Returns the highest final block height a finality update reported, by chain index.
    ///
    /// Chains no update reported are absent from the end.
    pub(crate) fn finalized(&self) -> &[Height] {
        &self.finalized
    }

    /// Takes the finality updates recorded since the last drain.
    pub(super) fn drain_updates(&mut self) -> Vec<FinalityUpdate<S, D>> {
        take(&mut self.updates)
    }

    /// Hands every leader whose finality fact changed since the last call to `report`.
    pub(super) fn drain_histories(&mut self, report: impl FnMut(LeaderHistory<D>)) {
        self.histories.drain(..).for_each(report);
    }

    /// Discards recorded finality updates and the leaders they changed.
    pub(crate) fn clear_updates(&mut self) {
        self.updates.clear();
        self.histories.clear();
    }

    fn pool_key_and_signer(vote: &Vote<S, D>) -> (PoolKey<D>, Participant) {
        (
            PoolKey::new(vote.body().round(), vote.body().leader()),
            vote.signer(),
        )
    }

    /// Removes one claim from its owner's arrival order, dropping the owner once empty.
    fn remove_claim_order(
        &mut self,
        owner: Participant,
        observation: Observation,
        id: ArtifactId<D>,
    ) {
        let empty = self.claim_order.get_mut(&owner).is_some_and(|order| {
            order.remove(&(observation, id));
            order.is_empty()
        });
        if empty {
            self.claim_order.remove(&owner);
        }
    }

    fn is_retired(&self, artifact: &Artifact<S, D>) -> bool {
        artifact
            .view()
            .is_some_and(|view| view <= self.retired_through)
    }

    fn release_pool_claim(&mut self, key: PoolKey<D>, id: ArtifactId<D>) {
        if let Some(entry) = self.pools.get_mut(&key) {
            entry.claims.remove(&id);
        }
    }

    /// Removes the entry of `key` once nothing in it remains.
    fn prune(&mut self, key: PoolKey<D>) {
        if self.pools.get(&key).is_some_and(PoolEntry::is_empty) {
            self.pools.remove(&key);
        }
    }

    fn direct_pool(&self, key: PoolKey<D>) -> Option<&DirectPool<S, D>> {
        self.pools.get(&key)?.direct.as_deref()
    }

    fn direct_pool_mut(&mut self, key: PoolKey<D>) -> Option<&mut DirectPool<S, D>> {
        self.pools.get_mut(&key)?.direct.as_deref_mut()
    }

    /// Returns whether the pool of `key` holds finality evidence or owes an L-QC.
    fn pool_holds_evidence(&self, key: PoolKey<D>) -> bool {
        self.pools.get(&key).is_some_and(|entry| {
            entry.certified.is_some()
                || entry
                    .direct
                    .as_deref()
                    .is_some_and(DirectPool::holds_evidence)
        }) || self.ready_lqcs.iter().any(|(_, ready)| *ready == key)
            || self
                .lqc_aggregate_jobs
                .values()
                .any(|record| record.key == key)
    }

    fn discard_replaced_pool(&mut self, key: PoolKey<D>) -> Result<(), FinalityError> {
        if self.pool_holds_evidence(key) {
            return Err(FinalityError::Invariant);
        }
        self.pools.remove(&key);
        Ok(())
    }

    fn release_capacity_if_unused(&mut self, key: PoolKey<D>) {
        if self.pool_in_use(key) {
            return;
        }
        self.capacity.release_unfinalized(key);
    }

    /// Returns whether the pool of `key` holds votes or claims.
    fn pool_in_use(&self, key: PoolKey<D>) -> bool {
        self.pools.get(&key).is_some_and(|entry| {
            entry.direct.is_some() || !entry.claims.is_empty() || !entry.pending.is_empty()
        })
    }

    /// Checks that every slot of a bounded pool tier belongs to a pool that holds votes or claims,
    /// or to an artifact whose verdict is pending.
    #[cfg(any(test, feature = "mocks"))]
    pub(crate) fn assert_capacity(&self) {
        self.capacity.assert_consistent(|key| {
            self.pool_in_use(*key) || self.claims.values().any(|claim| claim.retains(*key))
        });
    }
}

#[cfg(test)]
impl<S: Scheme, D: Digest> FinalityState<S, D> {
    /// Returns the number of retained finality proofs, zero or one.
    pub(crate) fn retained_finality_proofs(&self) -> usize {
        usize::from(self.proof.is_some())
    }

    /// Returns how many claims and pending votes the pools hold.
    pub(crate) fn retained_votes(&self) -> usize {
        let held = self.pools.values().map(|entry| {
            entry.claims.len()
                + entry.pending.candidate_order.len()
                + entry.pending.claim_order.len()
        });
        held.sum::<usize>() + self.claims.len()
    }

    /// Returns how many pools retain any state.
    pub(crate) fn retained_pools(&self) -> usize {
        self.pools.len()
    }
}
