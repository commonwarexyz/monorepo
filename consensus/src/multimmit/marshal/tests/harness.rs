//! Deterministic harness: marshals over a simulated network, fed by a scripted consensus.

use crate::{
    Epochable as _, Reporter,
    multimmit::{
        algebra::FinalTips,
        config::Protocol,
        marshal::{
            Bridge, Config, Floor, Key, Limits, LqcVerifier, Mailbox, MarshalProgress, OutputIndex,
            ServiceHandle, Update, open, wire,
        },
        mocks::{
            Committee, Fixture, FnDsa,
            cluster::{BOUNDED_QUOTA, link_all, start_network},
        },
        scheme::Generic,
        types::{
            Activity, Anchor, Artifact, BlockRef, CertificateId, ChainId, ChainProposal,
            CodecConfig, DigestedLeader, Extension, FinalityId, LeaderBlock, Lqc, LqcProof,
            PathLimits, Position, TipRecord, TransactionBlock, TransactionBlockHeader, VoteBody,
            genesis_history,
        },
    },
    types::{Height, Participant, Round, View},
};
use bytes::Bytes;
use commonware_actor::Feedback;
use commonware_broadcast::buffered;
use commonware_codec::Decode as _;
use commonware_cryptography::{Digestible as _, Sha256, ed25519, sha256::Digest as Sha256Digest};
use commonware_p2p::simulated;
use commonware_parallel::Sequential;
use commonware_resolver::{
    Consumer, Delivery, Outcome,
    p2p::{self, Producer},
};
use commonware_runtime::{
    Clock as _, Handle, Spawner as _, Supervisor as _,
    buffer::paged::CacheRef,
    deterministic,
    mocks::{DelayedOpenContext, DelayedReadContext, Gates},
};
use commonware_utils::{
    Acknowledgement as _, NZDuration, NZU16, NZU64, NZUsize, acknowledgement::Exact,
    channel::oneshot, sync::Mutex, test_rng,
};
use std::{
    collections::{HashMap, VecDeque},
    sync::Arc,
    time::Duration,
};

/// Chains of every scripted committee.
pub(super) const CHAINS: usize = 2;

/// Participants of every scripted committee.
pub(super) const PARTICIPANTS: u32 = 6;

// Marshal's resolver and broadcast channels. Consensus owns the four lower channels when both
// share a network.
const RESOLVER_CHANNEL: u64 = 4;
const BROADCAST_CHANNEL: u64 = 5;

// Wait helpers poll every `WAIT_STEP` and panic after `WAIT_STEPS` polls.
const WAIT_STEPS: usize = 4_000;
const WAIT_STEP: Duration = Duration::from_millis(5);

/// Signing namespace of the scripted committees.
const NAMESPACE: &[u8] = b"_COMMONWARE_CONSENSUS_MULTIMMIT_MARSHAL_V2_TEST";

pub(super) use crate::multimmit::mocks::MockBody as TestBody;
pub(super) type D = Sha256Digest;
pub(super) type S = FnDsa;
pub(super) type TestBlock = TransactionBlock<Sha256, TestBody>;
pub(super) type TestMailbox<C = S> = Mailbox<Sha256, C, TestBody>;

/// Returns a deterministic runner for `seed`.
pub(super) fn runner(seed: u64) -> deterministic::Runner {
    deterministic::Runner::new(
        deterministic::Config::new()
            .with_seed(seed)
            .with_timeout(Some(Duration::from_secs(120))),
    )
}

/// Verifies L-QCs against the test committee, pausing where its [`VerificationGate`] says.
#[derive(Clone)]
pub(super) struct Verifier<C: Fixture>(Generic<C>, VerificationGate);

type VerificationRelease = oneshot::Receiver<Result<(), Rejected>>;

/// The L-QC a pause holds, any when `None`, and the verdict that releases it.
type Pause = (Option<CertificateId<D>>, VerificationRelease);

/// Lets a test pause the next L-QC verification and count the verifications started.
#[derive(Clone, Default)]
pub(super) struct VerificationGate {
    next: Arc<Mutex<Option<Pause>>>,
    started: Arc<Mutex<HashMap<CertificateId<D>, usize>>>,
}

impl VerificationGate {
    /// Pauses the next verification until the returned sender delivers its verdict.
    #[cfg(test)]
    pub(super) fn pause(&self) -> oneshot::Sender<Result<(), Rejected>> {
        self.arm(None)
    }

    /// Pauses the next verification of `id` until the returned sender delivers its verdict.
    pub(super) fn pause_for(&self, id: CertificateId<D>) -> oneshot::Sender<Result<(), Rejected>> {
        self.arm(Some(id))
    }

    fn arm(&self, id: Option<CertificateId<D>>) -> oneshot::Sender<Result<(), Rejected>> {
        let (sender, receiver) = oneshot::channel();
        *self.next.lock() = Some((id, receiver));
        sender
    }

    /// Returns how many verifications have started.
    #[cfg(test)]
    pub(super) fn started(&self) -> usize {
        self.started.lock().values().sum()
    }

    /// Returns how many verifications of `id` have started.
    pub(super) fn started_for(&self, id: &CertificateId<D>) -> usize {
        self.started.lock().get(id).copied().unwrap_or(0)
    }

    /// Counts a verification of `id` and takes the pause armed for it.
    fn start(&self, id: CertificateId<D>) -> Option<VerificationRelease> {
        *self.started.lock().entry(id).or_default() += 1;
        self.next
            .lock()
            .take_if(|(paused, _)| paused.is_none_or(|paused| paused == id))
            .map(|(_, release)| release)
    }
}

/// Names the L-QC whose peer proofs a node turns away, and counts the proofs turned away.
///
/// Marshal verifies an L-QC fetched by identifier and the L-QC of a peer proof through the same
/// verifier, so a test that counts the verifications of a fetch turns away proofs of that L-QC.
#[derive(Clone, Default)]
pub(super) struct ProofRefusal(Arc<Mutex<(Option<CertificateId<D>>, usize)>>);

impl ProofRefusal {
    /// Turns away peer proofs of `id` from now on, or none when `None`.
    fn set(&self, id: Option<CertificateId<D>>) {
        self.0.lock().0 = id;
    }

    /// Returns whether any peer proof would be turned away.
    fn active(&self) -> bool {
        self.0.lock().0.is_some()
    }

    /// Returns whether to turn away a peer proof of `id`, counting it if so.
    fn refuses(&self, id: CertificateId<D>) -> bool {
        let mut state = self.0.lock();
        let refused = state.0 == Some(id);
        state.1 += usize::from(refused);
        refused
    }

    /// Returns how many peer proofs have been turned away.
    #[cfg(test)]
    fn refused(&self) -> usize {
        self.0.lock().1
    }
}

/// The test committee rejected an L-QC.
#[derive(Debug, thiserror::Error)]
#[error("committee rejected the L-QC")]
pub(super) struct Rejected;

impl<C: Fixture> LqcVerifier<Sha256, C> for Verifier<C> {
    type Error = Rejected;

    fn verify(
        &mut self,
        proof: &Lqc<C, D>,
    ) -> impl std::future::Future<Output = Result<(), Rejected>> + Send {
        let valid = self
            .0
            .verify_lqc::<_, Sha256, _>(&mut test_rng(), proof, &Sequential)
            .is_some();
        let pause = self.1.start(proof.id::<Sha256>());
        async move {
            if let Some(release) = pause {
                release.await.unwrap()?;
            }
            valid.then_some(()).ok_or(Rejected)
        }
    }
}

/// One delivered update.
#[derive(Clone, Debug)]
pub(super) struct Delivered {
    pub(super) index: OutputIndex,
    pub(super) block: Arc<TestBlock>,
}

/// One delivered record boundary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Closed {
    /// The index the boundary follows.
    pub(super) through: OutputIndex,
    /// The commitment of the record that closed.
    pub(super) record: D,
    /// How many blocks were delivered before it.
    pub(super) after: usize,
}

/// Pre-floor deliveries retired when an installed floor supersedes them.
pub(super) struct Retired {
    pub(super) delivered: Vec<Delivered>,
    pub(super) pending: Vec<OutputIndex>,
    pub(super) boundaries: Vec<Closed>,
}

struct ApplicationState {
    delivered: Vec<Delivered>,
    pending: VecDeque<(OutputIndex, Exact)>,
    boundaries: Vec<Closed>,
    held: VecDeque<(usize, Exact)>,
}

/// Records every update and acknowledges it at once or when the test says so. Boundaries are
/// acknowledged at once unless the test holds them.
#[derive(Clone)]
pub(super) struct Application {
    state: Arc<Mutex<ApplicationState>>,
    auto: Arc<Mutex<bool>>,
    hold: Arc<Mutex<bool>>,
}

impl Application {
    pub(super) fn new(auto: bool) -> Self {
        Self {
            state: Arc::new(Mutex::new(ApplicationState {
                delivered: Vec::new(),
                pending: VecDeque::new(),
                boundaries: Vec::new(),
                held: VecDeque::new(),
            })),
            auto: Arc::new(Mutex::new(auto)),
            hold: Arc::new(Mutex::new(false)),
        }
    }

    /// Returns every delivered boundary.
    pub(super) fn boundaries(&self) -> Vec<Closed> {
        self.state.lock().boundaries.clone()
    }

    /// Holds the acknowledgement of every later boundary until [`Self::release_boundary`].
    #[cfg(test)]
    pub(super) fn hold_boundaries(&self, hold: bool) {
        *self.hold.lock() = hold;
    }

    /// Acknowledges the oldest held boundary, returning whether one was held.
    #[cfg(test)]
    pub(super) fn release_boundary(&self) -> bool {
        let Some((_, acknowledgement)) = self.state.lock().held.pop_front() else {
            return false;
        };
        acknowledgement.acknowledge();
        true
    }

    pub(super) fn delivered(&self) -> Vec<Delivered> {
        self.state.lock().delivered.clone()
    }

    /// Sets whether updates are acknowledged on delivery. Enabling it also acknowledges every
    /// pending update.
    pub(super) fn set_auto(&self, auto: bool) {
        *self.auto.lock() = auto;
        if auto {
            let pending = std::mem::take(&mut self.state.lock().pending);
            for (_, acknowledgement) in pending {
                acknowledgement.acknowledge();
            }
        }
    }

    /// Acknowledges the oldest pending update.
    pub(super) fn acknowledge_next(&self) -> Option<OutputIndex> {
        let (index, acknowledgement) = self.state.lock().pending.pop_front()?;
        acknowledgement.acknowledge();
        Some(index)
    }

    /// Forgets pending and held acknowledgements without acknowledging them, as a crashed
    /// application would.
    pub(super) fn forget_pending(&self) {
        let mut state = self.state.lock();
        state.pending.clear();
        state.held.clear();
    }

    /// Retires the leading prefix of deliveries and boundaries covered by a floor through
    /// `through` at `record`, dropping their pending acknowledgements without acknowledging them.
    ///
    /// Retirement stops at the first block above `through` and at the floor's own `record`, so
    /// above-floor deliveries, duplicates, and rewinds remain recorded.
    pub(super) fn retire_floor(&self, through: OutputIndex, record: D) -> Retired {
        let mut state = self.state.lock();
        let retired_blocks = state
            .delivered
            .iter()
            .take_while(|update| update.index <= through)
            .count();
        let acked_prefix = state.delivered.len().saturating_sub(state.pending.len());
        let retire_pending = retired_blocks.saturating_sub(acked_prefix);
        let delivered = state.delivered.drain(..retired_blocks).collect();
        let mut pending = Vec::with_capacity(retire_pending);
        for _ in 0..retire_pending {
            let (index, acknowledgement) = state
                .pending
                .pop_front()
                .expect("retired pending count must not exceed pending queue");
            assert!(
                index <= through,
                "retired pending index {index:?} must not exceed floor {through:?}"
            );
            drop(acknowledgement);
            pending.push(index);
        }

        let mut seen_record = false;
        let retired_boundaries = state
            .boundaries
            .iter()
            .take_while(|closed| {
                if seen_record {
                    return false;
                }
                if closed.record == record && closed.through <= through {
                    seen_record = true;
                    return true;
                }
                closed.through < through
            })
            .count();
        let boundaries = state.boundaries.drain(..retired_boundaries).collect();
        for closed in &mut state.boundaries {
            closed.after = closed
                .after
                .checked_sub(retired_blocks)
                .expect("post-floor boundary must follow retired blocks");
        }

        while state
            .held
            .front()
            .is_some_and(|(position, _)| *position < retired_boundaries)
        {
            let (_, acknowledgement) = state
                .held
                .pop_front()
                .expect("held queue must contain the inspected boundary");
            drop(acknowledgement);
        }
        for (position, _) in &mut state.held {
            *position -= retired_boundaries;
        }

        Retired {
            delivered,
            pending,
            boundaries,
        }
    }

    /// Forgets the delivered updates and boundaries recorded so far.
    pub(super) fn clear(&self) {
        let mut state = self.state.lock();
        state.delivered.clear();
        state.boundaries.clear();
    }
}

impl Reporter for Application {
    type Activity = Update<TestBlock>;

    fn report(&mut self, update: Self::Activity) -> Feedback {
        let (index, block, acknowledgement) = match update {
            Update::Block {
                index,
                block,
                acknowledgement,
            } => (index, block, acknowledgement),
            Update::Boundary {
                through,
                record,
                acknowledgement,
            } => {
                let hold = *self.hold.lock();
                let mut state = self.state.lock();
                let after = state.delivered.len();
                let position = state.boundaries.len();
                state.boundaries.push(Closed {
                    through,
                    record,
                    after,
                });
                if hold {
                    state.held.push_back((position, acknowledgement));
                } else {
                    drop(state);
                    acknowledgement.acknowledge();
                }
                return Feedback::Ok;
            }
        };
        let auto = *self.auto.lock();
        let mut state = self.state.lock();
        state.delivered.push(Delivered { index, block });
        if auto {
            drop(state);
            acknowledgement.acknowledge();
        } else {
            state.pending.push_back((index, acknowledgement));
        }
        Feedback::Ok
    }
}

/// Serves a node's responses to peers, corrupting one byte of each when the node is adversarial.
#[derive(Clone)]
struct Serving<C: Fixture> {
    bridge: Bridge<Sha256, C, TestBody>,
    corrupt: Option<Arc<deterministic::Context>>,
}

impl<C: Fixture> Producer for Serving<C> {
    type Key = Key<D>;

    fn produce(&mut self, key: Key<D>) -> oneshot::Receiver<Bytes> {
        let honest = self.bridge.produce(key);
        let Some(context) = &self.corrupt else {
            return honest;
        };
        let (sender, receiver) = oneshot::channel();
        context.child("corrupt").spawn(move |_| async move {
            let Ok(bytes) = honest.await else {
                return;
            };
            let mut bytes = bytes.to_vec();
            let middle = bytes.len() / 2;
            if let Some(byte) = bytes.get_mut(middle) {
                *byte ^= 0x5a;
            }
            let _ = sender.send(Bytes::from(bytes));
        });
        receiver
    }
}

/// Delivers a node's peer responses to its marshal, turning away the peer proofs its
/// [`ProofRefusal`] names as unresolved, as a busy marshal does.
#[derive(Clone)]
struct Receiving<C: Fixture> {
    bridge: Bridge<Sha256, C, TestBody>,
    codec: CodecConfig,
    refusal: ProofRefusal,
}

impl<C: Fixture> Consumer for Receiving<C> {
    type Key = Key<D>;
    type Value = Bytes;
    type Subscriber = ();
    type Outcome = Outcome;

    fn deliver(
        &mut self,
        delivery: Delivery<Key<D>, ()>,
        value: Bytes,
    ) -> oneshot::Receiver<Outcome> {
        if matches!(delivery.key, Key::Proofs { .. })
            && self.refusal.active()
            && let Ok(proof) = wire::Proof::<C, D>::decode_cfg(value.clone(), &self.codec)
            && self.refusal.refuses(proof.lqc.id::<Sha256>())
        {
            let (outcome, receiver) = oneshot::channel();
            let _ = outcome.send(Outcome::Unresolved);
            return receiver;
        }
        self.bridge.deliver(delivery, value)
    }
}

/// One node's running marshal and the engines it runs over.
pub(super) struct Node<C: Fixture> {
    pub(super) mailbox: TestMailbox<C>,
    pub(super) bridge: Bridge<Sha256, C, TestBody>,
    #[cfg(test)]
    pub(super) buffer: buffered::Mailbox<ed25519::PublicKey, TestBlock>,
    pub(super) marshal: ServiceHandle,
    pub(super) opens: Gates,
    #[cfg(test)]
    pub(super) reads: Gates,
    resolver: Handle<()>,
    pub(super) broadcast: Handle<()>,
    pub(super) verifier: VerificationGate,
}

/// One view's certified proposal: its L-QC, the history record its leader commits to, the
/// blocks it proposes on every chain, and which chains are payment chains.
#[derive(Clone)]
pub(super) struct Certified<C: Fixture = S> {
    pub(super) lqc: Arc<Lqc<C, D>>,
    pub(super) history: Arc<TipRecord<D>>,
    pub(super) blocks: Vec<Vec<Arc<TestBlock>>>,
    pub(super) payment: Arc<[bool]>,
}

impl Certified {
    /// Returns the tip of every chain after this view.
    pub(super) fn tips(&self, bases: &[BlockRef<D>]) -> Vec<BlockRef<D>> {
        self.blocks
            .iter()
            .zip(bases)
            .map(|(blocks, base)| blocks.last().map_or(*base, |block| block.reference()))
            .collect()
    }

    /// Returns the blocks in delivery order: the payment chains' blocks first, then the others,
    /// each group offset by offset and chain by chain.
    pub(super) fn ordered(&self) -> Vec<Arc<TestBlock>> {
        let depth = self.blocks.iter().map(Vec::len).max().unwrap_or(0);
        [true, false]
            .into_iter()
            .flat_map(|payment| {
                (0..depth).flat_map(move |offset| {
                    self.blocks
                        .iter()
                        .zip(self.payment.iter())
                        .filter(move |(_, is_payment)| **is_payment == payment)
                        .filter_map(move |(chain, _)| chain.get(offset).cloned())
                })
            })
            .collect()
    }

    /// Returns the activity consensus reports when it verifies this L-QC, with `records`.
    pub(super) fn proven(
        &self,
        codec: crate::multimmit::types::CodecConfig,
        records: Vec<Arc<TipRecord<D>>>,
    ) -> Activity<S, D> {
        let lqc = self.lqc.as_ref().clone();
        let id = lqc.id::<Sha256>();
        let tips = FinalTips::from_lqc::<Sha256, S>(&lqc, codec).unwrap();
        let fact = tips
            .fact(
                FinalityId::Lqc(id),
                DigestedLeader::new::<Sha256>(lqc.leader()),
                codec.view_quorum(),
                codec,
            )
            .unwrap();
        Activity::Proven {
            proof: LqcProof::new(id, Arc::new(Artifact::Lqc(lqc))).unwrap(),
            fact,
            records: records.into(),
        }
    }

    /// Returns the floor this view's L-QC anchors once its blocks are emitted.
    pub(super) fn floor(&self, boundary: Vec<BlockRef<D>>) -> Floor<S, D> {
        Floor::new(Arc::clone(&self.lqc), Arc::clone(&self.history), boundary)
    }
}

/// A scripted consensus: a chain of certified views over the genesis tips.
pub(super) struct Script<C: Fixture = S> {
    pub(super) committee: Committee<C>,
    pub(super) views: Vec<Certified<C>>,
    /// Tips after each view, the genesis tips first.
    pub(super) tips: Vec<Vec<BlockRef<D>>>,
}

impl<C: Fixture> Script<C> {
    pub(super) fn from_committee(committee: Committee<C>) -> Self {
        let tips = vec![committee.config.genesis().tips().to_vec()];
        Self {
            committee,
            views: Vec::new(),
            tips,
        }
    }
}

impl Script {
    pub(super) fn new(seed: u64) -> Self {
        Self::build(seed, false)
    }

    /// Returns a script whose last chain is a payment chain (`d = 0`, `e = 0`, payments on).
    pub(super) fn with_payments(seed: u64) -> Self {
        Self::build(seed, true)
    }

    fn build(seed: u64, payments: bool) -> Self {
        let mut builder = Committee::builder(seed, PARTICIPANTS)
            .namespace(NAMESPACE)
            .producers((0..CHAINS as u32).map(Participant::new).collect())
            .limits(PathLimits::new(4, 1));
        if payments {
            let mut limits = vec![PathLimits::new(4, 1); CHAINS];
            limits[CHAINS - 1] = PathLimits::new(0, 0);
            builder = builder.chain_limits(limits);
        }
        Self::from_committee(builder.payments(payments).build())
    }

    /// Returns whether each chain is a payment chain.
    fn payment(&self) -> Arc<[bool]> {
        (0..CHAINS as u32)
            .map(|chain| self.committee.config.payment_chain(ChainId::new(chain)))
            .collect()
    }

    pub(super) const fn codec(&self) -> crate::multimmit::types::CodecConfig {
        self.committee.codec()
    }

    /// Certifies the next view, proposing `counts` blocks on each chain.
    pub(super) fn certify(&mut self, counts: [usize; CHAINS]) -> &Certified {
        let view = self.views.len() as u64 + 1;
        let bases = self.tips.last().unwrap().clone();
        let parent = match self.views.last() {
            Some(previous) => previous.history.commitment::<Sha256>(),
            None => genesis_history::<Sha256>(self.committee.config.genesis()),
        };
        let history = Arc::new(TipRecord::at_tips(parent, bases.clone()).unwrap());
        let certified = certify(
            &self.committee,
            view,
            history,
            &bases,
            counts,
            self.payment(),
        );
        self.tips.push(certified.tips(&bases));
        self.views.push(certified);
        self.views.last().unwrap()
    }

    /// Returns view `view`'s leader certified again by votes supporting only `positions` of
    /// each chain's proposal: a weaker L-QC for the same leader.
    #[cfg(test)]
    pub(super) fn weaker(&self, view: usize, positions: [u32; CHAINS]) -> Certified {
        let certified = &self.views[view];
        let leader = certified.lqc.leader().clone();
        let vote = VoteBody::for_leader(
            DigestedLeader::new::<Sha256>(&leader),
            positions
                .iter()
                .map(|position| Position::new(*position))
                .collect(),
            vec![Extension::empty(); CHAINS],
            self.codec(),
        )
        .unwrap();
        let votes = (0..self.codec().view_quorum())
            .map(|signer| {
                self.committee.signers[signer]
                    .sign_vote(vote.clone())
                    .unwrap()
            })
            .collect::<Vec<_>>();
        let lqc = self
            .committee
            .verifier
            .assemble_lqc::<_, Sha256, _>(&mut test_rng(), leader, &votes, &Sequential)
            .unwrap();
        Certified {
            lqc: Arc::new(lqc),
            history: Arc::clone(&certified.history),
            blocks: certified.blocks.clone(),
            payment: Arc::clone(&certified.payment),
        }
    }

    /// Returns view `view`'s proof with one byte of its certificate changed so that it still
    /// decodes for the same leader but fails to verify.
    #[cfg(test)]
    pub(super) fn forged(&self, view: usize) -> Certified {
        use commonware_codec::{Decode as _, Encode as _};
        let certified = &self.views[view];
        let encoded = certified.lqc.encode().to_vec();
        let verifier = &self.committee.verifier;
        for offset in (0..encoded.len()).rev() {
            let mut bytes = encoded.clone();
            bytes[offset] ^= 1;
            let Ok(lqc) = Lqc::<S, D>::decode_cfg(Bytes::from(bytes), &self.codec()) else {
                continue;
            };
            if lqc.leader() != certified.lqc.leader()
                || verifier
                    .verify_lqc::<_, Sha256, _>(&mut test_rng(), &lqc, &Sequential)
                    .is_some()
            {
                continue;
            }
            return Certified {
                lqc: Arc::new(lqc),
                history: Arc::clone(&certified.history),
                blocks: certified.blocks.clone(),
                payment: Arc::clone(&certified.payment),
            };
        }
        panic!(
            "some single-byte change must leave the certificate decodable for the same leader but invalid"
        );
    }

    /// Reports `certified`'s proof to `mailbox` with its own history record.
    #[cfg(test)]
    pub(super) fn prove_certified(&self, mailbox: &TestMailbox, certified: &Certified) {
        let mut reporter = mailbox.clone();
        assert_eq!(
            reporter.report(certified.proven(self.codec(), vec![Arc::clone(&certified.history)])),
            Feedback::Ok
        );
    }

    /// Returns every block certified so far, in delivery order.
    pub(super) fn ordered(&self) -> Vec<Arc<TestBlock>> {
        self.views.iter().flat_map(Certified::ordered).collect()
    }

    /// Reports view `view`'s proof (zero-based) to `mailbox` with its own history record.
    pub(super) fn prove(&self, mailbox: &TestMailbox, view: usize) {
        let certified = &self.views[view];
        let mut reporter = mailbox.clone();
        assert_eq!(
            reporter.report(certified.proven(self.codec(), vec![Arc::clone(&certified.history)])),
            Feedback::Ok
        );
    }

    /// Reports view `view`'s proof without any record.
    pub(super) fn prove_bare(&self, mailbox: &TestMailbox, view: usize) {
        let certified = &self.views[view];
        let mut reporter = mailbox.clone();
        assert_eq!(
            reporter.report(certified.proven(self.codec(), Vec::new())),
            Feedback::Ok
        );
    }

    /// Stages every block of view `view` on `mailbox`.
    pub(super) async fn stage(&self, mailbox: &TestMailbox, view: usize) {
        for block in self.views[view].blocks.iter().flatten() {
            mailbox.put_block(Arc::clone(block)).await.unwrap();
        }
    }
}

/// Certifies view `view`: `counts` new blocks above `bases`, every vote supporting all of them.
///
/// A payment chain (`d = 0`) proposes no payloads. Its proposal anchors at a DA certificate of its
/// newest block, so its tip jumps there.
fn certify(
    committee: &Committee<S>,
    view: u64,
    history: Arc<TipRecord<D>>,
    bases: &[BlockRef<D>],
    counts: [usize; CHAINS],
    payment: Arc<[bool]>,
) -> Certified {
    let epoch = committee.config.epoch();
    let mut blocks = Vec::with_capacity(CHAINS);
    let mut proposals = Vec::with_capacity(CHAINS);

    // Build each chain's blocks above its base, and the proposal that carries them.
    for (chain, (base, count)) in bases.iter().zip(counts).enumerate() {
        let id = ChainId::new(chain as u32);
        let mut parent = base.digest();
        let mut chain_blocks = Vec::with_capacity(count);
        let mut payloads = Vec::with_capacity(count);
        for offset in 0..count {
            let height = base.height().get() + offset as u64 + 1;
            let body = TestBody(view * 1_000 + chain as u64 * 100 + height);
            payloads.push(body.digest());
            let header =
                TransactionBlockHeader::new(epoch, id, Height::new(height), parent, body.digest())
                    .unwrap();
            let block = Arc::new(TransactionBlock::new(header, body).unwrap());
            parent = block.reference().digest();
            chain_blocks.push(block);
        }
        let anchor = match chain_blocks.last() {
            Some(tip) if payment[chain] => {
                payloads.clear();
                Anchor::Certificate(committee.da_certificate(tip.header().clone()))
            }
            _ => Anchor::Tip(*base),
        };
        proposals.push(
            ChainProposal::new(id, anchor, payloads, committee.codec().pipeline_depth()).unwrap(),
        );
        blocks.push(chain_blocks);
    }
    let leader = LeaderBlock::new(
        Round::new(epoch, View::new(view)),
        committee.config.genesis().vqc(),
        history.commitment::<Sha256>(),
        proposals,
        committee.codec(),
    )
    .unwrap();

    // A quorum votes for every proposed block. A payment chain's vote stays at position zero,
    // since its proposal carries no payloads.
    let positions = blocks
        .iter()
        .zip(payment.iter())
        .map(|(chain, payment)| Position::new(if *payment { 0 } else { chain.len() as u32 }))
        .collect();
    let vote = VoteBody::for_leader(
        DigestedLeader::new::<Sha256>(&leader),
        positions,
        vec![Extension::empty(); CHAINS],
        committee.codec(),
    )
    .unwrap();
    let votes = (0..committee.codec().view_quorum())
        .map(|signer| committee.signers[signer].sign_vote(vote.clone()).unwrap())
        .collect::<Vec<_>>();
    let lqc = committee
        .verifier
        .assemble_lqc::<_, Sha256, _>(&mut test_rng(), leader, &votes, &Sequential)
        .unwrap();
    Certified {
        lqc: Arc::new(lqc),
        history,
        blocks,
        payment,
    }
}

/// Marshals over a simulated network.
pub(super) struct Harness<C: Fixture = S> {
    /// Runtime context every node derives from.
    pub(super) context: deterministic::Context,
    /// The simulated network.
    pub(super) oracle: simulated::Oracle<ed25519::PublicKey, deterministic::Context>,
    /// The scripted consensus every node follows.
    pub(super) script: Script<C>,
    /// Network identity of each node.
    identities: Vec<ed25519::PublicKey>,
    /// Each node's application, kept across restarts.
    pub(super) applications: Vec<Application>,
    /// Each node's running marshal, `None` while stopped.
    pub(super) nodes: Vec<Option<Node<C>>>,
    /// Starts of each node so far. The count labels its runtime contexts.
    launches: Vec<usize>,
    /// Nodes that corrupt every response they serve.
    corrupt: Vec<bool>,
    /// Nodes that order without the epoch's payment chains.
    ordinary: Vec<bool>,
    /// The peer proofs each node turns away, kept across restarts.
    refusals: Vec<ProofRefusal>,
    /// Resource bounds every node starts with.
    pub(super) limits: Limits,
}

impl Harness {
    pub(super) async fn new(context: deterministic::Context, seed: u64, nodes: usize) -> Self {
        Self::with_script(context, Script::new(seed), nodes).await
    }

    /// Runs the [payment scenario](Script::with_payments) on `nodes` nodes.
    pub(super) async fn with_payments(
        context: deterministic::Context,
        seed: u64,
        nodes: usize,
    ) -> Self {
        Self::with_script(context, Script::with_payments(seed), nodes).await
    }
}

impl<C: Fixture> Harness<C> {
    pub(super) async fn with_script(
        context: deterministic::Context,
        script: Script<C>,
        nodes: usize,
    ) -> Self {
        let identities = script.committee.identities[..nodes].to_vec();
        let oracle = start_network(&context, identities.clone(), 4 * 1024 * 1024).await;
        link_all(&oracle, &identities).await;
        Self::on_network(context, script, oracle, identities)
    }

    pub(super) fn on_network(
        context: deterministic::Context,
        script: Script<C>,
        oracle: simulated::Oracle<ed25519::PublicKey, deterministic::Context>,
        identities: Vec<ed25519::PublicKey>,
    ) -> Self {
        let nodes = identities.len();
        let mut limits = Limits::for_block_bytes(NZUsize!(64 * 1024));
        limits.blocks_per_segment = NZU64!(8);
        limits.proofs_per_segment = NZU64!(8);
        limits.write_buffer = NZUsize!(4096);
        limits.replay_buffer = NZUsize!(4096);
        Self {
            context,
            oracle,
            identities,
            script,
            applications: (0..nodes).map(|_| Application::new(true)).collect(),
            nodes: (0..nodes).map(|_| None).collect(),
            launches: vec![0; nodes],
            corrupt: vec![false; nodes],
            ordinary: vec![false; nodes],
            refusals: (0..nodes).map(|_| ProofRefusal::default()).collect(),
            limits,
        }
    }

    /// Starts node `index`.
    pub(super) async fn start(&mut self, index: usize) {
        self.try_start(index).await.unwrap();
    }

    /// Starts node `index`, returning the error if marshal fails to open.
    pub(super) async fn try_start(
        &mut self,
        index: usize,
    ) -> Result<(), crate::multimmit::marshal::OpenError> {
        assert!(
            self.nodes[index].is_none(),
            "node must be stopped before it starts"
        );
        let launch = self.launches[index];
        self.launches[index] += 1;
        let context = self
            .context
            .child("node")
            .with_attribute("index", index)
            .with_attribute("launch", launch);
        let identity = self.identities[index].clone();
        let control = self.oracle.control(identity.clone());
        let resolver_network = control
            .register(RESOLVER_CHANNEL, BOUNDED_QUOTA)
            .await
            .unwrap();
        let broadcast_network = control
            .register(BROADCAST_CHANNEL, BOUNDED_QUOTA)
            .await
            .unwrap();
        let (broadcast_engine, buffer) = buffered::Engine::new(
            context.child("broadcast"),
            buffered::Config {
                name: identity.clone(),
                mailbox_size: NZUsize!(64),
                deque_size: 16,
                priority: false,
                codec_config: (),
                peer_provider: self.oracle.manager(),
                blocker: control.clone(),
                strategy: Sequential,
            },
        );
        let mut protocol = self.script.committee.config.clone();
        if self.ordinary[index] {
            let parameters =
                Arc::unwrap_or_clone(Arc::clone(protocol.parameters())).with_payments(false);
            protocol = Protocol::from_parameters(Arc::new(parameters), protocol.genesis().clone())
                .unwrap();
        }
        let config = Config::new(
            &protocol,
            format!("marshal_{}_{index}", protocol.epoch().get()),
            CacheRef::new(NZU16!(1024), NZUsize!(8)),
            (),
        )
        .with_limits(self.limits);
        let opens = Gates::default();
        let reads = Gates::default();
        let (service, bridge) = open::<_, Sha256, C, TestBody, ed25519::PublicKey>(
            DelayedOpenContext {
                inner: DelayedReadContext {
                    inner: context.child("marshal"),
                    pending: reads.clone(),
                },
                pending: opens.clone(),
            },
            config,
            buffer.clone(),
        )
        .await?;
        let broadcast = broadcast_engine.start(broadcast_network);
        let verifier = VerificationGate::default();
        let (resolver_engine, resolver) = p2p::Engine::new(
            context.child("resolver"),
            p2p::Config {
                peer_provider: self.oracle.manager(),
                blocker: control,
                consumer: Receiving {
                    bridge: bridge.clone(),
                    codec: protocol.codec_config(),
                    refusal: self.refusals[index].clone(),
                },
                producer: Serving {
                    bridge: bridge.clone(),
                    corrupt: self.corrupt[index].then(|| Arc::new(context.child("serving"))),
                },
                mailbox_size: NZUsize!(256),
                me: Some(identity),
                fetch_timeout: NZDuration!(Duration::from_millis(100)),
                fetch_retry_delay: Duration::from_millis(20),
                priority_requests: false,
                priority_responses: false,
            },
        );
        let resolver_handle = resolver_engine.start(resolver_network);
        let (mailbox, marshal) = service.start(
            resolver,
            Verifier(self.script.committee.verifier.clone(), verifier.clone()),
            self.applications[index].clone(),
        );
        self.nodes[index] = Some(Node {
            bridge,
            verifier,
            opens,
            #[cfg(test)]
            reads,
            mailbox,
            #[cfg(test)]
            buffer,
            marshal,
            resolver: resolver_handle,
            broadcast,
        });
        Ok(())
    }

    /// Makes node `index` order without the payment chains from its next start, as a node
    /// configured unlike its peers would.
    #[cfg(test)]
    pub(super) fn order_without_payments(&mut self, index: usize) {
        self.ordinary[index] = true;
    }

    /// Makes node `index` corrupt every response it serves from its next start.
    #[cfg(test)]
    pub(super) fn corrupt(&mut self, index: usize) {
        self.corrupt[index] = true;
    }

    /// Makes node `index` turn away peer proofs of `id` from now on, across restarts, or none
    /// when `None`.
    pub(super) fn refuse_proofs(&self, index: usize, id: Option<CertificateId<D>>) {
        self.refusals[index].set(id);
    }

    /// Returns how many peer proofs node `index` has turned away.
    #[cfg(test)]
    pub(super) fn refused_proofs(&self, index: usize) -> usize {
        self.refusals[index].refused()
    }

    /// Returns the (blocker, blocked) pairs of peers blocked so far.
    #[cfg(test)]
    pub(super) async fn blocked(&self) -> Vec<(ed25519::PublicKey, ed25519::PublicKey)> {
        self.oracle.blocked().await.unwrap()
    }

    /// Returns node `index`'s identity.
    #[cfg(test)]
    pub(super) fn identity(&self, index: usize) -> ed25519::PublicKey {
        self.identities[index].clone()
    }

    pub(super) fn mailbox(&self, index: usize) -> TestMailbox<C> {
        self.nodes[index]
            .as_ref()
            .expect("node must be running")
            .mailbox
            .clone()
    }

    /// Stops node `index` abruptly, as a crash would.
    pub(super) async fn crash(&mut self, index: usize) {
        let mut node = self.nodes[index].take().expect("node must be running");
        node.marshal.abort();
        let _ = node.marshal.join().await;
        node.resolver.abort();
        node.broadcast.abort();
        let _ = node.resolver.await;
        let _ = node.broadcast.await;
        self.applications[index].forget_pending();
    }

    /// Waits until node `index` delivered at least `count` updates and returns them.
    pub(super) async fn wait_delivered(&self, index: usize, count: usize) -> Vec<Delivered> {
        for _ in 0..WAIT_STEPS {
            let delivered = self.applications[index].delivered();
            if delivered.len() >= count {
                return delivered;
            }
            self.context.sleep(WAIT_STEP).await;
        }
        panic!(
            "node {index} must deliver {count} updates but delivered {}",
            self.applications[index].delivered().len()
        );
    }

    /// Waits until node `index`'s progress satisfies `predicate`.
    pub(super) async fn wait_progress(
        &self,
        index: usize,
        predicate: impl Fn(&MarshalProgress<D>) -> bool,
    ) -> MarshalProgress<D> {
        let mut last = None;
        for _ in 0..WAIT_STEPS {
            if let Ok(progress) = self.mailbox(index).progress().await {
                if predicate(&progress) {
                    return progress;
                }
                last = Some(progress);
            }
            self.context.sleep(WAIT_STEP).await;
        }
        panic!("node {index} must reach the expected progress, last saw {last:?}");
    }

    /// Broadcasts `block` from node `index` to every peer.
    #[cfg(test)]
    pub(super) fn broadcast(&self, index: usize, block: &Arc<TestBlock>) {
        use commonware_broadcast::Broadcaster as _;
        let buffer = self.nodes[index]
            .as_ref()
            .expect("node must be running")
            .buffer
            .clone();
        let _ = buffer.broadcast(
            commonware_p2p::Recipients::All,
            commonware_cryptography::Digested::precomputed(
                Arc::clone(block),
                block.reference().digest(),
            ),
        );
    }

    /// Lets the network and marshals run for `duration`.
    pub(super) async fn settle(&self, duration: Duration) {
        self.context.sleep(duration).await;
    }
}

/// Returns the references of `blocks`.
pub(super) fn references(blocks: &[Arc<TestBlock>]) -> Vec<BlockRef<D>> {
    blocks.iter().map(|block| block.reference()).collect()
}

/// Returns the references and indices of `delivered`.
pub(super) fn stream(delivered: &[Delivered]) -> Vec<(u64, BlockRef<D>)> {
    delivered
        .iter()
        .map(|update| (update.index.get(), update.block.reference()))
        .collect()
}

/// Returns `blocks` numbered from `first`.
pub(super) fn numbered(first: u64, blocks: &[Arc<TestBlock>]) -> Vec<(u64, BlockRef<D>)> {
    (first..).zip(references(blocks)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_cryptography::Hasher as _;

    fn ids() -> (CertificateId<D>, CertificateId<D>) {
        (
            CertificateId::new(Sha256::hash(&[b"fetched".as_slice()])),
            CertificateId::new(Sha256::hash(&[b"other".as_slice()])),
        )
    }

    #[test]
    fn a_pause_for_a_certificate_holds_only_its_verification() {
        let (id, other) = ids();
        let gate = VerificationGate::default();
        let _release = gate.pause_for(id);
        assert!(gate.start(other).is_none());
        assert!(gate.start(id).is_some());
        assert!(gate.start(id).is_none());
        assert_eq!((gate.started_for(&id), gate.started_for(&other)), (2, 1));
        assert_eq!(gate.started(), 3);
    }

    #[test]
    fn a_refusal_turns_away_only_proofs_of_its_certificate() {
        let (id, other) = ids();
        let refusal = ProofRefusal::default();
        assert!(!refusal.active());
        assert!(!refusal.refuses(id));
        refusal.set(Some(id));
        assert!(refusal.active());
        assert!(!refusal.refuses(other));
        assert!(refusal.refuses(id));
        refusal.set(None);
        assert!(!refusal.refuses(id));
        assert_eq!(refusal.refused(), 1);
    }

    fn dummy_block(height: u64) -> Arc<TestBlock> {
        let body = TestBody(height);
        let parent = Sha256::hash(&[&height.to_le_bytes()]);
        let header = TransactionBlockHeader::new(
            crate::types::Epoch::zero(),
            ChainId::new(0),
            Height::new(height),
            parent,
            body.digest(),
        )
        .unwrap();
        Arc::new(TransactionBlock::new(header, body).unwrap())
    }

    #[test]
    fn retire_floor_drops_pre_floor_prefix_without_acknowledging() {
        let poll_once = |waiter: &mut commonware_utils::acknowledgement::ExactWaiter| {
            futures::executor::block_on(async { futures::poll!(waiter) })
        };
        let mut app = Application::new(false);
        app.hold_boundaries(true);
        let r0 = Sha256::hash(&[b"record-0".as_slice()]);
        let r1 = Sha256::hash(&[b"record-1".as_slice()]);

        let (ack_r0, mut wait_r0) = Exact::handle();
        let (ack_1, mut wait_1) = Exact::handle();
        let (ack_2, mut wait_2) = Exact::handle();
        let (ack_r1, mut wait_r1) = Exact::handle();
        let (ack_4, mut wait_4) = Exact::handle();
        let (ack_5, mut wait_5) = Exact::handle();

        app.report(Update::Boundary {
            through: OutputIndex::new(0),
            record: r0,
            acknowledgement: ack_r0,
        });
        app.report(Update::Block {
            index: OutputIndex::new(1),
            block: dummy_block(1),
            acknowledgement: ack_1,
        });
        assert_eq!(app.acknowledge_next(), Some(OutputIndex::new(1)));
        assert!(matches!(
            poll_once(&mut wait_1),
            std::task::Poll::Ready(Ok(()))
        ));
        app.report(Update::Block {
            index: OutputIndex::new(2),
            block: dummy_block(2),
            acknowledgement: ack_2,
        });
        app.report(Update::Boundary {
            through: OutputIndex::new(3),
            record: r1,
            acknowledgement: ack_r1,
        });
        app.report(Update::Block {
            index: OutputIndex::new(4),
            block: dummy_block(4),
            acknowledgement: ack_4,
        });
        app.report(Update::Block {
            index: OutputIndex::new(5),
            block: dummy_block(5),
            acknowledgement: ack_5,
        });

        let retired = app.retire_floor(OutputIndex::new(3), r0);
        assert_eq!(
            retired
                .delivered
                .iter()
                .map(|u| u.index.get())
                .collect::<Vec<_>>(),
            vec![1, 2]
        );
        assert_eq!(retired.pending, vec![OutputIndex::new(2)]);
        assert_eq!(
            retired.boundaries,
            vec![Closed {
                through: OutputIndex::new(0),
                record: r0,
                after: 0,
            }]
        );
        assert!(matches!(
            poll_once(&mut wait_r0),
            std::task::Poll::Ready(Err(_))
        ));
        assert!(matches!(
            poll_once(&mut wait_2),
            std::task::Poll::Ready(Err(_))
        ));
        assert!(poll_once(&mut wait_r1).is_pending());
        assert!(poll_once(&mut wait_4).is_pending());
        assert!(poll_once(&mut wait_5).is_pending());

        assert_eq!(
            app.delivered()
                .iter()
                .map(|u| u.index.get())
                .collect::<Vec<_>>(),
            vec![4, 5]
        );
        assert_eq!(
            app.boundaries(),
            vec![Closed {
                through: OutputIndex::new(3),
                record: r1,
                after: 0,
            }]
        );
        assert!(app.release_boundary());
        assert!(matches!(
            poll_once(&mut wait_r1),
            std::task::Poll::Ready(Ok(()))
        ));
        assert!(!app.release_boundary());
        assert_eq!(app.acknowledge_next(), Some(OutputIndex::new(4)));
        assert_eq!(app.acknowledge_next(), Some(OutputIndex::new(5)));
        assert_eq!(app.acknowledge_next(), None);
        assert!(matches!(
            poll_once(&mut wait_4),
            std::task::Poll::Ready(Ok(()))
        ));
        assert!(matches!(
            poll_once(&mut wait_5),
            std::task::Poll::Ready(Ok(()))
        ));
    }

    #[test]
    fn retire_floor_keeps_above_floor_duplicates_rewinds_and_repeated_boundaries() {
        let mut app = Application::new(false);
        let r0 = Sha256::hash(&[b"record-0".as_slice()]);
        let r1 = Sha256::hash(&[b"record-1".as_slice()]);

        let report_block = |app: &mut Application, index: u64| {
            let (acknowledgement, _waiter) = Exact::handle();
            app.report(Update::Block {
                index: OutputIndex::new(index),
                block: dummy_block(index),
                acknowledgement,
            });
        };
        let report_boundary = |app: &mut Application, through: u64, record: D| {
            let (acknowledgement, _waiter) = Exact::handle();
            app.report(Update::Boundary {
                through: OutputIndex::new(through),
                record,
                acknowledgement,
            });
        };

        report_boundary(&mut app, 0, r0);
        for index in [1, 2, 3] {
            report_block(&mut app, index);
        }
        report_boundary(&mut app, 3, r1);
        for index in [4, 5] {
            report_block(&mut app, index);
        }
        report_boundary(&mut app, 3, r1);
        for index in [4, 2] {
            report_block(&mut app, index);
        }

        let retired = app.retire_floor(OutputIndex::new(3), r0);
        assert_eq!(
            retired
                .delivered
                .iter()
                .map(|u| u.index.get())
                .collect::<Vec<_>>(),
            vec![1, 2, 3]
        );
        assert_eq!(
            retired.pending,
            vec![
                OutputIndex::new(1),
                OutputIndex::new(2),
                OutputIndex::new(3),
            ]
        );
        assert_eq!(retired.boundaries.len(), 1);
        assert_eq!(
            app.delivered()
                .iter()
                .map(|u| u.index.get())
                .collect::<Vec<_>>(),
            vec![4, 5, 4, 2]
        );
        assert_eq!(
            app.boundaries(),
            vec![
                Closed {
                    through: OutputIndex::new(3),
                    record: r1,
                    after: 0,
                },
                Closed {
                    through: OutputIndex::new(3),
                    record: r1,
                    after: 2,
                },
            ]
        );
        let remaining_pending: Vec<u64> = std::iter::from_fn(|| app.acknowledge_next())
            .map(|i| i.get())
            .collect();
        assert_eq!(remaining_pending, vec![4, 5, 4, 2]);

        // Duplicate pre-floor boundary and empty-view floor stop after the floor's own record.
        app.clear();
        report_boundary(&mut app, 0, r0);
        report_boundary(&mut app, 0, r0);
        report_boundary(&mut app, 0, r1);
        let retired = app.retire_floor(OutputIndex::new(0), r0);
        assert_eq!(retired.boundaries.len(), 1);
        assert_eq!(
            app.boundaries(),
            vec![
                Closed {
                    through: OutputIndex::new(0),
                    record: r0,
                    after: 0,
                },
                Closed {
                    through: OutputIndex::new(0),
                    record: r1,
                    after: 0,
                },
            ]
        );
    }

    #[test]
    #[should_panic(expected = "post-floor boundary must follow retired blocks")]
    fn retire_floor_rejects_post_floor_boundary_before_retired_block() {
        let mut app = Application::new(false);
        let r0 = Sha256::hash(&[b"record-0".as_slice()]);
        let r1 = Sha256::hash(&[b"record-1".as_slice()]);
        let (ack_b, _wait_b) = Exact::handle();
        let (ack_1, _wait_1) = Exact::handle();
        app.report(Update::Boundary {
            through: OutputIndex::new(3),
            record: r1,
            acknowledgement: ack_b,
        });
        app.report(Update::Block {
            index: OutputIndex::new(1),
            block: dummy_block(1),
            acknowledgement: ack_1,
        });
        let _ = app.retire_floor(OutputIndex::new(3), r0);
    }

    #[test]
    fn retire_floor_retains_held_duplicate_after_unheld_floor_record() {
        let poll_once = |waiter: &mut commonware_utils::acknowledgement::ExactWaiter| {
            futures::executor::block_on(async { futures::poll!(waiter) })
        };
        let mut app = Application::new(false);
        let r0 = Sha256::hash(&[b"record-0".as_slice()]);
        let r1 = Sha256::hash(&[b"record-1".as_slice()]);

        // First r0 is unheld and auto-acknowledged; second r0 and r1 are held.
        let (ack_first, mut wait_first) = Exact::handle();
        app.report(Update::Boundary {
            through: OutputIndex::new(0),
            record: r0,
            acknowledgement: ack_first,
        });
        assert!(matches!(
            poll_once(&mut wait_first),
            std::task::Poll::Ready(Ok(()))
        ));

        app.hold_boundaries(true);
        let (ack_second, mut wait_second) = Exact::handle();
        let (ack_r1, mut wait_r1) = Exact::handle();
        app.report(Update::Boundary {
            through: OutputIndex::new(0),
            record: r0,
            acknowledgement: ack_second,
        });
        app.report(Update::Boundary {
            through: OutputIndex::new(0),
            record: r1,
            acknowledgement: ack_r1,
        });

        // Only the first (unheld) r0 is retired; the retained second r0 stays pending in held.
        let retired = app.retire_floor(OutputIndex::new(0), r0);
        assert_eq!(
            retired.boundaries,
            vec![Closed {
                through: OutputIndex::new(0),
                record: r0,
                after: 0,
            }]
        );
        assert_eq!(
            app.boundaries(),
            vec![
                Closed {
                    through: OutputIndex::new(0),
                    record: r0,
                    after: 0,
                },
                Closed {
                    through: OutputIndex::new(0),
                    record: r1,
                    after: 0,
                },
            ]
        );
        assert!(poll_once(&mut wait_second).is_pending());
        assert!(poll_once(&mut wait_r1).is_pending());

        // A second retirement uses the re-indexed held positions, dropping the retained r0 while
        // leaving r1 pending and releasable.
        let retired_again = app.retire_floor(OutputIndex::new(0), r0);
        assert_eq!(retired_again.boundaries.len(), 1);
        assert!(matches!(
            poll_once(&mut wait_second),
            std::task::Poll::Ready(Err(_))
        ));
        assert!(poll_once(&mut wait_r1).is_pending());
        assert!(app.release_boundary());
        assert!(matches!(
            poll_once(&mut wait_r1),
            std::task::Poll::Ready(Ok(()))
        ));
        assert!(!app.release_boundary());
    }
}
