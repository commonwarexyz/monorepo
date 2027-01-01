//! One producer chain's data-availability eligibility, run on its own task.
//!
//! Each validator runs one chain plane per producer chain. The voter routes a block to its chain's
//! plane once the machine has assigned its observation identity and recorded its ancestry. The
//! plane stores the block, runs application validation on the shared pool, and offers the
//! contiguous eligible run above the certified anchor. The machine alone detects forks and records
//! the durable one-vote-per-height DA choice. The plane only validates and offers.
//!
//! ```text
//! voter                                        chain plane
//!   |-- observe(block) --------------------------->| store block, schedule validation
//!   |                                              | run Automaton::verify on the shared pool
//!   |-- anchor_advanced(anchor) ------------------>| settle blocks, cancel their validations
//!   |-- chosen(choices) -------------------------->| replace the eligibility read-copy
//!   |<------------------ DaVotesOffer(run) --------| offer the contiguous eligible run
//! ```
//!
//! The plane holds only volatile state. After a restart the voter starts fresh planes seeded with
//! the certified anchors and durable choices, and blocks refill from re-observed gossip.
//!
//! The voter never blocks on a plane. The mailbox marks a block at or below the latest anchor it
//! sent as settled, since the plane would settle it on arrival. Commands beyond `mailbox_size` wait
//! in a [`PlaneOverflow`]. It drops settled blocks and keeps only what the plane would still act
//! on: the latest reconfiguration and choices, the anchors that still advance the plane, and the
//! observed blocks above them. Its size depends only on the unsettled blocks the machine routes to
//! the chain, so a long stall or replayed settled blocks cannot grow it.

use super::actor::ChainUpdate;
use crate::{
    Automaton,
    multimmit::{
        machine::{
            BlockValidity, ChainEligibility, DaChoice, Generation, ObservedBlock,
            ValidationCompletion, ValidationId, ValidatorAnchor, ValidatorCommand,
        },
        scheme::Scheme,
        types::{BlockRef, ChainId, Context},
    },
    types::Height,
};
use commonware_actor::{
    Feedback,
    mailbox::{self, Overflow, Policy},
};
use commonware_cryptography::{Digest, Hasher};
use commonware_macros::select_loop;
use commonware_runtime::{
    Clock, ContextCell, Handle, Metrics, Spawner, spawn_cell,
    telemetry::metrics::{Counter, Histogram, HistogramExt as _},
};
use commonware_utils::futures::{AbortablePool, Aborter};
use std::{
    collections::{BTreeMap, VecDeque},
    num::NonZeroUsize,
    ops::ControlFlow,
    time::SystemTime,
};

/// A command from the voter to one chain plane.
///
/// The machine authenticates, orders, and identity-stamps every block before it crosses this
/// boundary, so the plane never re-derives a protocol fact.
enum ChainPlaneCommand<S: Scheme, D: Digest> {
    /// A command the machine issued for this chain.
    Validator(ValidatorCommand<S, D>),
    /// A new process generation began, so the plane drops volatile state and re-seeds the anchor.
    Reconfigure(Reconfiguration<D>),
    /// A block at or below the latest anchor sent. The plane settles such a block on arrival.
    ///
    /// The mailbox sends this in place of the block so the plane still wakes, and a full queue
    /// drops it without retaining the block.
    Settled,
}

/// The process generation and certified anchor a plane restarts from.
struct Reconfiguration<D: Digest> {
    generation: Generation,
    anchor: ValidatorAnchor<D>,
}

impl<S: Scheme, D: Digest> Policy for ChainPlaneCommand<S, D> {
    type Overflow = PlaneOverflow<S, D>;

    fn handle(overflow: &mut Self::Overflow, message: Self) {
        overflow.push(message);
    }
}

/// The commands waiting behind a full plane queue, reduced to what the plane would still act on.
///
/// The plane settles blocks through its certified anchor. A refresh at the same tip can
/// extend a branch's history without changing the settled height.
///
/// - A reconfiguration discards every command queued before it.
/// - A refresh at the exact queued tip adds missing or longer prefixes. Other anchors at or
///   below that height are dropped. A higher anchor replaces the one on its side of the
///   queued choices and drops the observed blocks it settles.
/// - New choices replace the queued choices, and the highest anchor queued so far moves ahead of
///   them.
/// - An observed block at or below the highest queued anchor is dropped.
///
/// It delivers the reconfiguration, the anchor queued before the choices, the choices, the anchor
/// queued after them, and then the observed blocks in arrival order. The choices keep their place
/// relative to the anchors because the plane derives its DA-choice cursor from the anchor current
/// when they apply.
///
/// Every retained block sits above every queued anchor, so reordering it after the anchors and
/// choices changes nothing. Draining the overflow therefore leaves the plane in the state the full
/// command sequence would have, and a dropped block is one the plane settles before it could
/// matter.
///
/// # Bound
///
/// The overflow holds at most four control commands: a reconfiguration, two anchors, and one set
/// of choices. Its other entries are observed blocks above the mailbox watermark and above every
/// queued anchor. The watermark turns a block at or below the latest anchor sent into
/// [`ChainPlaneCommand::Settled`], and the overflow drops that marker, so settled blocks the
/// machine replays never accumulate. A later queued anchor drops the blocks it settles.
///
/// The machine routes a block once while it retains it, and retains it until the chain's certified
/// anchor passes it, reporting that advance in the same step. The retained blocks are therefore at
/// most the machine's retained blocks for the chain. The machine's artifact cache bounds those
/// however long the plane stalls.
pub(crate) struct PlaneOverflow<S: Scheme, D: Digest> {
    /// The latest queued reconfiguration.
    reconfiguration: Option<Reconfiguration<D>>,
    /// The highest anchor queued before the queued choices, or with no choices queued.
    anchor: Option<ValidatorAnchor<D>>,
    /// The latest queued choices.
    choices: Option<Vec<DaChoice<D>>>,
    /// The highest anchor queued after the queued choices.
    anchor_after_choices: Option<ValidatorAnchor<D>>,
    /// Observed blocks above every queued anchor, in arrival order.
    observed: VecDeque<ObservedBlock<S, D>>,
}

impl<S: Scheme, D: Digest> Default for PlaneOverflow<S, D> {
    fn default() -> Self {
        Self {
            reconfiguration: None,
            anchor: None,
            choices: None,
            anchor_after_choices: None,
            observed: VecDeque::new(),
        }
    }
}

impl<S: Scheme, D: Digest> PlaneOverflow<S, D> {
    /// Retains `command` unless the plane would ignore it, dropping what it supersedes.
    fn push(&mut self, command: ChainPlaneCommand<S, D>) {
        match command {
            ChainPlaneCommand::Reconfigure(reconfiguration) => {
                *self = Self::default();
                self.reconfiguration = Some(reconfiguration);
            }
            ChainPlaneCommand::Validator(ValidatorCommand::AnchorAdvanced(anchor)) => {
                if let Some(queued) = self
                    .anchor_after_choices
                    .as_mut()
                    .or(self.anchor.as_mut())
                    .or_else(|| self.reconfiguration.as_mut().map(|r| &mut r.anchor))
                    && anchor.block.height() <= queued.block.height()
                {
                    queued.extend(anchor);
                    return;
                }
                self.observed
                    .retain(|observed| observed.block.header().height() > anchor.block.height());
                if self.choices.is_some() {
                    self.anchor_after_choices = Some(anchor);
                } else {
                    self.anchor = Some(anchor);
                }
            }
            ChainPlaneCommand::Validator(ValidatorCommand::Chosen(choices)) => {
                if let Some(anchor) = self.anchor_after_choices.take() {
                    self.anchor = Some(anchor);
                }
                self.choices = Some(choices);
            }
            ChainPlaneCommand::Validator(ValidatorCommand::Observe(observed)) => {
                if self.settles(observed.block.header().height()) {
                    return;
                }
                self.observed.push_back(observed);
            }
            ChainPlaneCommand::Settled => {}
        }
    }

    /// Returns whether a queued anchor settles `height`. The plane applies queued anchors before
    /// any observed block.
    fn settles(&self, height: Height) -> bool {
        [
            self.reconfiguration.as_ref().map(|r| &r.anchor),
            self.anchor.as_ref(),
            self.anchor_after_choices.as_ref(),
        ]
        .into_iter()
        .flatten()
        .any(|anchor| height <= anchor.block.height())
    }

    /// Removes the next command in delivery order.
    fn pop(&mut self) -> Option<ChainPlaneCommand<S, D>> {
        if let Some(reconfiguration) = self.reconfiguration.take() {
            return Some(ChainPlaneCommand::Reconfigure(reconfiguration));
        }
        if let Some(anchor) = self.anchor.take() {
            return Some(ChainPlaneCommand::Validator(
                ValidatorCommand::AnchorAdvanced(anchor),
            ));
        }
        if let Some(choices) = self.choices.take() {
            return Some(ChainPlaneCommand::Validator(ValidatorCommand::Chosen(
                choices,
            )));
        }
        if let Some(anchor) = self.anchor_after_choices.take() {
            return Some(ChainPlaneCommand::Validator(
                ValidatorCommand::AnchorAdvanced(anchor),
            ));
        }
        self.observed
            .pop_front()
            .map(|observed| ChainPlaneCommand::Validator(ValidatorCommand::Observe(observed)))
    }

    /// Returns a command the queue could not take to the front of the delivery order.
    ///
    /// Every slot ahead of the one it came from is already empty. A returned anchor therefore goes
    /// in the first anchor slot and is still delivered next.
    fn unpop(&mut self, command: ChainPlaneCommand<S, D>) {
        match command {
            ChainPlaneCommand::Reconfigure(reconfiguration) => {
                self.reconfiguration = Some(reconfiguration);
            }
            ChainPlaneCommand::Validator(ValidatorCommand::AnchorAdvanced(anchor)) => {
                self.anchor = Some(anchor);
            }
            ChainPlaneCommand::Validator(ValidatorCommand::Chosen(choices)) => {
                self.choices = Some(choices);
            }
            ChainPlaneCommand::Validator(ValidatorCommand::Observe(observed)) => {
                self.observed.push_front(observed);
            }

            // The overflow never retains one, so none comes back.
            ChainPlaneCommand::Settled => {}
        }
    }
}

impl<S: Scheme, D: Digest> Overflow<ChainPlaneCommand<S, D>> for PlaneOverflow<S, D> {
    fn is_empty(&self) -> bool {
        self.reconfiguration.is_none()
            && self.anchor.is_none()
            && self.choices.is_none()
            && self.anchor_after_choices.is_none()
            && self.observed.is_empty()
    }

    fn drain<F>(&mut self, mut push: F)
    where
        F: FnMut(ChainPlaneCommand<S, D>) -> Option<ChainPlaneCommand<S, D>>,
    {
        while let Some(command) = self.pop() {
            if let Some(command) = push(command) {
                self.unpop(command);
                break;
            }
        }
    }
}

/// Configuration for one chain plane.
pub(crate) struct Config<A, S: Scheme, D: Digest> {
    /// The producer chain this plane serves.
    pub(crate) chain: ChainId,
    /// Validates block payloads.
    pub(crate) automaton: A,
    /// The chain's pipeline window. It bounds the blocks the plane keeps above the anchor and the
    /// blocks one offer carries.
    pub(crate) pipeline_window: usize,
    /// Most application validations in flight at once.
    pub(crate) validation_items: usize,
    /// Most block bytes under validation at once.
    pub(crate) validation_bytes: usize,
    /// Receives eligible-run offers.
    pub(crate) updates: mailbox::Sender<ChainUpdate<S, D>>,
    /// Observes application validation latency.
    pub(crate) latency: Histogram,
    /// Counts blocks the application rejected.
    pub(crate) invalid: Counter,
    /// Counts validations the application could not complete.
    pub(crate) unavailable: Counter,
    /// Commands the queue holds before the rest wait in its [`PlaneOverflow`].
    pub(crate) mailbox_size: NonZeroUsize,
}

/// Commands to one chain plane.
pub(crate) struct Mailbox<S: Scheme, D: Digest> {
    chain: ChainId,
    commands: mailbox::Sender<ChainPlaneCommand<S, D>>,
    sent: SentAnchor,
}

impl<S: Scheme, D: Digest> Mailbox<S, D> {
    /// Returns the producer chain the plane serves.
    pub(crate) const fn chain(&self) -> ChainId {
        self.chain
    }

    /// Records the anchor the plane starts above. That anchor settles every block at or below it.
    pub(crate) const fn started(&mut self, anchor: BlockRef<D>) {
        self.sent = SentAnchor(anchor.height());
    }

    /// Delivers one command the machine issued for this chain. A block the plane would settle on
    /// arrival goes as [`ChainPlaneCommand::Settled`].
    pub(crate) fn command(&mut self, command: ValidatorCommand<S, D>) -> Feedback {
        self.send(ChainPlaneCommand::Validator(command))
    }

    /// Moves the plane to process generation `generation` with certified anchor `anchor`.
    pub(crate) fn reconfigure(
        &mut self,
        generation: Generation,
        anchor: ValidatorAnchor<D>,
    ) -> Feedback {
        self.send(ChainPlaneCommand::Reconfigure(Reconfiguration {
            generation,
            anchor,
        }))
    }

    fn send(&mut self, command: ChainPlaneCommand<S, D>) -> Feedback {
        self.commands.enqueue(self.sent.mark(command))
    }
}

/// The height of the plane's anchor once it applies every command sent so far.
///
/// The plane settles a block at or below its anchor on arrival. The mailbox replaces such a block
/// with [`ChainPlaneCommand::Settled`], and a full queue drops that marker. This watermark keeps
/// settled blocks the machine replays out of a stalled plane's queue.
#[derive(Clone, Copy, Default)]
struct SentAnchor(Height);

impl SentAnchor {
    /// Returns `command`, or [`ChainPlaneCommand::Settled`] for a block the plane would settle on
    /// arrival, recording the anchor the command sets.
    fn mark<S: Scheme, D: Digest>(
        &mut self,
        command: ChainPlaneCommand<S, D>,
    ) -> ChainPlaneCommand<S, D> {
        match &command {
            ChainPlaneCommand::Validator(ValidatorCommand::Observe(observed))
                if observed.block.header().height() <= self.0 =>
            {
                return ChainPlaneCommand::Settled;
            }
            ChainPlaneCommand::Validator(ValidatorCommand::AnchorAdvanced(anchor)) => {
                self.0 = self.0.max(anchor.block.height());
            }
            ChainPlaneCommand::Reconfigure(reconfiguration) => {
                self.0 = reconfiguration.anchor.block.height();
            }
            _ => {}
        }
        command
    }
}

/// One completed application validation and its dispatch time.
struct Verified {
    completion: ValidationCompletion,
    started_at: SystemTime,
}

/// One chain plane before it starts.
pub(crate) struct Actor<E, H, A, S>
where
    E: Clock + Spawner + Metrics,
    H: Hasher,
    A: Automaton<Context = Context<H::Digest>, Digest = H::Digest>,
    S: Scheme,
{
    context: E,
    config: Config<A, S, H::Digest>,
    commands: mailbox::Receiver<ChainPlaneCommand<S, H::Digest>>,
}

impl<E, H, A, S> Actor<E, H, A, S>
where
    E: Clock + Spawner + Metrics,
    H: Hasher,
    A: Automaton<Context = Context<H::Digest>, Digest = H::Digest>,
    S: Scheme,
{
    /// Creates the plane and its command mailbox.
    pub(crate) fn new(
        context: E,
        config: Config<A, S, H::Digest>,
    ) -> (Self, Mailbox<S, H::Digest>) {
        let (commands, receiver) = mailbox::new(context.child("commands"), config.mailbox_size);
        let chain = config.chain;
        (
            Self {
                context,
                config,
                commands: receiver,
            },
            Mailbox {
                chain,
                commands,
                sent: SentAnchor::default(),
            },
        )
    }

    /// Starts the plane in process generation `generation` above certified anchor `anchor`.
    ///
    /// The plane lives until the runtime stops or the voter drops the mailbox, and later
    /// generations reconfigure it.
    pub(crate) fn start(
        self,
        generation: Generation,
        anchor: ValidatorAnchor<H::Digest>,
    ) -> Handle<()> {
        let mut running = self.into_running(generation, anchor);
        spawn_cell!(running.context, running.run())
    }

    fn into_running(
        self,
        generation: Generation,
        anchor: ValidatorAnchor<H::Digest>,
    ) -> Running<E, H, A, S> {
        let Self {
            context,
            config,
            commands,
        } = self;
        let eligibility = ChainEligibility::new(
            config.chain,
            config.pipeline_window as u64,
            config.validation_items,
            config.validation_bytes,
            anchor,
            generation,
        );
        Running {
            context: ContextCell::new(context),
            config,
            commands,
            eligibility,
            last_offer: Vec::new(),
        }
    }
}

/// One running chain plane.
struct Running<E, H, A, S>
where
    E: Clock + Spawner + Metrics,
    H: Hasher,
    A: Automaton<Context = Context<H::Digest>, Digest = H::Digest>,
    S: Scheme,
{
    context: ContextCell<E>,
    config: Config<A, S, H::Digest>,
    commands: mailbox::Receiver<ChainPlaneCommand<S, H::Digest>>,
    eligibility: ChainEligibility<S, H::Digest>,
    /// The last run offered to the voter, to suppress redundant offers.
    last_offer: Vec<BlockRef<H::Digest>>,
}

impl<E, H, A, S> Running<E, H, A, S>
where
    E: Clock + Spawner + Metrics,
    H: Hasher,
    A: Automaton<Context = Context<H::Digest>, Digest = H::Digest>,
    S: Scheme,
{
    /// Drains commands and validation completions until the voter drops the mailbox or the runtime
    /// stops.
    async fn run(mut self) {
        let mut verifies: AbortablePool<'static, Verified> = AbortablePool::default();
        let mut cancels: BTreeMap<ValidationId, Aborter> = BTreeMap::new();
        select_loop! {
            self.context,
            on_stopped => {},
            done = verifies.next_completed() => {
                if let Ok(verified) = done {
                    self.handle_verified(verified, &mut cancels);
                }
            },
            Some(command) = self.commands.recv() else break => {
                self.handle_command(command, &mut verifies, &mut cancels);
            },
            on_end => {
                self.dispatch(&mut verifies, &mut cancels);
                if self.offer().is_break() {
                    break;
                }
            },
        }
    }

    fn handle_command(
        &mut self,
        command: ChainPlaneCommand<S, H::Digest>,
        verifies: &mut AbortablePool<'static, Verified>,
        cancels: &mut BTreeMap<ValidationId, Aborter>,
    ) {
        match command {
            ChainPlaneCommand::Validator(ValidatorCommand::Observe(ObservedBlock {
                id,
                observation,
                block,
                custodied,
            })) => self
                .eligibility
                .observe::<H>(id, observation, block, custodied),
            ChainPlaneCommand::Validator(ValidatorCommand::AnchorAdvanced(anchor)) => {
                for id in self.eligibility.advance_anchor(anchor) {
                    cancels.remove(&id);
                }
            }
            ChainPlaneCommand::Validator(ValidatorCommand::Chosen(choices)) => {
                self.eligibility.note_chosen(choices)
            }
            ChainPlaneCommand::Settled => {}
            ChainPlaneCommand::Reconfigure(Reconfiguration { generation, anchor }) => {
                self.eligibility.reconfigure(generation, anchor);
                cancels.clear();
                *verifies = AbortablePool::default();
                self.last_offer.clear();
            }
        }
    }

    /// Dispatches every ready application validation this chain can start.
    fn dispatch(
        &mut self,
        verifies: &mut AbortablePool<'static, Verified>,
        cancels: &mut BTreeMap<ValidationId, Aborter>,
    ) {
        // Advancing the anchor retires eligibility immediately. A cancelled future
        // still occupies its slot until the pool yields it.
        while verifies.len() < self.config.validation_items
            && let Some(job) = self.eligibility.ready_validation()
        {
            let issued = job.issued();
            let header = job.block_arc().header();
            let context = header.context();
            let commitment = header.body_digest();
            let history = self.eligibility.parent_history(header.parent_ref());
            let mut automaton = self.config.automaton.clone();
            let started_at = self.context.current();
            let aborter = verifies.push(async move {
                let receiver = automaton.verify(context, commitment, history);
                let validity = match receiver.await {
                    Ok(true) => BlockValidity::Valid,
                    Ok(false) => BlockValidity::Invalid,
                    Err(_) => BlockValidity::Unavailable,
                };
                Verified {
                    completion: ValidationCompletion::new(issued, validity),
                    started_at,
                }
            });
            cancels.insert(issued.id(), aborter);
        }
    }

    fn handle_verified(
        &mut self,
        verified: Verified,
        cancels: &mut BTreeMap<ValidationId, Aborter>,
    ) {
        self.config
            .latency
            .observe_between(verified.started_at, self.context.current());
        cancels.remove(&verified.completion.issued().id());
        match self.eligibility.complete_validation(verified.completion) {
            Some(BlockValidity::Invalid) => {
                self.config.invalid.inc();
            }
            Some(BlockValidity::Unavailable) => {
                self.config.unavailable.inc();
            }
            Some(BlockValidity::Valid) | None => {}
        }
    }

    /// Offers the voter this chain's current eligible run, unless it matches the last offer.
    /// Breaks once the voter stops receiving offers.
    fn offer(&mut self) -> ControlFlow<()> {
        let Some(update) = self
            .eligibility
            .offer(self.config.pipeline_window, &mut self.last_offer)
        else {
            return ControlFlow::Continue(());
        };
        if self.config.updates.enqueue(update.into()).accepted() {
            ControlFlow::Continue(())
        } else {
            ControlFlow::Break(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        multimmit::{
            machine::Observation,
            mocks::{FnDsa, MockApplication, keys},
            types::{ArtifactId, Attestation, SignedTransactionBlock, TransactionBlockHeader},
        },
        types::{Epoch, Participant},
    };
    use commonware_codec::types::lazy::Lazy;
    use commonware_cryptography::{Sha256, sha256::Digest as Sha256Digest};
    use commonware_runtime::{
        Runner as _, Supervisor as _, deterministic,
        telemetry::metrics::{MetricsExt as _, histogram},
    };
    use commonware_utils::TestRng;
    use rand::TryRng as _;
    use std::sync::Arc;

    type Command = ChainPlaneCommand<FnDsa, Sha256Digest>;
    type Overflowed = PlaneOverflow<FnDsa, Sha256Digest>;

    /// Producer chain shared by the signed headers and anchor updates.
    const CHAIN: ChainId = ChainId::new(0);

    /// Heights the test plane can admit above its anchor.
    const PIPELINE: u64 = 4;

    fn digest(height: u64, fork: u8) -> Sha256Digest {
        Sha256::hash(&[&height.to_be_bytes(), &[fork]])
    }

    fn header(height: u64, fork: u8) -> TransactionBlockHeader<Sha256Digest> {
        TransactionBlockHeader::new(
            Epoch::new(1),
            CHAIN,
            Height::new(height),
            digest(height - 1, 0),
            digest(height, fork),
        )
        .unwrap()
    }

    fn observe(height: u64, fork: u8, index: u32) -> Command {
        observe_header(header(height, fork), index, false)
    }

    fn observe_header(
        header: TransactionBlockHeader<Sha256Digest>,
        index: u32,
        custodied: bool,
    ) -> Command {
        ChainPlaneCommand::Validator(ValidatorCommand::Observe(ObservedBlock {
            id: ArtifactId::new(header.digest::<Sha256>()),
            observation: Observation::new(0, index),
            block: Arc::new(SignedTransactionBlock::new(
                header,
                Attestation::<FnDsa> {
                    signer: Participant::new(0),
                    signature: Lazy::from(keys::signature(0)),
                },
            )),
            custodied: custodied.then(Vec::new),
        }))
    }

    fn anchor_at(height: u64) -> BlockRef<Sha256Digest> {
        BlockRef::new(CHAIN, Height::new(height), digest(height, 0))
    }

    fn snapshot(height: u64) -> ValidatorAnchor<Sha256Digest> {
        ValidatorAnchor::from_tip(anchor_at(height), anchor_at(0))
    }

    fn anchor(height: u64) -> Command {
        ChainPlaneCommand::Validator(ValidatorCommand::AnchorAdvanced(snapshot(height)))
    }

    fn chosen(heights: impl IntoIterator<Item = u64>) -> Command {
        ChainPlaneCommand::Validator(ValidatorCommand::Chosen(
            heights
                .into_iter()
                .map(|height| {
                    let header = header(height, 0);
                    let block_ref = header.block_ref::<Sha256>();
                    DaChoice::for_test(header, block_ref)
                })
                .collect(),
        ))
    }

    fn reconfigure(generation: u64, height: u64) -> Command {
        ChainPlaneCommand::Reconfigure(Reconfiguration {
            generation: Generation::new(generation),
            anchor: snapshot(height),
        })
    }

    /// Applies `command` to `eligibility` exactly as the running plane does.
    fn apply(eligibility: &mut ChainEligibility<FnDsa, Sha256Digest>, command: Command) {
        match command {
            ChainPlaneCommand::Validator(ValidatorCommand::Observe(observed)) => eligibility
                .observe::<Sha256>(
                    observed.id,
                    observed.observation,
                    observed.block,
                    observed.custodied,
                ),
            ChainPlaneCommand::Validator(ValidatorCommand::AnchorAdvanced(anchor)) => {
                eligibility.advance_anchor(anchor);
            }
            ChainPlaneCommand::Validator(ValidatorCommand::Chosen(choices)) => {
                eligibility.note_chosen(choices);
            }
            ChainPlaneCommand::Reconfigure(Reconfiguration { generation, anchor }) => {
                eligibility.reconfigure(generation, anchor);
            }
            ChainPlaneCommand::Settled => {}
        }
    }

    fn eligibility() -> ChainEligibility<FnDsa, Sha256Digest> {
        ChainEligibility::new(
            CHAIN,
            PIPELINE,
            64,
            1 << 20,
            snapshot(0),
            Generation::new(0),
        )
    }

    /// A command's kind and the height it names, for asserting delivery order.
    #[derive(Debug, PartialEq, Eq)]
    enum Delivered {
        Reconfigure(u64),
        Anchor(u64),
        Chosen(Vec<u64>),
        Observe(u64),
        Settled,
    }

    fn drain_all(overflow: &mut Overflowed) -> Vec<Delivered> {
        let mut delivered = Vec::new();
        overflow.drain(|command| {
            delivered.push(match command {
                ChainPlaneCommand::Reconfigure(reconfiguration) => {
                    Delivered::Reconfigure(reconfiguration.anchor.block.height().get())
                }
                ChainPlaneCommand::Validator(ValidatorCommand::AnchorAdvanced(anchor)) => {
                    Delivered::Anchor(anchor.block.height().get())
                }
                ChainPlaneCommand::Validator(ValidatorCommand::Chosen(choices)) => {
                    Delivered::Chosen(
                        choices
                            .iter()
                            .map(|choice| choice.header().height().get())
                            .collect(),
                    )
                }
                ChainPlaneCommand::Validator(ValidatorCommand::Observe(observed)) => {
                    Delivered::Observe(observed.block.header().height().get())
                }
                ChainPlaneCommand::Settled => Delivered::Settled,
            });
            None
        });
        delivered
    }

    fn control_commands(overflow: &Overflowed) -> usize {
        usize::from(overflow.reconfiguration.is_some())
            + usize::from(overflow.anchor.is_some())
            + usize::from(overflow.choices.is_some())
            + usize::from(overflow.anchor_after_choices.is_some())
    }

    /// Deliver each update immediately or let the plane drain them after a stall.
    fn deliver_anchors(
        stalled: bool,
        anchors: impl IntoIterator<Item = ValidatorAnchor<Sha256Digest>>,
    ) -> ChainEligibility<FnDsa, Sha256Digest> {
        let mut plane = eligibility();
        let mut overflow = Overflowed::default();
        for anchor in anchors {
            let command = ChainPlaneCommand::Validator(ValidatorCommand::AnchorAdvanced(anchor));
            if stalled {
                overflow.push(command);
            } else {
                apply(&mut plane, command);
            }
        }
        while let Some(command) = overflow.pop() {
            apply(&mut plane, command);
        }
        plane
    }

    /// New links can reach the plane while its certified block stays the same.
    #[rstest::rstest]
    #[case::live(false)]
    #[case::overflow(true)]
    fn refresh_preserves_the_rival_and_extends_the_tip(#[case] stalled: bool) {
        // Keep a pending rival at the same height as the certified tip.
        let mut original = snapshot(1);
        let rival = BlockRef::new(CHAIN, Height::new(1), digest(1, 1));
        original.prefixes.insert(
            rival,
            crate::History::anchored([digest(0, 0), rival.digest()]),
        );
        let mut fresh = snapshot(1);
        fresh.prefixes.insert(
            fresh.block,
            crate::History::anchored([digest(0, 0), digest(1, 0)]),
        );

        // The update must work both in delivery order and while the first command is queued.
        let plane = deliver_anchors(stalled, [original, fresh, snapshot(1)]);

        // The rival keeps its own prefix across refreshes.
        let retained = plane.parent_history(rival);
        assert!(retained.is_anchored());
        assert_eq!(
            retained.commitments().as_ref(),
            &[digest(0, 0), rival.digest()]
        );
        assert!(plane.parent_history(anchor_at(1)).is_anchored());
    }

    /// A new link can meet a prefix retained for a different tip at the settled height.
    #[rstest::rstest]
    #[case::shared(true)]
    #[case::unrelated(false)]
    fn rival_refresh_uses_only_an_exact_shared_prefix(
        #[case] shared: bool,
        #[values(false, true)] stalled: bool,
    ) {
        // Recovery knows the certified path and the parent of a custodied block.
        //
        //     G -> B1 -> L2 (certified)
        //          ?  -> R2 -> R3 (custodied) -> R4
        let genesis = digest(0, 0);
        let one = digest(1, 0);
        let tip = BlockRef::new(CHAIN, Height::new(2), digest(2, 1));
        let rival = anchor_at(2);
        let original = ValidatorAnchor {
            block: tip,
            prefixes: [
                (tip, crate::History::anchored([genesis, one, tip.digest()])),
                (rival, crate::History::suffix([rival.digest()])),
            ]
            .into(),
        };

        // The signed R2 arrives after the machine has retired the header of B1.
        let parent = if shared { one } else { digest(1, 1) };
        let refresh = ValidatorAnchor {
            block: tip,
            prefixes: [(rival, crate::History::suffix([parent, rival.digest()]))].into(),
        };
        let mut plane = deliver_anchors(stalled, [original, refresh]);

        // Custody lets R4 dispatch without making the rival eligible for a vote.
        let three = header(3, 1);
        let third = three.digest::<Sha256>();
        let four =
            TransactionBlockHeader::new(Epoch::new(1), CHAIN, Height::new(4), third, digest(4, 1))
                .unwrap();
        apply(&mut plane, observe_header(three, 0, true));
        apply(&mut plane, observe_header(four, 1, false));
        let job = plane.ready_validation().unwrap();
        let path = plane.parent_history(job.block_arc().header().parent_ref());
        let expected = [genesis, parent, rival.digest(), third];
        assert_eq!(
            path.commitments().as_ref(),
            &expected[usize::from(!shared)..]
        );
        assert_eq!(path.is_anchored(), shared);
        assert!(plane.eligible_run(2).run.is_empty());
    }

    #[test]
    fn overflow_stays_bounded_while_the_plane_stalls() {
        let mut overflow = Overflowed::default();
        let mut index = 0;
        for height in PIPELINE + 1..=2_000u64 {
            // The producer runs the pipeline ahead of the certified anchor, an equivocating
            // producer adds a fork at every height, and a late fork of a settled height arrives.
            let certified = height - PIPELINE;
            for command in [
                observe(height, 0, index),
                observe(height, 1, index + 1),
                anchor(certified),
                observe(certified, 2, index + 2),
                chosen(certified + 1..height),
            ] {
                Policy::handle(&mut overflow, command);
                assert!(control_commands(&overflow) <= 4);
                assert!(
                    overflow.observed.len() <= 2 * (PIPELINE as usize + 1),
                    "the overflow must retain only blocks above the newest anchor"
                );
            }
            index += 3;
        }
        assert!(
            overflow
                .observed
                .iter()
                .all(|observed| observed.block.header().height().get() > 2_000 - PIPELINE)
        );
    }

    #[test]
    fn coalescing_keeps_the_latest_choices_and_the_highest_anchor() {
        let mut overflow = Overflowed::default();
        for command in [
            anchor(3),
            chosen([4]),
            anchor(5),
            chosen([6, 7]),
            // An anchor the plane has already passed and a block it settled are dropped.
            anchor(4),
            anchor(7),
            observe(6, 0, 0),
            observe(9, 0, 1),
        ] {
            Policy::handle(&mut overflow, command);
        }
        assert_eq!(
            drain_all(&mut overflow),
            [
                Delivered::Anchor(5),
                Delivered::Chosen(vec![6, 7]),
                Delivered::Anchor(7),
                Delivered::Observe(9),
            ]
        );

        // A reconfiguration supersedes everything before it and lowers the anchor that settles
        // later blocks.
        for command in [
            anchor(8),
            chosen([9]),
            observe(10, 0, 2),
            reconfigure(1, 2),
            observe(3, 0, 3),
            anchor(1),
        ] {
            Policy::handle(&mut overflow, command);
        }
        assert_eq!(
            drain_all(&mut overflow),
            [Delivered::Reconfigure(2), Delivered::Observe(3)]
        );
        assert!(overflow.is_empty());
    }

    /// The plane mailbox's watermark and a bounded ready queue in front of a [`PlaneOverflow`],
    /// refilled after each receive as the actor mailbox does.
    struct Queue {
        sent: SentAnchor,
        ready: VecDeque<Command>,
        overflow: Overflowed,
        capacity: usize,
    }

    impl Queue {
        fn new(capacity: usize) -> Self {
            Self {
                sent: SentAnchor::default(),
                ready: VecDeque::new(),
                overflow: Overflowed::default(),
                capacity,
            }
        }

        fn send(&mut self, command: Command) {
            let command = self.sent.mark(command);
            if self.overflow.is_empty() && self.ready.len() < self.capacity {
                self.ready.push_back(command);
            } else {
                Policy::handle(&mut self.overflow, command);
            }
        }

        fn recv(&mut self) -> Option<Command> {
            self.refill();
            let command = self.ready.pop_front();
            self.refill();
            command
        }

        fn refill(&mut self) {
            let (ready, capacity) = (&mut self.ready, self.capacity);
            self.overflow.drain(|command| {
                if ready.len() < capacity {
                    ready.push_back(command);
                    None
                } else {
                    Some(command)
                }
            });
        }
    }

    /// Returns `seed`'s adversarial command sequence: blocks, forks, and late copies at random
    /// heights, anchors that arrive out of order and below the plane's anchor, choice sets, and
    /// reconfigurations that lower the anchor.
    fn adversarial(seed: u64) -> Vec<Command> {
        let mut rng = TestRng::new(seed);
        let mut draw = |bound: u32| rng.try_next_u32().unwrap() % bound;
        let mut generation = 0;
        (0..48)
            .map(|index| match draw(20) {
                0..=8 => observe(u64::from(draw(12)) + 1, draw(3) as u8, index),
                9..=13 => anchor(u64::from(draw(13))),
                14..=17 => {
                    let low = u64::from(draw(12)) + 1;
                    let high = low + u64::from(draw(6));
                    chosen((low..=high).filter(|height| *height <= 12))
                }
                _ => {
                    generation += 1;
                    reconfigure(generation, u64::from(draw(7)))
                }
            })
            .collect()
    }

    #[test]
    fn drained_overflow_leaves_the_plane_in_the_full_sequence_state() {
        for seed in 0..1_000 {
            // The reference plane applies the full sequence.
            let mut expected = eligibility();
            for command in adversarial(seed) {
                apply(&mut expected, command);
            }

            // The stalled plane receives the same sequence through a small queue.
            let mut rng = TestRng::new(seed ^ 0x5eed);
            let mut queue = Queue::new(rng.try_next_u32().unwrap() as usize % 4 + 1);
            let mut stalled = eligibility();
            for command in adversarial(seed) {
                // The plane falls behind: most sends land before it receives again.
                if rng.try_next_u32().unwrap().is_multiple_of(4)
                    && let Some(received) = queue.recv()
                {
                    apply(&mut stalled, received);
                }
                queue.send(command);
            }
            while let Some(received) = queue.recv() {
                apply(&mut stalled, received);
            }

            // Equal states mean every dropped block was one the plane settles anyway. An
            // unsettled block dropped by the overflow would still be retained in `expected`.
            assert_eq!(
                stalled.snapshot_for_test(),
                expected.snapshot_for_test(),
                "seed {seed}: the drained plane must match the full sequence"
            );
        }
    }

    #[test]
    fn settled_replays_never_queue_behind_a_stalled_plane() {
        let mut queue = Queue::new(1);
        let mut expected = eligibility();
        let mut stalled = eligibility();

        // Applies the command to the reference plane and sends an identical copy.
        let send = |queue: &mut Queue,
                    expected: &mut ChainEligibility<FnDsa, Sha256Digest>,
                    command: &dyn Fn() -> Command| {
            apply(expected, command());
            queue.send(command());
        };

        // The anchor enters the ready queue and a later block overflows behind it. The plane then
        // receives the anchor and the block refills from the overflow, so no anchor stays queued.
        send(&mut queue, &mut expected, &|| anchor(100));
        send(&mut queue, &mut expected, &|| observe(101, 0, 0));
        apply(&mut stalled, queue.recv().unwrap());
        assert!(queue.overflow.is_empty());

        // The machine replays settled blocks while the plane stalls, and none of them queue.
        for index in 1..=10_000u32 {
            let height = u64::from(index % 100) + 1;
            send(&mut queue, &mut expected, &|| observe(height, 0, index));
            assert!(queue.overflow.observed.is_empty());
            assert_eq!(control_commands(&queue.overflow), 0);
        }

        // An unsettled block still queues, and the drained plane matches the full sequence.
        send(&mut queue, &mut expected, &|| observe(102, 0, 10_001));
        assert_eq!(queue.overflow.observed.len(), 1);
        while let Some(received) = queue.recv() {
            apply(&mut stalled, received);
        }
        assert_eq!(stalled.snapshot_for_test(), expected.snapshot_for_test());
    }

    #[test]
    fn cancelled_validations_hold_capacity_until_reaped() {
        deterministic::Runner::default().start(|context| async move {
            let capacity = NonZeroUsize::new(2).unwrap();
            let (updates, _) = mailbox::new(context.child("updates"), capacity);
            let application = MockApplication::builder().verify_result(None).build();
            let log = application.log();
            let (actor, _commands) = Actor::<_, Sha256, _, FnDsa>::new(
                context.child("plane"),
                Config {
                    chain: CHAIN,
                    automaton: application,
                    pipeline_window: 2,
                    validation_items: 1,
                    validation_bytes: 1 << 20,
                    updates,
                    latency: context.histogram("latency", "", histogram::Buckets::CRYPTOGRAPHY),
                    invalid: context.counter("invalid", ""),
                    unavailable: context.counter("unavailable", ""),
                    mailbox_size: capacity,
                },
            );
            let mut plane = actor.into_running(Generation::new(1), snapshot(0));
            let mut verifies = AbortablePool::default();
            let mut cancels = BTreeMap::new();

            // Each certificate can arrive before this node polls the previous validation.
            for height in 1..=16 {
                plane.handle_command(observe(height, 0, 0), &mut verifies, &mut cancels);
                plane.dispatch(&mut verifies, &mut cancels);
                assert_eq!(verifies.len(), 1);
                plane.handle_command(anchor(height), &mut verifies, &mut cancels);
            }

            // Every validation was cancelled, yet one still holds the only slot until the pool
            // reaps it.
            assert!(cancels.is_empty());
            plane.handle_command(observe(17, 0, 0), &mut verifies, &mut cancels);
            plane.dispatch(&mut verifies, &mut cancels);
            assert_eq!(verifies.len(), 1);
            assert!(verifies.next_completed().await.is_err());

            // The freed slot admits the surviving block. Closing its response
            // concludes the request even when more work is dispatched.
            plane.dispatch(&mut verifies, &mut cancels);
            assert_eq!(verifies.len(), 1);
            let done = verifies.next_completed().await.unwrap();
            plane.handle_verified(done, &mut cancels);
            plane.dispatch(&mut verifies, &mut cancels);
            assert!(verifies.is_empty());
            assert!(cancels.is_empty());
            let log = log.lock();
            assert_eq!(log.verifications.len(), 1);
            let history = log.first_verification.as_ref().unwrap();
            assert_eq!(history.commitments().as_ref(), &[anchor_at(16).digest()]);
            assert!(!history.is_anchored());
        });
    }
}
