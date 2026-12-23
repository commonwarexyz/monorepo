//! Probe tests.

use super::{
    Checkpoint, Config, Local, Mailbox, Probe, Sampled, Source,
    join::{Chain, drive},
    mailbox::Message,
    wire,
};
use crate::{
    checkpoint::tests::committee,
    executor::{
        Checkpoints, Mailbox as ChainMailbox,
        mailbox::{JoinProgress, Message as ChainMessage},
    },
};
use bytes::{BufMut, Bytes};
use commonware_actor::mailbox as actor_mailbox;
use commonware_codec::{
    Buf, Decode as _, Encode as _, EncodeSize, Error as CodecError, Read, ReadExt as _, Write,
};
use commonware_consensus::{
    Block, Epochable, Heightable, Viewable,
    aggregation::{
        scheme::ed25519,
        types::{Ack, Activity, Certificate, Item},
    },
    marshal::{Floors, Ledger},
    types::{Epoch, Height, OutputIndex, View},
};
use commonware_cryptography::{
    Digest as _, Digested, Digestible, Hasher as _, Sha256, Signer as _,
    certificate::mocks::Fixture,
    ed25519::{PrivateKey, PublicKey},
    sha256::Digest,
};
use commonware_macros::select;
use commonware_p2p::{
    Receiver as _, Recipients, Sender as _,
    simulated::{self, Config as NetworkConfig, Link, Network, Oracle},
};
use commonware_parallel::Sequential;
use commonware_runtime::{
    Clock as _, Handle, Metrics as _, Quota, Runner as _, Spawner as _, Supervisor as _,
    deterministic,
};
use commonware_utils::{
    NZDuration, NZU64, NZUsize,
    channel::{fallible::OneshotExt as _, oneshot},
    non_empty,
    ordered::Set,
    probability,
    sync::Mutex,
};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    num::{NonZeroU32, NonZeroU64, NonZeroUsize},
    pin::pin,
    sync::Arc,
    time::Duration,
};

const CHANNEL: u64 = 0;
const QUOTA: Quota = Quota::per_second(NonZeroU32::MAX);
const LINK: Link = Link {
    latency: Duration::from_millis(10),
    jitter: Duration::from_millis(1),
    success_rate: probability!(1.0),
};

/// Blocks per checkpoint: checkpoint `k` certifies the block at height `2k + 1`.
const INTERVAL: u64 = 2;

const NAMESPACE: &[u8] = b"_COMMONWARE_GLUE_EXECUTOR_PROBE_TEST";

/// An executed block.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub(super) struct Executed {
    height: Height,
    value: u64,
}

impl Write for Executed {
    fn write(&self, buf: &mut impl BufMut) {
        self.height.write(buf);
        self.value.write(buf);
    }
}

impl EncodeSize for Executed {
    fn encode_size(&self) -> usize {
        self.height.encode_size() + self.value.encode_size()
    }
}

impl Read for Executed {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        Ok(Self {
            height: Height::read(buf)?,
            value: u64::read(buf)?,
        })
    }
}

impl Digestible for Executed {
    type Digest = Digest;

    fn digest(&self) -> Digest {
        Sha256::hash(&[b"executed", &self.encode()])
    }
}

impl Heightable for Executed {
    fn height(&self) -> Height {
        self.height
    }
}

impl Block for Executed {
    fn parent(&self) -> Digest {
        Digest::EMPTY
    }
}

/// Pairs `block` with its digest.
fn digested(block: Executed) -> Digested<Executed> {
    let digest = block.digest();
    Digested::precomputed(block, digest)
}

/// A floor finalized at the view of its value, whose certificate verifies unless the value is the
/// largest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub(super) struct Floor(u64);

impl Write for Floor {
    fn write(&self, buf: &mut impl BufMut) {
        self.0.write(buf);
    }
}

impl EncodeSize for Floor {
    fn encode_size(&self) -> usize {
        self.0.encode_size()
    }
}

impl Read for Floor {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        Ok(Self(u64::read(buf)?))
    }
}

impl Epochable for Floor {
    fn epoch(&self) -> Epoch {
        Epoch::zero()
    }
}

impl Viewable for Floor {
    fn view(&self) -> View {
        View::new(self.0)
    }
}

pub(super) type TestScheme = ed25519::Scheme<PublicKey>;
type TestCheckpoint = Checkpoint<TestScheme, Executed, Floor>;
type TestMailbox = Mailbox<TestScheme, Executed, Floor>;

/// Suspends one bounded lookup until the test releases it.
struct LookupGate {
    started: oneshot::Sender<()>,
    release: oneshot::Receiver<()>,
}

/// Serves whatever checkpoint the test sets, if any.
#[derive(Clone, Default)]
pub(super) struct Fixed {
    checkpoint: Arc<Mutex<Option<TestCheckpoint>>>,
    retained: Arc<Mutex<Option<Floor>>>,
    unavailable: Arc<Mutex<Option<oneshot::Sender<()>>>>,
    lookup_gate: Arc<Mutex<Option<LookupGate>>>,
}

impl Fixed {
    fn set(&self, checkpoint: TestCheckpoint) {
        *self.checkpoint.lock() = Some(checkpoint);
    }
}

impl Source for Fixed {
    type Scheme = TestScheme;
    type Block = Executed;
    type Floor = Floor;

    fn epoch(&self) -> Epoch {
        Epoch::zero()
    }

    fn first(&self) -> Height {
        Height::zero()
    }

    fn interval(&self) -> NonZeroU64 {
        NZU64!(INTERVAL)
    }

    fn latest(&self) -> Option<Height> {
        self.checkpoint
            .lock()
            .as_ref()
            .map(|checkpoint| checkpoint.certificate.item.height)
    }

    async fn floor_at(&self, at_most: OutputIndex) -> Option<Floor> {
        (*self.retained.lock()).filter(|floor| floor.0 <= at_most.get())
    }

    async fn newest(&self, at_most: Option<OutputIndex>) -> Option<TestCheckpoint> {
        if let Some(failed) = self.unavailable.lock().take() {
            failed.send_lossy(());
            return None;
        }
        if at_most.is_some() {
            let gate = self.lookup_gate.lock().take();
            if let Some(LookupGate { started, release }) = gate {
                started.send_lossy(());
                release.await.unwrap();
            }
        }
        let mut checkpoint = self.checkpoint.lock().clone()?;
        if let Some(bound) = at_most {
            checkpoint.floor = checkpoint
                .floor
                .filter(|floor| floor.0 <= bound.get())
                .or_else(|| (*self.retained.lock()).filter(|floor| floor.0 <= bound.get()));
        }
        Some(checkpoint)
    }
}

/// Validators, each running a probe with its own checkpoint source.
pub(super) struct Validators {
    pub(super) schemes: Vec<TestScheme>,
    pub(super) participants: Vec<PublicKey>,
    /// A peer of the network that is not a validator.
    outsider: PublicKey,
    pub(super) oracle: Oracle<PublicKey, deterministic::Context>,
    /// The default sources, unless the first validator uses `Local`.
    pub(super) sources: Vec<Fixed>,
    pub(super) senders: Vec<simulated::Sender<PublicKey, deterministic::Context>>,
    /// The first validator's probe. The others' mailboxes are dropped, as a node that only
    /// serves drops its own.
    sampler: TestMailbox,
    _probes: Vec<Handle<()>>,
}

impl Validators {
    pub(super) async fn start(context: &mut deterministic::Context, n: u32) -> Self {
        Self::start_with(context, n, NZUsize!(1024 * 1024), None, QUOTA).await
    }

    async fn start_with(
        context: &mut deterministic::Context,
        n: u32,
        max_response_size: NonZeroUsize,
        first_source: Option<Local<TestScheme, Executed, Marshal>>,
        quota: Quota,
    ) -> Self {
        let Fixture {
            participants,
            schemes,
            ..
        } = ed25519::fixture(context, NAMESPACE, n);
        Self::start_network(
            context,
            participants,
            schemes,
            max_response_size,
            first_source,
            quota,
        )
        .await
    }

    async fn start_network(
        context: &mut deterministic::Context,
        participants: Vec<PublicKey>,
        schemes: Vec<TestScheme>,
        max_response_size: NonZeroUsize,
        first_source: Option<Local<TestScheme, Executed, Marshal>>,
        quota: Quota,
    ) -> Self {
        let outsider = PrivateKey::from_seed(u64::MAX).public_key();
        let peers: Vec<_> = participants
            .iter()
            .cloned()
            .chain([outsider.clone()])
            .collect();
        let (network, oracle) = Network::new_with_peers(
            context.child("network"),
            NetworkConfig {
                max_size: 1024 * 1024,
                max_peers_per_set: NZUsize!(peers.len()),
                disconnect_on_block: true,
                tracked_peer_sets: NZUsize!(1),
            },
            peers.clone(),
        )
        .await;
        network.start();
        for a in &peers {
            for b in &peers {
                if a != b {
                    oracle.add_link(a.clone(), b.clone(), LINK).await.unwrap();
                }
            }
        }

        let mut sources = Vec::new();
        let mut senders = Vec::new();
        let mut sampler = None;
        let mut probes = Vec::new();
        for (index, public_key) in participants.iter().enumerate() {
            let context = context.child("validator").with_attribute("index", index);
            let control = oracle.control(public_key.clone());
            let network = control.register(CHANNEL, quota).await.unwrap();
            senders.push(network.0.clone());
            let (probe, mailbox) = Probe::new(Config {
                context: context.child("probe"),
                scheme: schemes[index].clone(),
                strategy: Sequential,
                blocker: control,
                block_codec: (),
                floor_codec: (),
                retry_timeout: NZDuration!(Duration::from_millis(100)),
                max_response_size,
                mailbox_size: NZUsize!(16),
            });
            let source = Fixed::default();
            probes.push(match &first_source {
                Some(local) if index == 0 => probe.start(network, local.clone()),
                _ => probe.start(network, source.clone()),
            });
            sources.push(source);
            sampler.get_or_insert(mailbox);
        }
        Self {
            schemes,
            participants,
            outsider,
            oracle,
            sources,
            senders,
            sampler: sampler.unwrap(),
            _probes: probes,
        }
    }

    /// Returns checkpoint `checkpoint` of a block with `value`, certified by every validator, with
    /// a floor finalized at view `floor`.
    pub(super) fn checkpoint(
        &self,
        checkpoint: u64,
        value: u64,
        floor: Option<u64>,
    ) -> TestCheckpoint {
        self.checkpoint_in_epoch(Epoch::zero(), checkpoint, value, floor)
    }

    fn checkpoint_in_epoch(
        &self,
        epoch: Epoch,
        checkpoint: u64,
        value: u64,
        floor: Option<u64>,
    ) -> TestCheckpoint {
        let block = digested(Executed {
            height: Height::new((checkpoint + 1) * INTERVAL - 1),
            value,
        });
        let item = Item {
            epoch,
            height: Height::new(checkpoint),
            digest: block.digest(),
        };
        let acks = self
            .schemes
            .iter()
            .map(|scheme| Ack::sign(scheme, item.clone()).unwrap())
            .collect::<Vec<_>>();
        TestCheckpoint {
            certificate: Certificate::from_acks(
                &self.schemes[0],
                non_empty![@acks.iter()],
                &Sequential,
            )
            .unwrap(),
            block,
            floor: floor.map(Floor),
        }
    }

    /// Returns the validators the first one blocked.
    async fn blocked_by_first(&self) -> Vec<PublicKey> {
        self.oracle
            .blocked()
            .await
            .unwrap()
            .into_iter()
            .filter(|(blocker, _)| *blocker == self.participants[0])
            .map(|(_, blocked)| blocked)
            .collect()
    }

    fn metric(&self, context: &deterministic::Context, name: &str) -> u64 {
        let metrics = context.encode();
        let prefix = format!("validator_probe_{name}_total{{");
        let line = metrics
            .lines()
            .find(|line| line.starts_with(&prefix) && line.contains("index=\"0\""))
            .unwrap_or_else(|| panic!("missing {name}: {metrics}"));
        line.split_whitespace().last().unwrap().parse().unwrap()
    }
}

#[test]
fn bounded_requests_and_floor_replies_require_the_full_payload() {
    type Message = wire::Message<TestScheme, Executed, Floor>;
    let cfg = (4, (), ());
    let bound = OutputIndex::new(u64::MAX);
    for (tag, message) in [
        (2, Message::RequestAt(bound)),
        (4, Message::RequestFloor(bound)),
        (5, Message::Floor(Floor(95))),
    ] {
        let encoded = message.encode();
        assert_eq!(encoded[0], tag);
        match Message::decode_cfg(encoded.clone(), &cfg).unwrap() {
            Message::RequestAt(index) if tag == 2 => assert_eq!(index, bound),
            Message::RequestFloor(index) if tag == 4 => assert_eq!(index, bound),
            Message::Floor(floor) if tag == 5 => assert_eq!(floor, Floor(95)),
            _ => panic!("decoded the wrong message"),
        }
        for end in 1..encoded.len() {
            assert!(Message::decode_cfg(encoded.slice(..end), &cfg).is_err());
        }
    }
}

#[test]
fn samples_the_newest_checkpoint_among_f_plus_one_validators() {
    deterministic::Runner::timed(Duration::from_secs(10)).start(|mut context| async move {
        let validators = Validators::start(&mut context, 4).await;
        validators.sources[1].set(validators.checkpoint(1, 10, Some(2)));
        validators.sources[2].set(validators.checkpoint(3, 30, Some(5)));

        // One fault is tolerated, so the two replies decide, the newest checkpoint wins, and the
        // floors are ranked by view.
        let Sampled {
            certificate,
            block,
            floors,
        } = validators.sampler.sample().await.unwrap();
        assert_eq!(certificate.item.height, Height::new(3));
        assert_eq!(block.inner().height, Height::new(7));
        assert_eq!(block.inner().value, 30);
        assert_eq!(floors, vec![Floor(5), Floor(2)]);
        assert!(validators.blocked_by_first().await.is_empty());
    });
}

#[test]
fn a_sample_waits_for_enough_validators_in_the_expected_epoch() {
    deterministic::Runner::timed(Duration::from_secs(10)).start(|mut context| async move {
        let validators = Validators::start(&mut context, 4).await;
        validators.sources[1].set(validators.checkpoint(1, 10, None));

        // The same committee certified a newer checkpoint in a different epoch.
        // Only the two replies from the current epoch can complete this sample.
        validators.sources[2].set(validators.checkpoint_in_epoch(Epoch::new(1), 5, 50, None));
        let sample = validators.sampler.sample();
        let second = async {
            context.sleep(Duration::from_millis(250)).await;
            validators.sources[3].set(validators.checkpoint(0, 5, None));
        };
        let (sampled, ()) = futures::join!(sample, second);
        let sampled = sampled.unwrap();
        assert_eq!(sampled.certificate.item.height, Height::new(1));
        assert!(sampled.floors.is_empty());
    });
}

#[test]
fn a_sample_excludes_positions_before_the_successor_segment() {
    deterministic::Runner::timed(Duration::from_secs(10)).start(|mut context| async move {
        let (next, selected) = committee::Fixture::with_payment().open(|_| true).unwrap();
        let opening = selected.checkpoint();
        let epoch = opening.epoch();
        let (sender, _requests) = actor_mailbox::new(context.child("chain"), NZUsize!(1));
        let chain = ChainMailbox::new(sender, NZUsize!(1), epoch);
        let source = Local {
            checkpoints: Checkpoints::successor(chain, NZU64!(INTERVAL), opening).unwrap(),
            marshal: Marshal::default(),
        };
        assert_eq!(source.first(), Height::new(2));
        let names = Set::try_from(next.identities.clone()).unwrap();
        let schemes = next
            .network_keys
            .into_iter()
            .map(|key| TestScheme::signer(NAMESPACE, names.clone().into(), key).unwrap())
            .collect();
        let validators = Validators::start_network(
            &mut context,
            next.identities,
            schemes,
            NZUsize!(1024 * 1024),
            Some(source),
            QUOTA,
        )
        .await;

        // The successor signed both blocks, but block 3 belongs to the predecessor.
        let early = validators.checkpoint_in_epoch(epoch, 1, 10, Some(2));
        assert!(
            early
                .certificate
                .verify(&mut context, &validators.schemes[0], &Sequential)
        );
        validators.sources[1].set(early);
        validators.sources[2].set(validators.checkpoint_in_epoch(epoch, 2, 20, None));
        let sample = validators.sampler.sample();
        let last = async {
            while validators.metric(&context, "replies_ignored")
                + validators.metric(&context, "replies_recorded")
                < 2
            {
                context.sleep(Duration::from_millis(1)).await;
            }
            assert_eq!(validators.metric(&context, "replies_recorded"), 1);
            validators.sources[3].set(validators.checkpoint_in_epoch(epoch, 3, 30, None));
        };
        let (sampled, ()) = futures::join!(sample, last);
        let sampled = sampled.unwrap();
        assert_eq!(sampled.certificate.item.height, Height::new(3));
        assert!(sampled.floors.is_empty());
        assert!(validators.blocked_by_first().await.is_empty());
    });
}

#[test]
fn checkpoints_beyond_the_height_space_block_their_senders() {
    deterministic::Runner::timed(Duration::from_secs(10)).start(|mut context| async move {
        let validators = Validators::start(&mut context, 4).await;
        let mut oversized = validators.checkpoint(1, 10, None);
        oversized.certificate.item.height = Height::new(u64::MAX / INTERVAL);
        validators.sources[1].set(oversized);
        let sample = validators.sampler.sample();
        let valid = async {
            while validators.metric(&context, "peers_blocked") == 0 {
                context.sleep(Duration::from_millis(1)).await;
            }
            validators.sources[2].set(validators.checkpoint(1, 10, None));
            validators.sources[3].set(validators.checkpoint(1, 10, None));
        };
        let (sampled, ()) = futures::join!(sample, valid);
        assert_eq!(sampled.unwrap().certificate.item.height, Height::new(1));
        assert_eq!(
            validators.blocked_by_first().await,
            vec![validators.participants[1].clone()]
        );
        assert_eq!(validators.metric(&context, "peers_blocked"), 1);
    });
}

#[test]
fn a_second_reply_from_the_same_validator_is_ignored() {
    deterministic::Runner::timed(Duration::from_secs(10)).start(|mut context| async move {
        let validators = Validators::start(&mut context, 4).await;
        validators.sources[1].set(validators.checkpoint(1, 10, Some(2)));
        let mut sender = validators.senders[1].clone();
        let sample = validators.sampler.sample();
        let replies = async {
            context.sleep(Duration::from_millis(150)).await;
            assert_eq!(validators.metric(&context, "replies_recorded"), 1);
            let duplicate =
                wire::Message::Response(wire::Response::new(validators.checkpoint(3, 30, Some(9))))
                    .encode();
            sender.send(
                Recipients::One(validators.participants[0].clone()),
                duplicate,
                false,
            );
            context.sleep(Duration::from_millis(50)).await;
            assert_eq!(validators.metric(&context, "replies_recorded"), 1);
            assert_eq!(validators.metric(&context, "replies_ignored"), 1);
            validators.sources[2].set(validators.checkpoint(2, 20, Some(5)));
        };
        let (sampled, ()) = futures::join!(sample, replies);
        let sampled = sampled.unwrap();
        assert_eq!(sampled.certificate.item.height, Height::new(2));
        assert_eq!(sampled.floors, vec![Floor(5), Floor(2)]);
        assert!(validators.blocked_by_first().await.is_empty());
        assert_eq!(validators.metric(&context, "samples_started"), 1);
        assert_eq!(validators.metric(&context, "samples_completed"), 1);
        assert_eq!(validators.metric(&context, "replies_recorded"), 2);
    });
}

#[test]
fn a_new_sample_discards_an_abandoned_samples_replies() {
    deterministic::Runner::timed(Duration::from_secs(10)).start(|mut context| async move {
        let validators = Validators::start(&mut context, 4).await;
        validators.sources[1].set(validators.checkpoint(9, 90, Some(9)));
        let abandoned = context.child("abandoned").spawn({
            let sampler = validators.sampler.clone();
            move |_| async move { sampler.sample().await }
        });
        context.sleep(Duration::from_millis(150)).await;
        assert_eq!(validators.metric(&context, "replies_recorded"), 1);
        abandoned.abort();
        assert!(abandoned.await.is_err());
        validators
            .oracle
            .remove_link(
                validators.participants[1].clone(),
                validators.participants[0].clone(),
            )
            .await
            .unwrap();
        validators.sources[2].set(validators.checkpoint(1, 10, Some(2)));

        let sample = validators.sampler.sample();
        let replies = async {
            context.sleep(Duration::from_millis(150)).await;
            assert_eq!(validators.metric(&context, "samples_started"), 2);
            assert_eq!(validators.metric(&context, "samples_completed"), 0);
            assert_eq!(validators.metric(&context, "replies_recorded"), 2);
            validators.sources[3].set(validators.checkpoint(2, 20, Some(5)));
        };
        let (sampled, ()) = futures::join!(sample, replies);
        let sampled = sampled.unwrap();
        assert_eq!(sampled.certificate.item.height, Height::new(2));
        assert_eq!(sampled.floors, vec![Floor(5), Floor(2)]);
        assert_eq!(validators.metric(&context, "samples_started"), 2);
        assert_eq!(validators.metric(&context, "samples_completed"), 1);
    });
}

#[test]
fn a_bounded_sample_upgrades_an_active_sample_while_a_lookup_waits() {
    deterministic::Runner::timed(Duration::from_secs(10)).start(|mut context| async move {
        let validators = Validators::start(&mut context, 4).await;
        let (started, lookup_started) = oneshot::channel();
        let (release_lookup, release) = oneshot::channel();
        *validators.sources[0].lookup_gate.lock() = Some(LookupGate { started, release });
        let (mut outsider, mut replies) = validators
            .oracle
            .control(validators.outsider.clone())
            .register(CHANNEL, QUOTA)
            .await
            .unwrap();
        type Request = wire::Message<TestScheme, Executed, Floor>;
        let bound = OutputIndex::new(5);
        outsider.send(
            Recipients::One(validators.participants[0].clone()),
            Request::RequestAt(bound).encode(),
            false,
        );
        lookup_started.await.unwrap();

        let mut ordinary = pin!(validators.sampler.sample());
        assert!(futures::poll!(&mut ordinary).is_pending());
        while validators.metric(&context, "samples_started") < 1 {
            context.sleep(Duration::from_millis(1)).await;
        }

        let mut bounded = pin!(validators.sampler.sample_at(Some(bound)));
        let mut another_bounded = pin!(validators.sampler.sample_at(Some(bound)));
        let mut another_ordinary = pin!(validators.sampler.sample());
        assert!(futures::poll!(&mut bounded).is_pending());
        assert!(futures::poll!(&mut another_bounded).is_pending());
        assert!(futures::poll!(&mut another_ordinary).is_pending());
        validators.sources[1].set(validators.checkpoint(5, 50, Some(9)));
        *validators.sources[1].retained.lock() = Some(Floor(5));
        validators.sources[2].set(validators.checkpoint(5, 50, None));

        let (ordinary, bounded, another_bounded, another_ordinary) =
            futures::join!(ordinary, bounded, another_bounded, another_ordinary);
        for sampled in [ordinary, bounded, another_bounded, another_ordinary] {
            assert_eq!(sampled.unwrap().floors, vec![Floor(5)]);
        }
        assert_eq!(validators.metric(&context, "samples_started"), 2);
        assert_eq!(validators.metric(&context, "requests_served"), 0);

        validators.sources[0].set(validators.checkpoint(5, 50, Some(5)));
        release_lookup.send_lossy(());
        let (_, reply) = replies.recv().await.unwrap();
        let codec = Request::codec(&validators.schemes[0], (), ());
        let Request::ResponseAt(checkpoint) = Request::decode_cfg(reply, &codec).unwrap() else {
            panic!("the waiting lookup returns a bounded response");
        };
        assert_eq!(checkpoint.floor, Some(Floor(5)));
    });
}

#[test]
fn the_next_bounded_sample_includes_a_late_floor() {
    deterministic::Runner::timed(Duration::from_secs(10)).start(|mut context| async move {
        let validators = Validators::start(&mut context, 4).await;
        for source in &validators.sources[1..3] {
            source.set(validators.checkpoint(5, 50, None));
        }
        let bound = OutputIndex::new(5);
        let first = validators.sampler.sample_at(Some(bound)).await.unwrap();
        assert!(first.floors.is_empty());

        // The only peer with a floor replies after the two fast peers complete the sample.
        type Message = wire::Message<TestScheme, Executed, Floor>;
        let late = Message::ResponseAt(wire::Response::new(validators.checkpoint(3, 30, Some(5))));
        let mut slow = validators.senders[3].clone();
        let sampler = Recipients::One(validators.participants[0].clone());
        // A delayed ordinary response must not consume the pending bounded request.
        let cached = Message::Response(wire::Response::new(validators.checkpoint(5, 50, Some(9))));
        slow.send(sampler.clone(), cached.encode(), false);
        slow.send(sampler.clone(), late.encode(), false);

        // The slow peer's request follows its reply on the same link. A served request
        // confirms that the sampler has already handled the reply.
        validators.sources[0].set(validators.checkpoint(5, 50, None));
        slow.send(sampler, Message::RequestAt(bound).encode(), false);
        while validators.metric(&context, "requests_served") == 0 {
            context.sleep(Duration::from_millis(1)).await;
        }

        // Only the fast peers reply again. Their replies still carry no floor.
        let second = validators.sampler.sample_at(Some(bound)).await.unwrap();
        assert_eq!(second.certificate.item.height, Height::new(5));
        assert_eq!(second.floors, vec![Floor(5)]);
    });
}

#[test]
fn a_late_floor_for_a_lower_bound_gives_way_to_a_fresh_floor() {
    deterministic::Runner::timed(Duration::from_secs(10)).start(|mut context| async move {
        let validators = Validators::start(&mut context, 4).await;
        for source in &validators.sources[1..3] {
            source.set(validators.checkpoint(5, 50, None));
        }
        let first = validators
            .sampler
            .sample_at(Some(OutputIndex::new(5)))
            .await
            .unwrap();
        assert!(first.floors.is_empty());

        // The slow peer answers the first request after the sample completes.
        type Message = wire::Message<TestScheme, Executed, Floor>;
        let late = Message::ResponseAt(wire::Response::new(validators.checkpoint(3, 30, Some(5))));
        let mut slow = validators.senders[3].clone();
        let sampler = Recipients::One(validators.participants[0].clone());
        slow.send(sampler.clone(), late.encode(), false);

        // The slow peer's request follows its reply on the same link. A served request
        // confirms that the sampler has already handled the reply.
        validators.sources[0].set(validators.checkpoint(5, 50, None));
        slow.send(
            sampler,
            Message::RequestAt(OutputIndex::new(5)).encode(),
            false,
        );
        while validators.metric(&context, "requests_served") == 0 {
            context.sleep(Duration::from_millis(1)).await;
        }

        // Each later sample needs the slow peer's reply, which now carries a newer floor.
        // The first of them can still return the floor kept for the lower bound.
        validators
            .oracle
            .remove_link(
                validators.participants[1].clone(),
                validators.participants[0].clone(),
            )
            .await
            .unwrap();
        validators.sources[3].set(validators.checkpoint(5, 50, Some(15)));
        let bound = OutputIndex::new(15);
        let second = validators.sampler.sample_at(Some(bound)).await.unwrap();
        assert_eq!(second.certificate.item.height, Height::new(5));

        // The bound is stable. The next sample returns the fresh floor.
        let third = validators.sampler.sample_at(Some(bound)).await.unwrap();
        assert_eq!(third.floors, vec![Floor(15)]);
    });
}

#[test]
fn invalid_checkpoints_block_their_senders_and_unverifiable_ones_are_ignored() {
    deterministic::Runner::timed(Duration::from_secs(10)).start(|mut context| async move {
        let validators = Validators::start(&mut context, 10).await;

        // A block other than the certified one and a block at another height are invalid. A
        // certificate that does not verify may come from a validator set this node does not
        // know.
        let mut misnamed = validators.checkpoint(4, 40, Some(2));
        misnamed.block = digested(Executed {
            height: misnamed.block.height(),
            value: 41,
        });
        validators.sources[1].set(misnamed);
        let mut misplaced = validators.checkpoint(4, 40, None);
        misplaced.certificate.item.height = Height::new(5);
        validators.sources[2].set(misplaced);
        let mut forged = validators.checkpoint(4, 41, None);
        let block = validators.checkpoint(4, 40, None).block;
        forged.certificate.item.digest = block.digest();
        forged.block = block;
        validators.sources[3].set(forged);
        for index in 4..7 {
            validators.sources[index].set(validators.checkpoint(2, 20, None));
        }

        // Three faults are tolerated, so the sample waits for a fourth valid reply, and checks
        // every other one meanwhile.
        let sample = validators.sampler.sample_at(Some(OutputIndex::new(5)));
        let fourth = async {
            context.sleep(Duration::from_millis(250)).await;
            validators.sources[7].set(validators.checkpoint(2, 20, None));
        };
        let (sampled, ()) = futures::join!(sample, fourth);
        let sampled = sampled.unwrap();
        assert_eq!(sampled.certificate.item.height, Height::new(2));
        assert!(sampled.floors.is_empty());
        let mut blocked = validators.blocked_by_first().await;
        blocked.sort();
        let mut expected = validators.participants[1..3].to_vec();
        expected.sort();
        assert_eq!(blocked, expected);
    });
}

#[test]
fn floors_are_left_for_marshal_to_verify() {
    deterministic::Runner::timed(Duration::from_secs(10)).start(|mut context| async move {
        let validators = Validators::start(&mut context, 4).await;
        validators.sources[1].set(validators.checkpoint(1, 10, Some(u64::MAX)));
        validators.sources[2].set(validators.checkpoint(1, 10, Some(3)));
        let sampled = validators.sampler.sample().await.unwrap();
        assert_eq!(sampled.floors, vec![Floor(u64::MAX), Floor(3)]);
        assert!(validators.blocked_by_first().await.is_empty());
    });
}

#[test]
fn replies_from_non_validators_are_ignored() {
    deterministic::Runner::timed(Duration::from_secs(10)).start(|mut context| async move {
        let validators = Validators::start(&mut context, 4).await;
        validators.sources[1].set(validators.checkpoint(1, 10, None));
        let (mut outsider, _) = validators
            .oracle
            .control(validators.outsider.clone())
            .register(CHANNEL, QUOTA)
            .await
            .unwrap();

        // While the sample waits for a second validator, a peer outside the validator set
        // answers with a newer checkpoint, which does not count.
        let sample = validators.sampler.sample();
        let replies = async {
            context.sleep(Duration::from_millis(50)).await;
            let reply =
                wire::Message::Response(wire::Response::new(validators.checkpoint(3, 30, None)));
            outsider.send(
                Recipients::One(validators.participants[0].clone()),
                reply.encode(),
                false,
            );
            context.sleep(Duration::from_millis(200)).await;
            validators.sources[2].set(validators.checkpoint(1, 10, None));
        };
        let (sampled, ()) = futures::join!(sample, replies);
        assert_eq!(sampled.unwrap().certificate.item.height, Height::new(1));
        assert!(validators.blocked_by_first().await.is_empty());
    });
}

/// Asks the first validator for its checkpoint as a peer outside the validator set, and returns
/// its checkpoint height and floor, if it answers.
async fn request_as_outsider(
    context: &deterministic::Context,
    validators: &Validators,
    (outsider, receiver): &mut (
        simulated::Sender<PublicKey, deterministic::Context>,
        simulated::Receiver<PublicKey>,
    ),
    at_most: Option<OutputIndex>,
) -> Option<(Height, Option<Floor>)> {
    type Message = wire::Message<TestScheme, Executed, Floor>;
    let request = at_most.map_or(Message::Request, Message::RequestAt);
    outsider.send(
        Recipients::One(validators.participants[0].clone()),
        request.encode(),
        false,
    );
    select! {
        message = receiver.recv() => {
            let (_, message) = message.unwrap();
            let codec = Message::codec(&validators.schemes[0], (), ());
            match Message::decode_cfg(message, &codec).unwrap() {
                Message::Response(checkpoint) if at_most.is_none() => Some((checkpoint.certificate.item.height, checkpoint.floor)),
                Message::ResponseAt(checkpoint) if at_most.is_some() => Some((checkpoint.certificate.item.height, checkpoint.floor)),
                _ => panic!("a validator answers with a response"),
            }
        },
        _ = context.sleep(Duration::from_millis(100)) => None,
    }
}

#[test]
fn requests_are_answered_from_a_response_built_in_the_background() {
    deterministic::Runner::timed(Duration::from_secs(10)).start(|mut context| async move {
        let validators = Validators::start(&mut context, 4).await;
        let mut outsider = validators
            .oracle
            .control(validators.outsider.clone())
            .register(CHANNEL, QUOTA)
            .await
            .unwrap();

        // Without a certified checkpoint, a node stays silent.
        assert_eq!(
            request_as_outsider(&context, &validators, &mut outsider, None).await,
            None
        );

        // The first request after a checkpoint is certified starts building its response, which
        // later requests receive, until a newer checkpoint replaces it.
        validators.sources[0].set(validators.checkpoint(1, 10, None));
        assert_eq!(
            request_as_outsider(&context, &validators, &mut outsider, None).await,
            None
        );
        assert_eq!(
            request_as_outsider(&context, &validators, &mut outsider, None).await,
            Some((Height::new(1), None))
        );
        // Keep serving the cached response while the newer checkpoint is unavailable.
        validators.sources[0].set(validators.checkpoint(2, 20, None));
        let (failed, refresh_failed) = oneshot::channel();
        *validators.sources[0].unavailable.lock() = Some(failed);
        assert_eq!(
            request_as_outsider(&context, &validators, &mut outsider, None).await,
            Some((Height::new(1), None))
        );
        refresh_failed.await.unwrap();
        assert_eq!(
            request_as_outsider(&context, &validators, &mut outsider, None).await,
            Some((Height::new(1), None))
        );
        assert_eq!(
            request_as_outsider(&context, &validators, &mut outsider, None).await,
            Some((Height::new(2), None))
        );
        assert!(validators.blocked_by_first().await.is_empty());
        assert_eq!(validators.metric(&context, "requests_served"), 4);
    });
}

#[test]
fn bounded_requests_bypass_the_ordinary_response_cache() {
    deterministic::Runner::timed(Duration::from_secs(10)).start(|mut context| async move {
        let (sender, mut requests) = actor_mailbox::new(context.child("chain"), NZUsize!(1));
        let checkpoints = Checkpoints::new(
            ChainMailbox::new(sender, NZUsize!(1), Epoch::zero()),
            NZU64!(INTERVAL),
        );
        let source = Local {
            checkpoints: checkpoints.clone(),
            marshal: Marshal {
                retained: BTreeMap::from([
                    (OutputIndex::new(5), Floor(6)),
                    (OutputIndex::new(7), Floor(8)),
                    (OutputIndex::new(9), Floor(10)),
                ]),
                ..Marshal::default()
            },
        };
        let validators =
            Validators::start_with(&mut context, 4, NZUsize!(1024 * 1024), Some(source), QUOTA)
                .await;
        let mut outsider = validators
            .oracle
            .control(validators.outsider.clone())
            .register(CHANNEL, QUOTA)
            .await
            .unwrap();
        let mut publish = async |index| {
            let checkpoint = validators.checkpoint(index, index, None);
            checkpoints.report(Activity::Certified(checkpoint.certificate));
            let Some(ChainMessage::Certified { certificate, .. }) = requests.recv().await else {
                panic!("executor receives a certified checkpoint");
            };
            (certificate.publish)(&checkpoint.block);
        };

        let mut request =
            async |bound| request_as_outsider(&context, &validators, &mut outsider, bound).await;

        // Cache an ordinary response whose floor is too high for the repair bound.
        publish(3).await;
        assert_eq!(request(None).await, None);
        let cached = Some((Height::new(3), Some(Floor(8))));
        assert_eq!(request(None).await, cached);

        publish(5).await;
        assert_eq!(
            request(Some(OutputIndex::new(5))).await,
            Some((Height::new(5), Some(Floor(6))))
        );
        assert_eq!(request(None).await, cached);
    });
}

#[test]
fn a_response_above_the_size_limit_is_not_served() {
    deterministic::Runner::timed(Duration::from_secs(10)).start(|mut context| async move {
        let validators = Validators::start_with(&mut context, 4, NZUsize!(8), None, QUOTA).await;
        let mut outsider = validators
            .oracle
            .control(validators.outsider.clone())
            .register(CHANNEL, QUOTA)
            .await
            .unwrap();
        validators.sources[0].set(validators.checkpoint(1, 10, None));
        for _ in 0..2 {
            assert_eq!(
                request_as_outsider(&context, &validators, &mut outsider, None).await,
                None
            );
        }
        assert_eq!(validators.metric(&context, "responses_too_large"), 1);
        assert_eq!(validators.metric(&context, "requests_served"), 0);
    });
}

#[test]
fn malformed_messages_block_their_senders() {
    deterministic::Runner::timed(Duration::from_secs(10)).start(|mut context| async move {
        let validators = Validators::start(&mut context, 4).await;
        let (mut outsider, _) = validators
            .oracle
            .control(validators.outsider.clone())
            .register(CHANNEL, QUOTA)
            .await
            .unwrap();
        outsider.send(
            Recipients::One(validators.participants[0].clone()),
            vec![0xFF],
            false,
        );
        context.sleep(Duration::from_millis(100)).await;
        assert_eq!(
            validators.blocked_by_first().await,
            vec![validators.outsider.clone()]
        );
    });
}

#[test]
fn replies_nobody_awaits_are_ignored() {
    deterministic::Runner::timed(Duration::from_secs(10)).start(|mut context| async move {
        let validators = Validators::start(&mut context, 4).await;
        let (mut outsider, _) = validators
            .oracle
            .control(validators.outsider.clone())
            .register(CHANNEL, QUOTA)
            .await
            .unwrap();

        // Without a sample in progress, even a reply that would be blocked is skipped unread.
        let mut forged = validators.checkpoint(1, 10, None);
        forged.block = digested(Executed {
            height: forged.block.height(),
            value: 11,
        });
        outsider.send(
            Recipients::One(validators.participants[0].clone()),
            wire::Message::Response(wire::Response::new(forged)).encode(),
            false,
        );
        context.sleep(Duration::from_millis(100)).await;
        assert!(validators.blocked_by_first().await.is_empty());
    });
}

/// Marshal could not serve a request.
#[derive(Debug, thiserror::Error)]
#[error("marshal is busy")]
struct Busy;

/// An engine marshal that installs the floors a test accepts, recording each attempt.
#[derive(Clone, Default)]
struct Marshal {
    /// Retained floors keyed by the output index they cover.
    retained: BTreeMap<OutputIndex, Floor>,
    /// The index each accepted floor, by view, resumes after.
    accepts: Arc<Mutex<BTreeMap<u64, u64>>>,
    /// The durable index after a successful installation.
    installed: Arc<Mutex<Option<OutputIndex>>>,
    /// Floors whose anchor data is unavailable.
    unavailable: BTreeSet<u64>,
    /// Delay the anchor fetch before taking permission to commit.
    slow_fetch: Option<Arc<deterministic::Context>>,
    /// Delay the durable write after taking permission to commit.
    slow_commit: Option<Arc<deterministic::Context>>,
    /// Whether marshal is too busy to install anything.
    busy: Arc<Mutex<bool>>,
    /// The view of every floor offered, in order.
    installs: Arc<Mutex<Vec<u64>>>,
}

impl Ledger for Marshal {
    type Block = Executed;
    type Error = Busy;

    async fn prune(&self, _: OutputIndex) -> Result<(), Busy> {
        Ok(())
    }

    fn ack_window(&self) -> NonZeroUsize {
        NZUsize!(1)
    }
}

impl Floors for Marshal {
    type Floor = Floor;

    async fn floor_at(&self, at: OutputIndex) -> Result<Option<(OutputIndex, Floor)>, Busy> {
        Ok(self
            .retained
            .range(..=at)
            .next_back()
            .map(|(index, floor)| (*index, *floor)))
    }

    async fn resume_index(&self) -> Result<Option<OutputIndex>, Busy> {
        Ok(*self.installed.lock())
    }

    async fn install(
        &self,
        floor: Floor,
        at_most: OutputIndex,
        commit: oneshot::Sender<()>,
    ) -> Result<Option<OutputIndex>, Busy> {
        self.installs.lock().push(floor.0);
        if *self.busy.lock() {
            return Err(Busy);
        }
        if self.unavailable.contains(&floor.0) {
            return std::future::pending().await;
        }
        let Some(index) = self
            .accepts
            .lock()
            .get(&floor.0)
            .copied()
            .map(OutputIndex::new)
        else {
            return Ok(None);
        };
        if let Some(context) = &self.slow_fetch {
            context.sleep(Duration::from_millis(15)).await;
        }
        if index > at_most || commit.send(()).is_err() {
            return Ok(None);
        }
        if let Some(context) = &self.slow_commit {
            context.sleep(Duration::from_millis(20)).await;
        }
        *self.installed.lock() = Some(index);
        Ok(Some(index))
    }
}

/// An executed chain that records the targets it is offered.
#[derive(Clone, Default)]
struct TestChain {
    /// A running application may record only some of the targets offered to it.
    recorded: Option<OutputIndex>,
    /// A chain that already has a base needs only marshal repair.
    base: Option<OutputIndex>,
    /// The height of every block offered, in order.
    offered: Arc<Mutex<Vec<u64>>>,
}

impl Chain<Executed> for TestChain {
    async fn join_progress(&self) -> Option<JoinProgress> {
        if let Some(base) = self.base {
            return Some(JoinProgress::Based(base));
        }
        let height = self
            .recorded
            .or_else(|| self.offered.lock().last().copied().map(OutputIndex::new));
        Some(height.map_or(JoinProgress::Waiting, JoinProgress::Syncing))
    }

    async fn sync_to(&self, block: Digested<Executed>, proof: Bytes) {
        let certificate = Certificate::<TestScheme, Digest>::decode_cfg(proof, &4).unwrap();
        assert_eq!(certificate.item.digest, block.digest());
        assert_eq!(
            (certificate.item.height.get() + 1) * INTERVAL - 1,
            block.height().get()
        );
        self.offered.lock().push(block.inner().height.get());
    }
}

fn sampled(
    schemes: &[TestScheme],
    checkpoint: u64,
    floors: Vec<u64>,
) -> Sampled<TestScheme, Executed, Floor> {
    let block = digested(Executed {
        height: Height::new((checkpoint + 1) * INTERVAL - 1),
        value: checkpoint,
    });
    let item = Item {
        epoch: Epoch::zero(),
        height: Height::new(checkpoint),
        digest: block.digest(),
    };
    let acks = schemes
        .iter()
        .map(|scheme| Ack::sign(scheme, item.clone()).unwrap())
        .collect::<Vec<_>>();
    Sampled {
        certificate: Certificate::from_acks(&schemes[0], non_empty![@acks.iter()], &Sequential)
            .unwrap(),
        block,
        floors: floors.into_iter().map(Floor).collect(),
    }
}

/// Runs [`drive`] against `samples`, answered in order, then stops the probe.
async fn join_with(
    context: &mut deterministic::Context,
    marshal: &Marshal,
    chain: &TestChain,
    samples: Vec<(u64, Vec<u64>)>,
) -> usize {
    let Fixture { schemes, .. } = ed25519::fixture(context, NAMESPACE, 4);
    let mut samples: VecDeque<_> = samples
        .into_iter()
        .map(|(checkpoint, floors)| sampled(&schemes, checkpoint, floors))
        .collect();
    let (sender, mut requests) = actor_mailbox::new(context.child("probe"), NZUsize!(16));
    let answered = Arc::new(Mutex::new(0));
    let responder = context.child("responder").spawn({
        let answered = Arc::clone(&answered);
        move |_| async move {
            while let Some(Message::Sample { response, .. }) = requests.recv().await {
                let Some(sampled) = samples.pop_front() else {
                    return;
                };
                *answered.lock() += 1;
                response.send_lossy(sampled);
            }
        }
    });
    drive(
        context.child("join"),
        TestMailbox::new(sender),
        marshal.clone(),
        chain.clone(),
        NZDuration!(Duration::from_millis(10)),
    )
    .await;
    responder.abort();
    *answered.lock()
}

#[test]
fn join_installs_the_newest_floor_marshal_accepts() {
    deterministic::Runner::timed(Duration::from_secs(10)).start(|mut context| async move {
        let marshal = Marshal::default();
        marshal.accepts.lock().insert(5, 7);
        let chain = TestChain::default();
        join_with(&mut context, &marshal, &chain, vec![(3, vec![9, 5, 2])]).await;
        assert_eq!(*marshal.installs.lock(), vec![9, 5]);
        assert_eq!(*chain.offered.lock(), vec![7]);
    });
}

#[test]
fn join_replaces_a_floor_marshal_does_not_resume_from() {
    deterministic::Runner::timed(Duration::from_secs(10)).start(|mut context| async move {
        // Peers pruned what marshal needs after the first floor, so it never resumes from it.
        let marshal = Marshal::default();
        marshal.accepts.lock().insert(5, 4);
        marshal.accepts.lock().insert(9, 17);
        let chain = TestChain::default();
        join_with(
            &mut context,
            &marshal,
            &chain,
            vec![(3, vec![5]), (5, vec![5]), (8, vec![9, 5])],
        )
        .await;
        assert_eq!(*marshal.installs.lock(), vec![5, 9]);
        assert_eq!(*chain.offered.lock(), vec![7, 11, 17]);
    });
}

#[test]
fn join_rejects_a_genuine_floor_above_the_last_checkpoint() {
    deterministic::Runner::timed(Duration::from_secs(10)).start(|mut context| async move {
        // Both floors verify. Resuming after 12 would skip inputs 8 through 12.
        // The last certified block is 7 and the log stops before the next checkpoint.
        let marshal = Marshal::default();
        marshal.accepts.lock().extend([(13, 12), (8, 7)]);
        let chain = TestChain::default();
        join_with(&mut context, &marshal, &chain, vec![(3, vec![13, 8])]).await;
        assert_eq!(*marshal.installs.lock(), vec![13, 8]);
        assert_eq!(*marshal.installed.lock(), Some(OutputIndex::new(7)));
        assert_eq!(*chain.offered.lock(), vec![7]);
    });
}

#[test]
fn join_skips_a_floor_with_an_unavailable_anchor() {
    deterministic::Runner::timed(Duration::from_secs(10)).start(|mut context| async move {
        let marshal = Marshal {
            unavailable: BTreeSet::from([9]),
            ..Marshal::default()
        };
        marshal.accepts.lock().insert(5, 7);
        let chain = TestChain::default();
        join_with(&mut context, &marshal, &chain, vec![(3, vec![9, 5])]).await;
        assert_eq!(*marshal.installs.lock(), vec![9, 5]);
        assert_eq!(*chain.offered.lock(), vec![7]);
    });
}

#[test]
fn join_gives_a_timed_out_anchor_more_time_on_the_next_sample() {
    deterministic::Runner::timed(Duration::from_secs(10)).start(|mut context| async move {
        let marshal = Marshal {
            slow_fetch: Some(Arc::new(context.child("fetch"))),
            ..Marshal::default()
        };
        marshal.accepts.lock().insert(8, 7);
        let chain = TestChain::default();

        let answered = join_with(
            &mut context,
            &marshal,
            &chain,
            vec![(3, vec![8]), (3, vec![8])],
        )
        .await;

        assert_eq!(answered, 2);
        assert_eq!(*marshal.installs.lock(), vec![8, 8]);
        assert_eq!(*marshal.installed.lock(), Some(OutputIndex::new(7)));
    });
}

#[test]
fn join_waits_for_a_commit_that_started_before_the_deadline() {
    deterministic::Runner::timed(Duration::from_secs(10)).start(|mut context| async move {
        let marshal = Marshal {
            slow_commit: Some(Arc::new(context.child("commit"))),
            ..Marshal::default()
        };
        marshal.accepts.lock().extend([(9, 7), (5, 4)]);
        let chain = TestChain::default();
        join_with(&mut context, &marshal, &chain, vec![(3, vec![9, 5])]).await;
        assert_eq!(*marshal.installs.lock(), vec![9]);
        assert_eq!(*marshal.installed.lock(), Some(OutputIndex::new(7)));
        assert_eq!(*chain.offered.lock(), vec![7]);
    });
}

#[test]
fn join_samples_again_until_marshal_installs_a_floor() {
    deterministic::Runner::timed(Duration::from_secs(10)).start(|mut context| async move {
        // No sampled validator serves a floor, then marshal is busy, then it installs one.
        let marshal = Marshal::default();
        marshal.accepts.lock().insert(3, 7);
        let chain = TestChain::default();
        let busy = context.child("busy").spawn({
            let marshal = marshal.clone();
            move |context| async move {
                *marshal.busy.lock() = true;
                while marshal.installs.lock().is_empty() {
                    context.sleep(Duration::from_millis(1)).await;
                }
                *marshal.busy.lock() = false;
            }
        });
        join_with(
            &mut context,
            &marshal,
            &chain,
            vec![(1, vec![]), (2, vec![3]), (3, vec![3])],
        )
        .await;
        busy.await.unwrap();
        assert_eq!(*marshal.installs.lock(), vec![3, 3]);
        assert_eq!(*chain.offered.lock(), vec![3, 5, 7]);
    });
}

struct Join {
    requests: actor_mailbox::Receiver<ChainMessage<Executed>>,
    samples: actor_mailbox::Receiver<Message<TestScheme, Executed, Floor>>,
    joined: Handle<()>,
}

/// Runs the public joiner with the test driving both mailboxes.
fn start_join(context: &deterministic::Context, marshal: Marshal) -> Join {
    let (sender, requests) = actor_mailbox::new(context.child("chain"), NZUsize!(1));
    let chain = ChainMailbox::new(sender, NZUsize!(1), Epoch::zero());
    let (sender, samples) = actor_mailbox::new(context.child("probe"), NZUsize!(1));
    let joined = context.child("join").spawn(move |context| {
        super::join(
            context,
            TestMailbox::new(sender),
            marshal,
            chain,
            NZDuration!(Duration::from_millis(10)),
        )
    });
    Join {
        requests,
        samples,
        joined,
    }
}

#[test]
fn join_waits_for_a_recorded_target_before_installing_a_floor() {
    deterministic::Runner::timed(Duration::from_secs(10)).start(|mut context| async move {
        let Fixture { schemes, .. } = ed25519::fixture(&mut context, NAMESPACE, 4);
        let marshal = Marshal::default();
        marshal.accepts.lock().extend([(4, 3), (8, 7)]);
        let Join {
            mut requests,
            mut samples,
            joined,
        } = start_join(&context, marshal.clone());

        // The executor can ignore a target below the inputs marshal already delivered.
        for (checkpoint, floor, progress) in [
            (1, 4, JoinProgress::Waiting),
            (3, 8, JoinProgress::Syncing(OutputIndex::new(7))),
        ] {
            let Some(ChainMessage::JoinProgress { response }) = requests.recv().await else {
                panic!("join asks the executor for its progress before sampling");
            };
            response.send_lossy(JoinProgress::Waiting);
            let Some(Message::Sample { at_most, response }) = samples.recv().await else {
                panic!("join asks the probe for a sample");
            };
            assert_eq!(at_most, None);

            let sample = sampled(&schemes, checkpoint, vec![floor]);
            let proof = sample.certificate.encode();
            let digest = sample.block.digest();
            response.send_lossy(sample);

            let Some(ChainMessage::Target {
                block,
                proof: offered,
                response,
            }) = requests.recv().await
            else {
                panic!("join offers the certified checkpoint to the executor");
            };
            assert_eq!(block.digest(), digest);
            assert_eq!(offered, Some(proof));
            response.send_lossy(true);

            let Some(ChainMessage::JoinProgress { response }) = requests.recv().await else {
                panic!("join asks what the executor recorded");
            };
            response.send_lossy(progress);
        }

        let Some(ChainMessage::JoinProgress { response }) = requests.recv().await else {
            panic!("join checks whether the executor reached the target");
        };
        response.send_lossy(JoinProgress::Based(OutputIndex::new(7)));
        joined.await.unwrap();
        assert_eq!(*marshal.installs.lock(), vec![8]);
        assert_eq!(*marshal.installed.lock(), Some(OutputIndex::new(7)));
    });
}

#[test]
fn join_at_genesis_requires_no_floor() {
    deterministic::Runner::timed(Duration::from_secs(10)).start(|mut context| async move {
        let marshal = Marshal::default();
        let chain = TestChain {
            base: Some(OutputIndex::zero()),
            ..TestChain::default()
        };
        assert_eq!(
            join_with(&mut context, &marshal, &chain, vec![(1, vec![4])]).await,
            0
        );
        assert!(marshal.installs.lock().is_empty());
    });
}

#[test]
fn join_never_skips_to_an_update_the_application_may_decline() {
    deterministic::Runner::timed(Duration::from_secs(10)).start(|mut context| async move {
        let marshal = Marshal::default();
        marshal.accepts.lock().extend([(16, 15), (8, 7)]);
        let chain = TestChain {
            recorded: Some(OutputIndex::new(7)),
            ..TestChain::default()
        };
        join_with(&mut context, &marshal, &chain, vec![(7, vec![16, 8])]).await;
        assert_eq!(*chain.offered.lock(), vec![15]);
        assert_eq!(*marshal.installed.lock(), Some(OutputIndex::new(7)));
    });
}

#[test]
fn join_requests_an_older_floor_when_all_peers_advertise_newer_checkpoints() {
    deterministic::Runner::timed(Duration::from_secs(10)).start(|mut context| async move {
        let validators = Validators::start(&mut context, 4).await;
        for source in validators.sources.iter().skip(1) {
            source.set(validators.checkpoint(51, 103, Some(103)));
            *source.retained.lock() = Some(Floor(95));
        }
        // Marshal replayed input 8 but peers pruned 9 while the application moved to 95.
        let marshal = Marshal::default();
        *marshal.installed.lock() = Some(OutputIndex::new(8));
        marshal.accepts.lock().extend([(103, 103), (95, 95)]);
        let chain = TestChain {
            base: Some(OutputIndex::new(95)),
            ..TestChain::default()
        };
        drive(
            context.child("join"),
            validators.sampler,
            marshal.clone(),
            chain.clone(),
            NZDuration!(Duration::from_millis(10)),
        )
        .await;
        assert_eq!(*marshal.installed.lock(), chain.base);
        assert!(chain.offered.lock().is_empty());
        // Restart at the end of the stream. No later input or peer reply is needed.
        assert_eq!(
            join_with(&mut context, &marshal, &chain, vec![(51, vec![])]).await,
            0
        );
    });
}

#[test]
fn join_repairs_from_one_peer_without_a_checkpoint_while_a_public_sample_waits() {
    deterministic::Runner::timed(Duration::from_secs(10)).start(|mut context| async move {
        // A sample retries every 100 ms. It could take every token before the joiner.
        let quota = Quota::with_period(Duration::from_millis(100)).unwrap();
        let validators =
            Validators::start_with(&mut context, 4, NZUsize!(1024 * 1024), None, quota).await;
        *validators.sources[1].retained.lock() = Some(Floor(95));
        let mut sample = pin!(validators.sampler.sample());
        assert!(futures::poll!(&mut sample).is_pending());

        context.sleep(Duration::from_millis(10)).await;
        let marshal = Marshal::default();
        marshal.accepts.lock().insert(95, 95);
        let chain = TestChain {
            base: Some(OutputIndex::new(95)),
            ..TestChain::default()
        };
        drive(
            context.child("join"),
            validators.sampler.clone(),
            marshal.clone(),
            chain.clone(),
            NZDuration!(Duration::from_millis(200)),
        )
        .await;
        assert_eq!(*marshal.installed.lock(), chain.base);
        assert!(chain.offered.lock().is_empty());
        assert!(futures::poll!(&mut sample).is_pending());

        validators.sources[2].set(validators.checkpoint(1, 10, None));
        validators.sources[3].set(validators.checkpoint(3, 30, None));
        let sampled = sample.await.unwrap();
        assert_eq!(sampled.certificate.item.height, Height::new(3));
        assert!(sampled.floors.is_empty());
    });
}

#[test]
fn a_bounded_sample_cannot_consume_late_repair_replies() {
    deterministic::Runner::timed(Duration::from_secs(10)).start(|mut context| async move {
        let validators = Validators::start(&mut context, 4).await;
        // A public subscriber keeps the bounded sample alive after sync.
        let mut sample = pin!(validators.sampler.sample());
        {
            let mut bounded = pin!(validators.sampler.sample_at(Some(OutputIndex::new(5))));
            assert!(futures::poll!(&mut bounded).is_pending());
            assert!(futures::poll!(&mut sample).is_pending());
            context.sleep(Duration::from_millis(30)).await;
        }
        *validators.sources[1].retained.lock() = Some(Floor(6));
        let marshal = Marshal::default();
        marshal.accepts.lock().insert(7, 8);
        let chain = TestChain {
            base: Some(OutputIndex::new(8)),
            ..TestChain::default()
        };
        let mut join = pin!(drive(
            context.child("join"),
            validators.sampler.clone(),
            marshal.clone(),
            chain,
            NZDuration!(Duration::from_millis(200)),
        ));
        // The first floor fails authentication. The only usable reply arrives between retries.
        select! {
            _ = &mut join => panic!("an invalid floor cannot finish repair"),
            _ = context.sleep(Duration::from_millis(60)) => {},
        }
        assert_eq!(*marshal.installs.lock(), vec![6]);
        // Peer 2 answers the sample first. Peer 3 answers the floor request first.
        // Neither sends its floor again.
        type Reply = wire::Message<TestScheme, Executed, Floor>;
        let empty = Reply::ResponseAt(wire::Response::new(validators.checkpoint(5, 50, None)));
        let peer = Recipients::One(validators.participants[0].clone());
        let mut second = validators.senders[2].clone();
        let mut third = validators.senders[3].clone();
        second.send(peer.clone(), empty.encode(), false);
        third.send(peer.clone(), Reply::Floor(Floor(8)).encode(), false);
        context.sleep(Duration::from_millis(30)).await;
        second.send(peer.clone(), Reply::Floor(Floor(7)).encode(), false);
        third.send(peer, empty.encode(), false);
        assert!(sample.await.unwrap().floors.is_empty());
        join.await;
        assert_eq!(*marshal.installs.lock(), vec![6, 8, 7]);
    });
}

#[test]
fn join_switches_from_a_stalled_sample_to_floor_repair_at_the_first_base() {
    deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
        let marshal = Marshal::default();
        *marshal.installed.lock() = Some(OutputIndex::new(8));
        marshal.accepts.lock().insert(95, 95);
        let Join {
            mut requests,
            mut samples,
            joined,
        } = start_join(&context, marshal.clone());

        let Some(ChainMessage::JoinProgress { response }) = requests.recv().await else {
            panic!("join asks for progress");
        };
        response.send_lossy(JoinProgress::Syncing(OutputIndex::new(15)));
        let Some(Message::Sample {
            response: sample, ..
        }) = samples.recv().await
        else {
            panic!("join samples checkpoints while syncing");
        };
        let Some(ChainMessage::JoinProgress { response }) = requests.recv().await else {
            panic!("join checks progress while the sample stalls");
        };
        let base = OutputIndex::new(95);
        response.send_lossy(JoinProgress::Based(base));

        let progress = async {
            while let Some(request) = requests.recv().await {
                let ChainMessage::JoinProgress { response } = request else {
                    panic!("a based chain needs no checkpoint");
                };
                response.send_lossy(JoinProgress::Based(OutputIndex::new(103)));
            }
        };
        let repair = async {
            let Some(Message::Floors {
                at_most,
                response: stalled,
            }) = samples.recv().await
            else {
                panic!("join requests floors without a checkpoint");
            };
            assert!(sample.is_closed());
            assert_eq!(at_most, base);

            // Let the first request time out while the consumer advances.
            let Some(Message::Floors { at_most, response }) = samples.recv().await else {
                panic!("join retries the stalled floor request");
            };
            assert!(stalled.is_closed());
            assert_eq!(at_most, base);
            response.send_lossy(vec![Floor(95)]);
        };
        futures::join!(progress, repair);
        joined.await.unwrap();
        assert_eq!(*marshal.installed.lock(), Some(base));
    });
}

#[test]
fn join_finishes_at_the_first_applied_height_while_a_floor_request_is_outstanding() {
    deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
        let marshal = Marshal::default();
        *marshal.installed.lock() = Some(OutputIndex::new(8));
        let Join {
            mut requests,
            mut samples,
            joined,
        } = start_join(&context, marshal.clone());

        // The chain has a base at 95 and marshal is behind it.
        let Some(ChainMessage::JoinProgress { response }) = requests.recv().await else {
            panic!("join asks the executor for its progress");
        };
        response.send_lossy(JoinProgress::Based(OutputIndex::new(95)));

        // Hold the reply so the floor request stays open.
        let Some(Message::Floors {
            at_most,
            response: _unanswered,
        }) = samples.recv().await
        else {
            panic!("join asks the probe for floors");
        };
        assert_eq!(at_most, OutputIndex::new(95));

        // The consumer moves ahead while marshal reaches the first applied height.
        *marshal.installed.lock() = Some(OutputIndex::new(95));
        let Some(ChainMessage::JoinProgress { response }) = requests.recv().await else {
            panic!("join asks the executor for its progress again");
        };
        response.send_lossy(JoinProgress::Based(OutputIndex::new(103)));
        joined.await.unwrap();
    });
}

#[test]
fn join_stops_when_the_probe_closes_during_floor_repair() {
    deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
        let marshal = Marshal::default();
        let Join {
            mut requests,
            mut samples,
            joined,
        } = start_join(&context, marshal.clone());
        let Some(ChainMessage::JoinProgress { response }) = requests.recv().await else {
            panic!("expected a progress request");
        };
        let applied = OutputIndex::new(7);
        response.send_lossy(JoinProgress::Based(applied));
        let Some(Message::Floors { at_most, response }) = samples.recv().await else {
            panic!("expected a floor request");
        };
        assert_eq!(at_most, applied);
        drop(samples);
        drop(response);
        joined.await.unwrap();
        assert!(marshal.installs.lock().is_empty());
    });
}

#[test]
fn join_returns_if_the_executor_stops() {
    enum Stop {
        BeforeSampling,
        DuringSampling,
        AfterOffer,
    }

    deterministic::Runner::timed(Duration::from_secs(10)).start(|mut context| async move {
        let Fixture { schemes, .. } = ed25519::fixture(&mut context, NAMESPACE, 4);
        for (stage, stop) in [Stop::BeforeSampling, Stop::DuringSampling, Stop::AfterOffer]
            .into_iter()
            .enumerate()
        {
            let context = context.child("case").with_attribute("stage", stage);
            let marshal = Marshal::default();
            marshal.accepts.lock().insert(8, 7);
            let Join {
                mut requests,
                mut samples,
                joined,
            } = start_join(&context, marshal.clone());

            let Some(ChainMessage::JoinProgress { response }) = requests.recv().await else {
                panic!("join asks the executor for its progress");
            };
            if matches!(stop, Stop::BeforeSampling) {
                drop(requests);
                drop(response);
                joined.await.unwrap();
                assert!(samples.recv().await.is_none());
                continue;
            }
            response.send_lossy(JoinProgress::Waiting);

            let Some(Message::Sample { at_most, response }) = samples.recv().await else {
                panic!("join asks the probe for a sample");
            };
            assert_eq!(at_most, None);
            if matches!(stop, Stop::DuringSampling) {
                // The probe is still waiting for validators when the executor stops.
                drop(requests);
                joined.await.unwrap();
                assert!(response.is_closed());
                continue;
            }
            response.send_lossy(sampled(&schemes, 3, vec![8]));

            let Some(ChainMessage::Target { response, .. }) = requests.recv().await else {
                panic!("join offers the checkpoint to the executor");
            };
            response.send_lossy(true);
            let Some(ChainMessage::JoinProgress { response }) = requests.recv().await else {
                panic!("join waits for the recorded bound after offering the checkpoint");
            };
            drop(requests);
            drop(response);

            joined.await.unwrap();
            assert!(marshal.installs.lock().is_empty());
            assert!(samples.recv().await.is_none());
        }
    });
}

#[test]
fn sample_overflow_discards_closed_requests_and_keeps_live_requests_in_order() {
    deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
        let (sender, mut requests) =
            actor_mailbox::new::<Message<TestScheme, Executed, Floor>>(context, NZUsize!(1));
        let (first, _first_reply) = oneshot::channel();
        let (cancelled, cancelled_reply) = oneshot::channel();
        let (last, _last_reply) = oneshot::channel();
        drop(cancelled_reply);

        for (bound, response) in [(1, first), (2, cancelled), (3, last)] {
            let _ = sender.enqueue(Message::Sample {
                at_most: Some(OutputIndex::new(bound)),
                response,
            });
        }
        drop(sender);

        for bound in [1, 3] {
            let Some(Message::Sample { at_most, .. }) = requests.recv().await else {
                panic!("live samples reach the probe");
            };
            assert_eq!(at_most, Some(OutputIndex::new(bound)));
        }
        assert!(requests.recv().await.is_none());
    });
}

#[cfg(feature = "arbitrary")]
mod conformance {
    use super::{super::wire, *};
    use commonware_codec::conformance::CodecConformance;

    commonware_conformance::conformance_tests! {
        CodecConformance<wire::Message<TestScheme, Executed, Floor>> => 128,
    }
}
