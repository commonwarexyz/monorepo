//! The roster plan determines who signs. Marshal determines when each engine starts.

use super::{Block, NAMESPACE, SYNC_BATCH_SIZE, SingleDbEngine};
use crate::{simulate::engine::ChannelPair, stateful::db::SyncEngineConfig};
use commonware_actor::Feedback;
use commonware_codec::Read;
use commonware_consensus::{
    Heightable, Reporter,
    simplex::{
        Floor,
        elector::RoundRobin,
        marshal::{Update, core::Mailbox, standard::Standard},
        scheme::ed25519,
        types::Finalization,
    },
    types::{Epoch, Epocher, FixedEpocher, Height},
};
use commonware_cryptography::{
    Digestible, Hasher as _, Sha256, Signer as _,
    certificate::{Membership, Provider, Scheme, Scoped, Verifier},
    ed25519::{PrivateKey, PublicKey},
    sha256::Digest,
};
use commonware_macros::select;
use commonware_p2p::{
    Manager as _, Message, Receiver, TrackedPeers, simulated,
    utils::mux::{Builder, MuxHandle, Muxer, SubReceiver, SubSender},
};
use commonware_runtime::{Clock as _, Handle, IoBuf, Supervisor as _, deterministic::Context};
use commonware_utils::{
    Acknowledgement, NZU64, NZUsize, TryCollect,
    acknowledgement::Exact,
    channel::mpsc,
    ordered::{BiMap, Set},
    sync::Mutex,
    vec::NonEmptyVec,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    num::{NonZeroU64, NonZeroUsize},
    sync::Arc,
    time::Duration,
};

mod scenarios;

pub(super) const EPOCH_SIZE: NonZeroU64 = NZU64!(32);
type Ed = ed25519::Scheme<PublicKey>;
type Committee = Set<PublicKey>;
type NetworkSender = simulated::Sender<PublicKey, Context>;
type Channel = (SubSender<NetworkSender>, SubReceiver<PublicKey>);
type Backup = mpsc::Receiver<(u64, Message<PublicKey>)>;
type Sources<S> = Vec<Mailbox<S, Standard<Block>, PublicKey>>;
type Entry = (Epoch, Committee, Option<Membership>);

#[derive(Clone)]
struct EpochProvider(Arc<Vec<Arc<Ed>>>);

impl Provider for EpochProvider {
    type Scope = Epoch;
    type Verifier = Ed;

    fn scoped(&self, epoch: Epoch) -> Option<Scoped<Ed>> {
        self.0
            .get(usize::try_from(epoch.get()).ok()?)
            .cloned()
            .map(Scoped::full)
    }

    fn certificate_codec_config_unbounded(&self) -> <<Ed as Verifier>::Certificate as Read>::Cfg {
        Ed::certificate_codec_config_unbounded()
    }
}

impl SingleDbEngine<EpochProvider> {
    fn committees(total: usize, rosters: &[Vec<usize>]) -> Self {
        // A name keeps its key even when its signing index changes.
        let keys: Vec<_> = (0..total)
            .map(|i| PrivateKey::from_seed(i as u64))
            .collect();
        let participants: Vec<_> = keys.iter().map(|key| key.public_key()).collect();
        let all = Set::try_from(participants.clone()).unwrap();
        let committees: Vec<_> = rosters
            .iter()
            .map(|indices| {
                assert!(!indices.is_empty());
                indices
                    .iter()
                    .map(|&i| participants[i].clone())
                    .try_collect::<Committee>()
                    .expect("duplicate participant")
            })
            .collect();

        // A verifier can authenticate a floor before joining its committee.
        let providers = keys
            .iter()
            .map(|key| {
                let schemes = committees
                    .iter()
                    .map(|roster| {
                        let participants = BiMap::from(roster.clone());
                        let scheme = if roster.position(&key.public_key()).is_some() {
                            Ed::signer(NAMESPACE, participants, key.clone()).unwrap()
                        } else {
                            Ed::verifier(NAMESPACE, participants)
                        };
                        Arc::new(scheme)
                    })
                    .collect();
                EpochProvider(Arc::new(schemes))
            })
            .collect();
        let nodes = keys
            .iter()
            .map(|_| Node {
                all: all.clone(),
                anchors: Default::default(),
                entries: Default::default(),
                observations: Default::default(),
                wait_for: Default::default(),
            })
            .collect();
        Self {
            participants,
            providers,
            epochs: Some(nodes),
            enable_state_sync: true,
            sync_config: SyncEngineConfig {
                fetch_batch_size: SYNC_BATCH_SIZE,
                apply_batch_size: NZU64!(64),
                max_outstanding_requests: NZUsize!(8),
            },
            retained_marshal_blocks: 256,
            elector: RoundRobin::default(),
        }
    }
}

#[derive(Clone)]
pub(super) struct Node<S: Scheme> {
    all: Set<PublicKey>,
    pub(super) observations: Arc<Mutex<Observations>>,
    wait_for: Arc<Mutex<Sources<S>>>,
    // The external bootstrap input survives a task abort, independently of block retention.
    anchors: Arc<Mutex<BTreeMap<Epoch, Floor<S, Digest>>>>,
    entries: Arc<Mutex<Vec<Entry>>>,
}

impl<S: Scheme<Name = PublicKey>> Node<S> {
    pub(super) async fn wait_for_crossing(&self, context: &Context) {
        let sources = std::mem::take(&mut *self.wait_for.lock());
        for source in sources {
            while source
                .get_processed()
                .await
                .is_none_or(|p| p.height().get() < 65)
            {
                context.sleep(Duration::from_millis(25)).await;
            }
        }
    }

    pub(super) fn track(
        &self,
        peers: &mut simulated::Manager<PublicKey, Context>,
        id: u64,
        scheme: &S,
    ) {
        let primary = scheme.participants();
        let secondary = self
            .all
            .iter()
            .filter(|name| primary.position(name).is_none())
            .cloned()
            .try_collect()
            .unwrap();
        peers.track(id, TrackedPeers::new(primary.clone(), secondary));
    }

    pub(super) fn start(
        &self,
        recovered: Epoch,
        floor: Option<Finalization<S, Digest>>,
        genesis: Digest,
    ) -> (Epoch, Floor<S, Digest>) {
        let mut anchors = self.anchors.lock();
        anchors
            .entry(Epoch::zero())
            .or_insert(Floor::Genesis(genesis));
        let mut epoch = recovered;
        if let Some(proof) = floor {
            let selected = proof.round().epoch();
            anchors.insert(selected, Floor::Finalized(proof));
            epoch = epoch.max(selected);
        }
        (epoch, anchors[&epoch].clone())
    }

    pub(super) fn save_boundary(&self, epoch: Epoch, digest: Digest) -> Floor<S, Digest> {
        self.anchors.lock().insert(epoch, Floor::Genesis(digest));
        Floor::Genesis(digest)
    }

    pub(super) fn entered(&self, epoch: Epoch, scheme: &S, ack: Option<Exact>) {
        self.entries
            .lock()
            .push((epoch, scheme.participants().clone(), scheme.me()));
        if let Some(ack) = ack {
            ack.acknowledge();
        }
    }
}

type Delivery = (Epoch, Digest, Exact);

#[derive(Clone)]
pub(super) struct Boundary(FixedEpocher, mpsc::UnboundedSender<Delivery>);

impl Boundary {
    pub(super) fn channel(epocher: FixedEpocher) -> (Self, mpsc::UnboundedReceiver<Delivery>) {
        let (tx, rx) = mpsc::unbounded_channel();
        (Self(epocher, tx), rx)
    }
}

impl Reporter for Boundary {
    type Activity = Update<Block>;

    fn report(&mut self, update: Self::Activity) -> Feedback {
        if let Update::Block(block, ack) = update {
            let info = self.0.containing(block.height()).unwrap();
            if block.height() != info.last() {
                ack.acknowledge();
            } else if self.1.send((info.epoch(), block.digest(), ack)).is_err() {
                return Feedback::Closed;
            }
        }
        Feedback::Ok
    }
}

pub(super) struct Driver {
    boundaries: mpsc::UnboundedReceiver<Delivery>,
    votes: MuxHandle<NetworkSender>,
    certificates: MuxHandle<NetworkSender>,
    resolver: MuxHandle<NetworkSender>,
    vote_backup: Backup,
    certificate_backup: Backup,
}

impl Driver {
    pub(super) fn new(
        context: &Context,
        boundaries: mpsc::UnboundedReceiver<Delivery>,
        votes: ChannelPair<PublicKey>,
        certificates: ChannelPair<PublicKey>,
        resolver: ChannelPair<PublicKey>,
    ) -> Self {
        let (mux, votes, vote_backup) = Muxer::builder(context.child("votes"), votes.0, votes.1)
            .with_backup()
            .build();
        mux.start();
        let (mux, certificates, certificate_backup) = Muxer::builder(
            context.child("certificates"),
            certificates.0,
            certificates.1,
        )
        .with_backup()
        .build();
        mux.start();
        let (mux, resolver) = Muxer::new(context.child("resolver"), resolver.0, resolver.1);
        mux.start();
        Self {
            boundaries,
            votes,
            certificates,
            resolver,
            vote_backup,
            certificate_backup,
        }
    }

    pub(super) async fn register(&mut self, epoch: Epoch) -> (Channel, Channel, Channel) {
        let id = epoch.get();
        (
            self.votes.register(id).await.unwrap(),
            self.certificates.register(id).await.unwrap(),
            self.resolver.register(id).await.unwrap(),
        )
    }

    pub(super) async fn next<S: Scheme<Name = PublicKey>>(
        &mut self,
        epoch: Epoch,
        marshal: &Mailbox<S, Standard<Block>>,
        engine: &mut Handle<()>,
    ) -> (Digest, Exact) {
        let last = FixedEpocher::new(EPOCH_SIZE).last(epoch).unwrap();
        loop {
            let (other, (sender, _)) = select! {
                result = &mut *engine => panic!("engine {epoch} stopped: {result:?}"),
                delivery = self.boundaries.recv() => {
                    let (closed, digest, ack) = delivery.unwrap();
                    assert_eq!(closed, epoch);
                    return (digest, ack);
                },
                vote = self.vote_backup.recv() => vote.unwrap(),
                cert = self.certificate_backup.recv() => cert.unwrap(),
            };
            if other > epoch.get() {
                marshal.hint_finalized(last, NonEmptyVec::new(sender));
            }
        }
    }
}

/// Per-node observations survive task restarts and are reset for each simulation.
#[derive(Default, Debug)]
pub(super) struct Observations {
    pub(super) prune: bool,
    pub(super) boots: Vec<(Option<Height>, Option<Height>)>,
    pub(super) archive: BTreeMap<u64, bool>,
    // Each sync records the probe selection and the floor the plan keeps.
    pub(super) syncs: Vec<(Digest, Digest)>,
    pub(super) applied: BTreeSet<Height>,
    reply: Option<IoBuf>,
    stale: bool,
    swapped: BTreeSet<PublicKey>,
    hold_sync: bool,
    held: usize,
    watch: BTreeMap<Digest, usize>,
    fetched: Vec<(PublicKey, Digest)>,
}

#[derive(Debug)]
pub(super) enum Traffic {
    Probe,
    Backfill,
    Sync,
}

#[derive(Debug)]
pub(super) struct Inspect {
    inner: simulated::Receiver<PublicKey>,
    traffic: Traffic,
    observations: Option<Arc<Mutex<Observations>>>,
}

impl Inspect {
    pub(super) fn wrap<S: Scheme>(
        pair: ChannelPair<PublicKey>,
        node: Option<&Node<S>>,
        traffic: Traffic,
    ) -> (NetworkSender, Self) {
        (
            pair.0,
            Self {
                inner: pair.1,
                traffic,
                observations: node.map(|node| node.observations.clone()),
            },
        )
    }
}

impl Receiver for Inspect {
    type Name = PublicKey;
    type Error = <simulated::Receiver<PublicKey> as Receiver>::Error;

    async fn recv(&mut self) -> Result<Message<PublicKey>, Self::Error> {
        loop {
            let (peer, mut bytes) = self.inner.recv().await?;
            let Some(observations) = &self.observations else {
                return Ok((peer, bytes));
            };
            let mut seen = observations.lock();
            match self.traffic {
                // A request contains only the tag. Preserve the response tag and replace its proof.
                Traffic::Probe if bytes.len() > 1 => {
                    if let Some(reply) = seen.reply.clone()
                        && (!seen.stale || seen.swapped.insert(peer.clone()))
                    {
                        bytes = [&bytes.as_ref()[..1], reply.as_ref()].concat().into();
                    }
                }
                Traffic::Sync if seen.hold_sync => {
                    seen.held += 1;
                    continue;
                }
                Traffic::Backfill => {
                    // Both block-only and certified responses end with the encoded block.
                    for (&digest, &size) in &seen.watch {
                        if bytes.len() >= size
                            && Sha256::hash(&[&bytes.as_ref()[bytes.len() - size..]]) == digest
                        {
                            seen.fetched.push((peer.clone(), digest));
                            break;
                        }
                    }
                }
                _ => {}
            }
            return Ok((peer, bytes));
        }
    }

    fn capacity(&self) -> NonZeroUsize {
        self.inner.capacity()
    }
}
