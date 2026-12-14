//! The ordered mode on a Multimmit committee.
//!
//! Every validator runs the engine with an [`Inline`] producer, the marshal, an executor whose
//! application is stateful's ordered mode, aggregation over the executed chain's checkpoints, and
//! a checkpoint probe. A validator that joins late state-syncs to a checkpoint its peers certified,
//! and resumes its marshal from a floor they serve, instead of executing the chain from genesis.

use super::{
    common::{PAGE_CACHE_SIZE, PAGE_SIZE},
    mocks::digested,
    ordered::{Stage, State, Tally, Worth, read_counter, until_applied},
    single_db_app::{Qmdb, qmdb_config},
};
use crate::{
    executor::{
        self, Checkpoints, Executor, Halt, StoreConfig,
        probe::{self, Local, Probe},
    },
    stateful::{
        PruneConfig,
        db::{SyncEngineConfig, p2p as qmdb_resolver},
        ordered,
    },
};
use commonware_broadcast::buffered;
use commonware_consensus::{
    Application, Epochable as _, Heightable as _,
    ancestry::Ancestry,
    multimmit::{
        self, Planes, Running,
        checkpoint::Scheme as CheckpointScheme,
        config::Tuning,
        marshal::{self as marshal, Inline, SchemeVerifier, ServiceHandle},
        mocks::{Bls, Committee, MockBody},
        types::{Context as Producing, TransactionBlock},
    },
    types::{Height, Participant, ViewDelta},
};
use commonware_cryptography::{
    Digested, Digestible as _, Sha256, bls12381::primitives::variant::MinPk, ed25519,
    sha256::Digest,
};
use commonware_p2p::simulated::{Config as NetworkConfig, Link, Network, Oracle};
use commonware_parallel::Sequential;
use commonware_resolver::p2p as resolver;
use commonware_runtime::{
    Clock as _, Handle, Quota, Runner as _, Spawner as _, Supervisor as _,
    buffer::paged::{self, CacheRef},
    deterministic,
};
use commonware_storage::{mmr, translator::TwoCap};
use commonware_utils::{NZDuration, NZU32, NZU64, NZUsize, acknowledgement::Exact, probability};
use std::{
    collections::HashMap,
    num::{NonZeroU64, NonZeroUsize},
    time::Duration,
};

const NAMESPACE: &[u8] = b"_COMMONWARE_GLUE_ORDERED_MULTIMMIT_TEST";
const CHECKPOINT_NAMESPACE: &[u8] = b"_COMMONWARE_GLUE_ORDERED_MULTIMMIT_TEST_CHECKPOINTS";
const VALIDATORS: u32 = 6;
const QUOTA: Quota = Quota::per_second(NZU32!(1_024));
const LINK: Link = Link {
    latency: Duration::from_millis(10),
    jitter: Duration::from_millis(1),
    success_rate: probability!(1.0),
};

/// Blocks per checkpoint.
const INTERVAL: NonZeroU64 = NZU64!(8);
const WINDOW: NonZeroU64 = NZU64!(8);

/// Inputs marshal delivers before one is acknowledged.
const ACK_WINDOW: NonZeroUsize = NZUsize!(16);

const DATA: u64 = 0;
const CONSENSUS: u64 = 1;
const CERTIFICATES: u64 = 2;
const ENGINE_RESOLVER: u64 = 3;
const MARSHAL_RESOLVER: u64 = 4;
const MARSHAL_BROADCAST: u64 = 5;
const AGGREGATION: u64 = 6;
const PROBE: u64 = 7;
const QMDB: u64 = 8;

type Input = TransactionBlock<Sha256, MockBody>;
type Marshal = marshal::Mailbox<Sha256, Bls<MinPk>, MockBody>;
type Scheme = CheckpointScheme<ed25519::PublicKey, MinPk>;
type Chain = executor::Mailbox<State>;
type Resolver = qmdb_resolver::Mailbox<Qmdb<deterministic::Context>, mmr::Family, Op, Digest>;
type Op = <Qmdb<deterministic::Context> as commonware_storage::qmdb::sync::Source>::Op;

/// Builds each producer block with a body worth its chain and height.
#[derive(Clone)]
struct Producer;

impl Application<deterministic::Context> for Producer {
    type Context = Producing<Digest>;
    type Block = Input;
    type Input = ();

    async fn propose(
        &mut self,
        (_, context): (deterministic::Context, Self::Context),
        _: impl Ancestry<Input>,
        _: (),
    ) -> Option<Digested<Input>> {
        let value = u64::from(context.chain().get()) * 1_000 + context.height().get();
        Some(digested(TransactionBlock::from_context(
            context,
            MockBody(value),
        )))
    }

    async fn verify(
        &mut self,
        _: (deterministic::Context, Self::Context),
        _: impl Ancestry<Input>,
    ) -> bool {
        true
    }
}

impl Worth for Input {
    fn worth(&self) -> u64 {
        self.body().0
    }
}

/// Asserts that every prepared input `tally` executed was prepared before it executed, and that
/// nearly every executed input was prepared.
///
/// Marshal reports inputs final before it orders them, so the executor prepares them well ahead.
/// Preparing only the inputs delivered behind others that have not executed leaves many more
/// unprepared.
fn assert_prepared_ahead(tally: &Tally<Input>) {
    let mut first: HashMap<(Stage, Digest), usize> = HashMap::new();
    for (position, entry) in tally.stages.lock().iter().enumerate() {
        first.entry(*entry).or_insert(position);
    }
    let (mut executed, mut ahead) = (0, 0);
    for (&(stage, digest), &position) in &first {
        if stage != Stage::Executed {
            continue;
        }
        executed += 1;
        if let Some(&prepared) = first.get(&(Stage::Prepared, digest)) {
            assert!(
                prepared < position,
                "an input executed before it was prepared"
            );
            ahead += 1;
        }
    }
    assert!(
        ahead * 10 >= executed * 9,
        "only {ahead} of {executed} executed inputs were prepared"
    );
}

/// A running validator.
struct Validator {
    chain: Chain,
    marshal: Marshal,
    stateful: ordered::Mailbox<deterministic::Context, Tally<Input>, Sequential>,
    checkpoints: Checkpoints<Scheme, State>,
    tally: Tally<Input>,
    driver: Handle<()>,
    _engine: Running<Digest>,
    _marshal: ServiceHandle,
    _handles: Vec<Handle<()>>,
    _executor: Handle<Result<(), Halt>>,
}

impl Validator {
    /// Returns the applied counter.
    async fn counter(&self) -> u64 {
        let databases = self
            .stateful
            .subscribe_databases()
            .await
            .expect("stateful is running");
        read_counter(&databases).await
    }
}

/// A Multimmit committee on a simulated network.
struct Cluster {
    context: deterministic::Context,
    committee: Committee<Bls<MinPk>>,
    oracle: Oracle<ed25519::PublicKey, deterministic::Context>,
}

impl Cluster {
    async fn new(context: deterministic::Context) -> Self {
        let committee = Committee::<Bls<MinPk>>::builder(7, VALIDATORS)
            .namespace(NAMESPACE)
            .build();
        let (network, oracle) = Network::new_with_peers(
            context.child("network"),
            NetworkConfig {
                max_size: 8 * 1024 * 1024,
                max_peers_per_set: NZUsize!(committee.identities.len()),
                disconnect_on_block: true,
                tracked_peer_sets: NZUsize!(1),
            },
            committee.identities.clone(),
        )
        .await;
        network.start();
        for a in &committee.identities {
            for b in &committee.identities {
                if a != b {
                    oracle.add_link(a.clone(), b.clone(), LINK).await.unwrap();
                }
            }
        }
        Self {
            context,
            committee,
            oracle,
        }
    }

    /// Starts validator `index`. A joining validator starts its executor from the newest
    /// checkpoint its peers certified, and its marshal from a floor they serve.
    async fn start(&self, index: usize, joining: bool) -> Validator {
        let context = self
            .context
            .child("validator")
            .with_attribute("index", index);
        let identity = self.committee.identities[index].clone();
        let control = self.oracle.control(identity.clone());
        let mut channels = Vec::new();
        for channel in [
            DATA,
            CONSENSUS,
            CERTIFICATES,
            ENGINE_RESOLVER,
            MARSHAL_RESOLVER,
            MARSHAL_BROADCAST,
            AGGREGATION,
            PROBE,
            QMDB,
        ] {
            channels.push(Some(control.register(channel, QUOTA).await.unwrap()));
        }
        let mut channel = |id: u64| channels[id as usize].take().unwrap();
        let prefix = format!("validator_{index}");
        let page_cache = CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE);
        let mut handles = Vec::new();

        // Marshal disseminates, stores, and orders producer blocks.
        let (broadcast, buffer) = buffered::Engine::new(
            context.child("body_broadcast"),
            buffered::Config {
                public_key: identity.clone(),
                mailbox_size: NZUsize!(256),
                deque_size: 256,
                priority: false,
                codec_config: (),
                peer_provider: self.oracle.manager(),
                blocker: control.clone(),
                strategy: Sequential,
            },
        );
        handles.push(broadcast.start(channel(MARSHAL_BROADCAST)));
        let limits = marshal::Limits {
            max_pending_acks: ACK_WINDOW,
            blocks_per_segment: NZU64!(16),
            ..Default::default()
        };
        let config = marshal::Config::new(
            &self.committee.config,
            prefix.clone(),
            CacheRef::new(paged::page_size(4_096), NZUsize!(16)),
            (),
        )
        .with_limits(limits);
        let (mut service, bridge) = marshal::open(context.child("marshal"), config, buffer)
            .await
            .expect("marshal opens");
        let (resolver_engine, resolver) = resolver::Engine::new(
            context.child("marshal_resolver"),
            resolver::Config {
                peer_provider: self.oracle.manager(),
                blocker: control.clone(),
                consumer: bridge.clone(),
                producer: bridge,
                mailbox_size: NZUsize!(256),
                me: Some(identity.clone()),
                // Far above the link's round trip. A validator that starts behind fetches what it
                // missed before peers prune it, so an attempt sent to the validator that never
                // starts must not use up that window.
                fetch_timeout: NZDuration!(Duration::from_millis(500)),
                fetch_retry_delay: Duration::from_millis(100),
                priority_requests: false,
                priority_responses: false,
            },
        );
        handles.push(resolver_engine.start(channel(MARSHAL_RESOLVER)));
        let relay = service.relay(
            self.committee
                .config
                .producer_chain(Participant::from_usize(index)),
        );

        // The ordered mode is both the executor's application and its consumer.
        let (qmdb_resolver, resolvers): (_, Resolver) =
            qmdb_resolver::Actor::<_, ed25519::PublicKey, _, _, mmr::Family, Qmdb<_>>::new(
                context.child("qmdb_resolver"),
                qmdb_resolver::Config {
                    peer_provider: self.oracle.manager(),
                    blocker: control.clone(),
                    database: None,
                    operation_codec_config: (),
                    mailbox_size: NZUsize!(256),
                    me: Some(identity.clone()),
                    fetch_timeout: NZDuration!(Duration::from_secs(2)),
                    fetch_retry_delay: Duration::from_millis(100),
                    max_serve_ops: NZU64!(64),
                    priority_requests: false,
                    priority_responses: false,
                },
            );
        handles.push(qmdb_resolver.start(channel(QMDB)));
        let tally = Tally::default();
        let (stateful, stateful_mailbox) = ordered::Stateful::init(
            context.child("stateful"),
            ordered::Config {
                application: tally.clone(),
                db_config: qmdb_config(&prefix, page_cache.clone()),
                resolvers,
                sync_config: SyncEngineConfig {
                    fetch_batch_size: NZU64!(16),
                    apply_batch_size: NZU64!(64),
                    max_outstanding_requests: NZUsize!(4),
                },
                mailbox_size: NZUsize!(256),
                // Multimmit finalizes several blocks a view, so peers must retain a checkpoint's
                // state for longer than a joining validator waits between sampled targets. Marshal
                // prunes exactly to a floor, so peers also keep enough inputs for a validator that
                // starts behind to fetch what it missed, even after a few attempts time out
                // against the validator that never starts.
                prune_config: Some(PruneConfig {
                    maintenance_interval: NZUsize!(4),
                    retained_marshal_blocks: 512,
                    retained_qmdb_blocks: 64,
                }),
                strategy: Sequential,
            },
        );
        let (executor, inbox, chain) =
            Executor::<_, _, Marshal, _, TwoCap, Exact, Sequential>::init(
                context.child("executor"),
                executor::Config {
                    execute: stateful_mailbox.clone(),
                    consumer: stateful_mailbox.clone(),
                    ack_window: ACK_WINDOW,
                    epoch: self.committee.config.epoch(),
                    start: if joining {
                        executor::Start::Checkpoint
                    } else {
                        executor::Start::Genesis
                    },
                    store: StoreConfig {
                        partition_prefix: prefix.clone(),
                        translator: TwoCap,
                        page_cache: page_cache.clone(),
                        items_per_section: NZU64!(16),
                        write_buffer: NZUsize!(4_096),
                        replay_buffer: NZUsize!(4_096),
                        codec_config: (),
                    },
                    mailbox_size: NZUsize!(256),
                    strategy: Sequential,
                },
            )
            .await;
        let verifier = SchemeVerifier::new(
            context.child("marshal_verifier"),
            self.committee.verifier.clone(),
            Sequential,
        );
        let (marshal, marshal_handle) = service.start(resolver, verifier, inbox);

        // Aggregation certifies the executed chain's checkpoints with the committee's
        // nullification key.
        let scheme = self.committee.signers[index].checkpoint(CHECKPOINT_NAMESPACE);
        let checkpoints = Checkpoints::<Scheme, State>::new(chain.clone(), INTERVAL);
        let driver = executor::CheckpointDriver::new(
            context.child("checkpoints"),
            executor::CheckpointConfig {
                checkpoints: checkpoints.clone(),
                scheme: scheme.clone(),
                blocker: control.clone(),
                retry_timeout: NZDuration!(Duration::from_millis(500)),
                window: WINDOW,
                strategy: Sequential,
            },
        );
        let driver = driver.start(channel(AGGREGATION));

        // Every validator serves its newest checkpoint; a joining one also samples its peers'.
        let (probe, sampler) = Probe::new(probe::Config {
            context: context.child("probe"),
            scheme,
            strategy: Sequential,
            blocker: control.clone(),
            block_codec: (),
            floor_codec: self.committee.codec(),
            retry_timeout: NZDuration!(Duration::from_millis(500)),
            max_response_size: NZUsize!(1024 * 1024),
            mailbox_size: NZUsize!(16),
        });
        handles.push(probe.start(
            channel(PROBE),
            Local {
                checkpoints: checkpoints.clone(),
                marshal: marshal.clone(),
            },
        ));

        // The engine orders the blocks the inline producer builds.
        let engine = multimmit::Engine::open(
            context.child("engine"),
            multimmit::Config::<Sha256, _, _, _, _, _, _, _> {
                scheme: self.committee.signers[index].clone(),
                genesis: self.committee.config.genesis().clone(),
                tuning: Tuning {
                    production_interval: Duration::from_millis(100),
                    view_retention: ViewDelta::new(16),
                    ..Tuning::new(Duration::from_millis(500))
                },
                automaton: Inline::new(context.child("producer"), Producer, marshal.clone()),
                relay,
                reporter: marshal.clone(),
                strategy: Sequential,
                critical_strategy: Sequential,
                blocker: control,
                partition_prefix: prefix,
                page_cache: CacheRef::new(paged::page_size(4_096), NZUsize!(8)),
                mailbox_size: NZUsize!(256),
            },
        )
        .await
        .expect("engine opens");
        let mut engine = engine.start(Planes {
            data: channel(DATA),
            consensus: channel(CONSENSUS),
            certificates: channel(CERTIFICATES),
            resolver: channel(ENGINE_RESOLVER),
        });

        let executor = executor.start(marshal.clone());
        handles.push(stateful.start(chain.clone()));
        if joining {
            handles.push(context.child("join").spawn({
                let (marshal, chain) = (marshal.clone(), chain.clone());
                move |context| {
                    probe::join(
                        context,
                        sampler,
                        marshal,
                        chain,
                        NZDuration!(Duration::from_millis(500)),
                    )
                }
            }));
        }
        engine.ready().await.expect("engine becomes ready");
        Validator {
            chain,
            marshal,
            stateful: stateful_mailbox,
            checkpoints,
            tally,
            driver,
            _engine: engine,
            _marshal: marshal_handle,
            _handles: handles,
            _executor: executor,
        }
    }
}

#[test]
fn validators_execute_certify_and_prune_one_chain() {
    deterministic::Runner::timed(Duration::from_secs(600)).start(|context| async move {
        let committee = Cluster::new(context.child("committee")).await;
        let mut validators = Vec::new();
        for index in 0..VALIDATORS as usize {
            validators.push(committee.start(index, false).await);
        }
        // The run is long enough for pruning to reach blocks the engine still verifies: pruning
        // those would stall the chain.
        until_applied(&context, validators.iter().map(|v| &v.tally), 1_000).await;

        // Every validator executed the same chain, and certified checkpoints of it.
        let reference = validators[0]
            .chain
            .block_at(Height::new(1_000))
            .await
            .unwrap();
        for validator in &validators {
            let block = validator.chain.block_at(Height::new(1_000)).await.unwrap();
            assert_eq!(block, reference);
            let latest = validator
                .checkpoints
                .latest()
                .expect("a checkpoint is certified");
            let height = validator.checkpoints.height(latest.item.height).unwrap();
            if let Some(block) = validator.chain.block_at(height).await {
                assert_eq!(block.digest(), latest.item.digest);
            }
        }
        assert!(validators[0].counter().await > 0);

        // Each validator prepared inputs ahead of executing them.
        for validator in &validators {
            assert_prepared_ahead(&validator.tally);
        }

        // Pruning reclaimed the first executed block and, once the engine released it, the first
        // input's body, so retention stays bounded.
        for validator in &validators {
            assert!(validator.chain.block_at(Height::new(1)).await.is_none());
            let first = validator
                .tally
                .first
                .lock()
                .clone()
                .expect("an input is executed");
            let block = validator
                .marshal
                .get_block(first.reference())
                .await
                .unwrap();
            assert!(block.is_none(), "marshal retains the first input");
        }
    });
}

#[test]
fn a_late_validator_state_syncs_to_a_certified_checkpoint() {
    deterministic::Runner::timed(Duration::from_secs(180)).start(|context| async move {
        let committee = Cluster::new(context.child("committee")).await;
        let mut validators = Vec::new();
        for index in 0..VALIDATORS as usize - 1 {
            validators.push(committee.start(index, false).await);
        }
        until_applied(&context, validators.iter().map(|v| &v.tally), 48).await;

        // Peers pruned the first input, so the late validator must resume marshal from a floor.
        for validator in &validators {
            let first = validator
                .tally
                .first
                .lock()
                .clone()
                .expect("an input is executed");
            while validator
                .marshal
                .get_block(first.reference())
                .await
                .unwrap()
                .is_some()
            {
                context.sleep(Duration::from_millis(50)).await;
            }
        }

        // The late validator holds the chain only from the checkpoint it synced to. Blocks after
        // it that change no state skip the application's hook, so the first applied block may be
        // later.
        let late = committee.start(VALIDATORS as usize - 1, true).await;
        until_applied(&context, [&late.tally], 1).await;
        let first = late.tally.applied.lock()[0];
        let base = first / INTERVAL * INTERVAL.get() - 1;
        assert!(
            base > INTERVAL.get()
                && late.chain.block_at(Height::new(base)).await.is_some()
                && late.chain.block_at(Height::new(base - 1)).await.is_none(),
            "the late validator applied height {first}, not after a checkpoint"
        );

        // It then follows the chain the validators execute.
        let target = validators[0].tally.applied() + 16;
        until_applied(&context, [&late.tally, &validators[0].tally], target).await;
        let reference = validators[0]
            .chain
            .block_at(Height::new(target))
            .await
            .unwrap();
        assert_eq!(
            late.chain.block_at(Height::new(target)).await.unwrap(),
            reference
        );

        // A quorum needs three votes. Leave only two original signers and the late
        // validator. Move beyond every slot the other signers could have voted for.
        for validator in &mut validators[2..] {
            validator.driver.abort();
            let _ = (&mut validator.driver).await;
        }
        let last_possible = validators[2..]
            .iter()
            .map(|v| {
                v.checkpoints
                    .latest()
                    .map_or(0, |c| c.item.height.get() + 1)
            })
            .max()
            .unwrap()
            + WINDOW.get()
            - 1;
        while late
            .checkpoints
            .latest()
            .is_none_or(|c| c.item.height.get() <= last_possible)
        {
            context.sleep(Duration::from_millis(50)).await;
        }
    });
}
