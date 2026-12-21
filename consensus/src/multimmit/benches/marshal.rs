//! Marshal custody intake: producer blocks staged through the public mailbox until each is
//! durable.
//!
//! Every staged block travels marshal's custody path (appends to the custody stream and its
//! durability cuts) on the deterministic runtime's in-memory storage, so the measurement covers
//! host time spent in marshal and excludes disk latency.
//!
//! The timer stops only after the downstream work settles. Once every custody token resolves, a
//! short simulated sleep lets the deterministic executor run every task left ready before the
//! clock advances. Without that sleep, whether this work lands inside the measured interval
//! depends on the seed-shuffled order of the executor's ready queue.

use bytes::{Buf as _, BufMut};
use commonware_actor::Feedback;
use commonware_broadcast::buffered;
use commonware_codec::{
    Buf, EncodeSize, Error as CodecError, FixedSize, Read, ReadExt as _, Write,
};
use commonware_consensus::{
    Reporter,
    multimmit::{
        marshal::{Config, LqcVerifier, Update, open},
        mocks::{
            Committee, FnDsa,
            cluster::{BOUNDED_QUOTA, start_network},
        },
        types::{ChainId, Lqc, PathLimits, TransactionBlock},
    },
};
use commonware_cryptography::{Digestible, Hasher, Sha256, sha256::Digest as Sha256Digest};
use commonware_parallel::Sequential;
use commonware_resolver::p2p;
use commonware_runtime::{
    Clock as _, Metrics as _, Runner as _, Supervisor as _,
    buffer::paged::CacheRef,
    deterministic::{Config as RuntimeConfig, Runner as DeterministicRunner},
};
use commonware_utils::{
    Acknowledgement as _, NZDuration, NZU16, NZUsize, Participant, Widen, futures::try_join_all,
};
use criterion::{Criterion, Throughput, criterion_group};
use std::{
    convert::Infallible,
    sync::Arc,
    time::{Duration, Instant},
};

/// Validators in the committee that stages the blocks.
const PARTICIPANTS: u32 = 6;

/// Producer chains in the staging workload.
const CHAINS: u32 = 4;

/// Signing namespace for the custody workload.
const NAMESPACE: &[u8] = b"_COMMONWARE_CONSENSUS_MULTIMMIT_MARSHAL_BENCH";

/// Blocks staged together in one iteration.
const BLOCKS: usize = 512;

/// Bytes of payload in each staged block.
const BODY_BYTES: usize = 1_024;

/// Channel for fetching missing blocks and records.
const RESOLVER_CHANNEL: u64 = 0;

/// Separate channel for unsolicited block broadcasts.
const BROADCAST_CHANNEL: u64 = 1;

/// Seed shared by the scheduler and the committee fixture.
const RUNTIME_SEED: u64 = 0x5eed_c0de;

/// Most custody cuts the staged blocks may take to become durable. The blocks arrive together, so
/// appends coalesce while each cut is in flight.
const MAX_CUSTODY_CUTS: u64 = 16;

type Block = TransactionBlock<Sha256, Body>;

/// A fixed-size application body identified by its seed.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Body {
    seed: u64,
    payload: [u8; BODY_BYTES],
}

impl Body {
    fn new(seed: u64) -> Self {
        let mut payload = [0u8; BODY_BYTES];
        payload[..u64::SIZE].copy_from_slice(&seed.to_be_bytes());
        Self { seed, payload }
    }
}

impl Write for Body {
    fn write(&self, buf: &mut impl BufMut) {
        self.seed.write(buf);
        buf.put_slice(&self.payload);
    }
}

impl EncodeSize for Body {
    fn encode_size(&self) -> usize {
        u64::SIZE + BODY_BYTES
    }
}

impl Read for Body {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let seed = u64::read(buf)?;
        if buf.remaining() < BODY_BYTES {
            return Err(CodecError::EndOfBuffer);
        }
        let mut payload = [0u8; BODY_BYTES];
        buf.copy_to_slice(&mut payload);
        Ok(Self { seed, payload })
    }
}

impl Digestible for Body {
    type Digest = Sha256Digest;

    fn digest(&self) -> Sha256Digest {
        Sha256::hash(&[&self.seed.to_be_bytes(), &self.payload])
    }
}

/// Accepts every L-QC. The benchmark stages blocks and never finalizes them.
#[derive(Clone)]
struct AcceptAll;

impl LqcVerifier<Sha256, FnDsa> for AcceptAll {
    type Error = Infallible;

    async fn verify(&mut self, _: &Lqc<FnDsa, Sha256Digest>) -> Result<(), Self::Error> {
        Ok(())
    }
}

/// Acknowledges every delivered block at once.
#[derive(Clone)]
struct Acknowledge;

impl Reporter for Acknowledge {
    type Activity = Update<Block>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        let (Update::Block {
            acknowledgement, ..
        }
        | Update::Boundary {
            acknowledgement, ..
        }) = activity;
        acknowledgement.acknowledge();
        Feedback::Ok
    }
}

/// Opens one marshal, stages every block concurrently, and returns the host time until each
/// block is durable custody and the work it triggered has settled.
fn stage_blocks() -> Duration {
    let runtime = DeterministicRunner::new(
        RuntimeConfig::default()
            .with_seed(RUNTIME_SEED)
            .with_timeout(Some(Duration::from_secs(60))),
    );
    runtime.start(|context| async move {
        // Build one block per index, spread across the chains in turn.
        let committee = Committee::<FnDsa>::builder(RUNTIME_SEED, PARTICIPANTS)
            .namespace(NAMESPACE)
            .producers((0..CHAINS).map(Participant::new).collect())
            .limits(PathLimits::new(2, 2))
            .build();
        let chains = committee.codec().chains();
        let blocks = (0..BLOCKS)
            .map(|index| {
                let seed = Widen::<u64>::widen(index);
                let chain = ChainId::new(u32::try_from(index % chains).unwrap());
                let body = Body::new(seed);
                let header = committee.transaction_header(chain, body.digest());
                Arc::new(Block::new(header, body).unwrap())
            })
            .collect::<Vec<_>>();

        // Start the network, broadcast buffer, marshal, and resolver of one participant.
        let identity = committee.identities[0].clone();
        let oracle = start_network(&context, vec![identity.clone()], 4 * 1024 * 1024).await;
        let control = oracle.control(identity.clone());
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
                mailbox_size: NZUsize!(1024),
                deque_size: 16,
                priority: false,
                codec_config: (),
                peer_provider: oracle.manager(),
                blocker: control.clone(),
                strategy: Sequential,
            },
        );
        let broadcast = broadcast_engine.start(broadcast_network);
        let config = Config::new(
            &committee.config,
            "multimmit_marshal_bench".into(),
            CacheRef::new(NZU16!(1024), NZUsize!(64)),
            (),
        );
        let (service, bridge) =
            open::<_, Sha256, FnDsa, Body, _>(context.child("marshal"), config, buffer)
                .await
                .unwrap();
        let (resolver_engine, resolver) = p2p::Engine::new(
            context.child("resolver"),
            p2p::Config {
                peer_provider: oracle.manager(),
                blocker: control,
                consumer: bridge.clone(),
                producer: bridge,
                mailbox_size: NZUsize!(1024),
                me: Some(identity),
                fetch_timeout: NZDuration!(Duration::from_secs(1)),
                fetch_retry_delay: Duration::from_millis(100),
                priority_requests: false,
                priority_responses: false,
            },
        );
        let resolver_handle = resolver_engine.start(resolver_network);
        let (mailbox, mut marshal) = service.start(resolver, AcceptAll, Acknowledge);

        // Time staging until every block is durable custody.
        let started = Instant::now();
        let custody = try_join_all(
            blocks
                .iter()
                .map(|block| mailbox.stage_block(Arc::clone(block))),
        )
        .await
        .unwrap();
        try_join_all(custody.into_iter().map(|token| token.wait()))
            .await
            .unwrap();

        // Every task left ready runs before the clock reaches the end of this sleep.
        context.sleep(Duration::from_millis(1)).await;
        let elapsed = started.elapsed();

        // Storage is in memory, so the timing shows only intake CPU. The cut count checks that
        // staged blocks share durability cuts.
        let metrics = context.encode();
        let cuts = counter_total(&metrics, "custody_cuts_total");
        assert!(
            cuts > 0 && cuts <= MAX_CUSTODY_CUTS,
            "staged blocks must share custody cuts: {BLOCKS} blocks in {cuts} cuts"
        );

        marshal.abort();
        marshal.join().await.unwrap();
        resolver_handle.abort();
        broadcast.abort();
        elapsed
    })
}

/// Returns the total of every sample whose metric name ends with `suffix`.
fn counter_total(metrics: &str, suffix: &str) -> u64 {
    metrics
        .lines()
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| {
            let (sample, value) = line.rsplit_once(' ')?;
            let name = sample.split_once('{').map_or(sample, |(name, _)| name);
            name.ends_with(suffix)
                .then(|| value.parse::<u64>().ok())
                .flatten()
        })
        .sum()
}

fn bench_stage_blocks(c: &mut Criterion) {
    let mut group = c.benchmark_group(format!("{}::stage_blocks", module_path!()));
    group.throughput(Throughput::Elements(Widen::<u64>::widen(BLOCKS)));
    group.bench_function(format!("blocks={BLOCKS} body_bytes={BODY_BYTES}"), |b| {
        b.iter_custom(|iterations| (0..iterations).map(|_| stage_blocks()).sum::<Duration>());
    });
    group.finish();
}

criterion_group! {
    name = benches;
    config = Criterion::default().sample_size(10);
    targets = bench_stage_blocks
}
