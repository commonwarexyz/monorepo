//! Fuzzing for the glue [`commonware_glue::stateful`] module: the
//! [`Stateful`](commonware_glue::stateful::Stateful) actor under twins,
//! restarts, and every QMDB adapter class, and the
//! [`Probe`](commonware_glue::stateful::probe::Probe) actor under adversarial
//! peers. The twins and restart clusters each run once over the `any`
//! backend, with their own corpora, and once over a backend the input
//! selects.
//!
//! In the cluster targets, five engines run over four identities: three
//! correct identities with one engine each, and one compromised identity
//! running two engines that share a signing key. The compromised identity's
//! primary half runs the correct application; its secondary half runs a faulty
//! one. Every engine runs the real stack (Simplex, marshal in the Standard
//! `Deferred` configuration, the real `Stateful` actor, and a QMDB-backed
//! database set). The standard and coding Twins targets use the `any` backend,
//! and two more Twins targets, one per marshal variant, select the backend. The
//! restart targets run four correct identities instead and crash and restart
//! them on a schedule; the database-adapter restart target selects from every supported
//! backend class. The whole-cluster torn-crash target runs the same four correct
//! identities over every backend class and crashes the whole runtime instead, so
//! unsynced writes tear. The rollback target runs the same four correct identities
//! and confines one leader's proposal to one peer, over every backend class.
//! The committee target runs five to seven identities instead, one or two of
//! them Byzantine, each running the consensus fuzzers' Disrupter in place of
//! an engine, and crashes and restarts the correct ones over every backend
//! class.
//!
//! The Twins targets and runs whose clogs or slow links persist past GST
//! check safety only: the correct nodes must agree on the chain, on the
//! database state that chain produces, and on whether a block verifies. The
//! restart, database-adapter, torn-crash, clogged and multi-epoch targets also assert
//! post-GST liveness (I16) over all four correct nodes, and the state-sync
//! target over its three serving nodes and over its joiner when the joiner's
//! sync finished before GST or, in half of the runs, when the run stops every
//! proposal at GST until the joiner has synced to that fixed tip, whenever
//! periodic pruning is disabled and any
//! clogs and slow links heal at GST. With pruning enabled and no clog or slow
//! link armed, they assert it over the nodes that never crash when at most one
//! identity restarts or joins late, and stay safety-only otherwise; the rollback
//! target asserts I16 on every run (all four nodes when pruning is disabled or
//! `L` does not crash, and the surviving 3-node quorum `P`, `O1`, `O2` when
//! pruning is enabled and `L` crashes). The committee target asserts I16 over
//! its correct identities whenever it does not both prune and restart. Every
//! cluster target samples per-run
//! early handoff (`Application::prepare`), optimistic intra-term lookahead,
//! and the workload's branch key, which records each block's parent and view
//! so that siblings leave different states, from a tagged byte stream, and
//! from two more its engine settings: the timers, retention, forwarding and
//! skip policy of every engine, and a plan that gives some correct nodes their
//! own. A run with an aggressive setting checks safety only; a liveness-safe
//! run keeps its checks in windows its settings stretch. The
//! probe target checks that every floor the
//! discovering probe emits is justified by valid responses from distinct
//! committee members.
//!
//! # Layout
//!
//! - `framing` is the composable static-extension input format: typed config
//!   extensions at fixed offsets from byte 0, then a bounded byte tape.
//! - `input` holds the libFuzzer-facing inputs, their config extensions and
//!   their decoders.
//! - `network` splits the compromised identity's channels per the twins scenario.
//! - `app` holds the correct and faulty applications.
//! - `backend` holds the statically dispatched database backends: what differs
//!   between the QMDB adapter classes and nothing else.
//! - `marshal` holds the two marshal variants an engine may run, the standard
//!   `Deferred` wrapper over buffered block broadcast and the coding
//!   `Marshaled` wrapper over shard dissemination, and the type-erased
//!   application and reporter that keep consensus monomorphized once per
//!   variant rather than once per backend and application.
//! - `stack` builds one engine and is the unit a restart rebuilds.
//! - `knobs` draws a cluster run's engine settings: the knob registry, the
//!   per-node plan and the window scale.
//! - `runner` holds what the cluster drivers share: cluster setup, correct-node
//!   startup and restart, the height waiters, and the measurement point.
//! - `twins` is the byzantine driver: five engines, and under a storage fault
//!   plan one crash and restart of a correct identity. It runs over the
//!   standard marshal and, as its own targets, over the coding marshal and
//!   over a database backend the input selects under either marshal.
//! - `restarts` is the environment driver: four correct engines, crashed and
//!   restarted on a schedule, each on a host of its own unless a storage fault
//!   plan is armed.
//! - `hosts` runs each node of a restart run on a simulated machine of its own,
//!   so a node's crash stops every task of it and tears its unsynced writes
//!   while the other nodes keep running.
//! - `db_restarts` runs the restart driver over every database backend, with
//!   a storage fault plan drawn from the tape.
//! - `cluster_torn_crash` runs the database-adapter restart cluster through one
//!   to three crashes of the whole runtime, each tearing every node's unsynced
//!   writes, then recovers all four nodes on what the storage kept.
//! - `net_faults` runs the database-adapter restart cluster with clogs and
//!   slow links (the consensus fuzzers' plans) on its network.
//! - `multi_epoch` runs the restart cluster over the `any` backend with short
//!   epochs, crossing one to three epoch boundaries under restarts, clogs,
//!   slow links, pruning and a storage fault plan drawn from the tape, each
//!   node running one Simplex engine per epoch.
//! - `cluster_n7` runs a committee of five to seven identities over every
//!   database backend: one or two Byzantine identities, each running the
//!   consensus fuzzers' Disrupter on a host of its own, and correct engines
//!   on the others, crashed and restarted on a schedule.
//! - `rollback` runs the restart cluster over every database backend with one
//!   role-aware fault: the leader of a target term reaches one peer alone,
//!   the other three supersede the term, and the leader crashes and restarts
//!   or runs on.
//! - `soak`, a test module, runs the restart cluster through repeated cycles
//!   of a network cut, its heal and a restart, then reopens every node's
//!   database outside its engine and reads it back.
//! - `clean_faulty_clean`, a test module, runs the restart cluster through a
//!   clean stage, a middle stage and a clean stage, each on its own runtime
//!   over the storage the one before left, and compares the roots applied at
//!   every height and every node's reopened database with those of a clean
//!   run of the same sequence.
//! - `db_sync` drives a database set through state sync, pruning, replay,
//!   and a reopen at the anchor with no consensus above it, against peers
//!   that are sometimes slow and sometimes serve a divergent history.
//! - `state_sync` is the late-joiner driver: three correct engines run from
//!   genesis, a fourth joins later through peer state sync, and restarts, with
//!   a storage fault plan drawn from the tape, may interrupt the sync or
//!   follow its completion.
//! - `probe` drives the real `Probe` actors through their public boundaries
//!   under an adversarial event program and checks floor provenance.
//! - `observe` holds what a probe driver watches an actor through and seeds a
//!   marshal with.
//! - `invariants` records what each engine delivered, committed, and verified,
//!   and holds the checks.
//! - `liveness` implements the unified three-phase GST heal barrier and the
//!   post-GST liveness gate (I16).
//! - `reach` counts the labels of what each audited stateful run decides
//!   before its runtime starts and of the oracles it reached, for the reach
//!   audit; a run of the committee target records only its oracles there.
//! - `trace_oracle` collects the `WARN` and `ERROR` events of an all-honest
//!   cluster run and fails it on a forbidden processor event (I17).
//! - `torn_crash` crashes a whole runtime so unsynced writes can tear, keeping a
//!   scattered subset of each, and resumes the driver on what the storage kept.
//! - `yielding_sync` wraps every engine's storage so the restart drivers, and
//!   the Twins driver under a storage fault plan, can crash a node while a
//!   sync is in flight.
//! - `storage_io` fails one victim node's storage operations, or flips a bit
//!   in one of its closed blobs, on the database-adapter restart, multi-epoch,
//!   state-sync and Twins targets, and checks that the victim stops on the
//!   failure.

// A target-specific feature deliberately leaves shared generic support unused.
#![cfg_attr(not(feature = "stateful-all"), allow(dead_code))]

mod app;
mod backend;
#[cfg(all(test, feature = "stateful-cert-mock-restarts-db"))]
mod clean_faulty_clean;
#[cfg(feature = "stateful-cert-mock-cluster-n7")]
mod cluster_n7;
#[cfg(feature = "stateful-cert-mock-torn-crash-db")]
mod cluster_torn_crash;
#[cfg(feature = "stateful-cert-mock-restarts-db")]
mod db_restarts;
#[cfg(feature = "stateful-db-sync")]
mod db_sync;
pub(crate) mod framing;
mod hosts;
pub(crate) mod input;
mod invariants;
mod knobs;
mod liveness;
mod marshal;
#[cfg(feature = "stateful-cert-mock-multi-epoch")]
mod multi_epoch;
#[cfg(feature = "stateful-cert-mock-restarts-db-clog")]
mod net_faults;
#[cfg(any(
    feature = "stateful-cert-mock-rollback-db",
    feature = "stateful-cert-mock-twins",
    feature = "stateful-cert-mock-twins-coding"
))]
pub(crate) mod network;
pub(crate) mod observe;
#[cfg(feature = "stateful-probe")]
mod probe;
pub(crate) mod reach;
#[cfg(feature = "stateful-cert-mock-restarts-db-clog")]
pub mod release;
#[cfg(any(
    feature = "stateful-cert-mock-restarts",
    feature = "stateful-cert-mock-restarts-db"
))]
mod restarts;
#[cfg(feature = "stateful-cert-mock-rollback-db")]
mod rollback;
pub(crate) mod run_digest;
pub(crate) mod runner;
pub(crate) mod sizes;
#[cfg(all(test, feature = "stateful-cert-mock-restarts-db"))]
mod soak;
pub(crate) mod stack;
#[cfg(feature = "stateful-cert-mock-state-sync")]
mod state_sync;
mod storage_io;
mod tags;
mod torn_crash;
mod trace_oracle;
#[cfg(any(
    feature = "stateful-cert-mock-twins",
    feature = "stateful-cert-mock-twins-coding"
))]
mod twins;
mod yielding_sync;

#[cfg(feature = "stateful-cert-mock-cluster-n7")]
pub use cluster_n7::{
    ClusterN7Report, Committee, DisrupterStrategy, StatefulClusterN7FuzzInput,
    fuzz_stateful_cert_mock_cluster_n7, run_stateful_cluster_n7,
};
#[cfg(feature = "stateful-cert-mock-torn-crash-db")]
pub use cluster_torn_crash::{fuzz_stateful_cert_mock_torn_crash_db, run_stateful_torn_crash_db};
use commonware_consensus::simplex::{mocks::scheme::Scheme as MockScheme, types::Context};
use commonware_cryptography::{ed25519, sha256};
use commonware_utils::{NZU16, NZU64, NZUsize};
#[cfg(feature = "stateful-cert-mock-restarts-db")]
pub use db_restarts::{fuzz_stateful_cert_mock_restarts_db, run_stateful_db_restarts};
#[cfg(feature = "stateful-db-sync")]
pub use db_sync::{
    DbSyncCrash, DbSyncReport, SyncOutcome, fuzz_stateful_db_sync, run_stateful_db_sync,
};
pub use input::{
    DatabaseKind, PeerControls, ProbeEvent, PruneControls, SetShape, StatefulDbRestartsFuzzInput,
    StatefulDbSyncFuzzInput, StatefulProbeFuzzInput, StatefulRestartsFuzzInput,
    StatefulRollbackDbFuzzInput, StatefulStateSyncFuzzInput, StatefulTwinsDbFuzzInput,
    StatefulTwinsFuzzInput, SyncControls,
};
pub use invariants::Counts;
pub(crate) use knobs::reject_override;
pub use liveness::{LivenessOutcome, LivenessSkip};
use marshal::Marshal;
#[cfg(feature = "stateful-cert-mock-multi-epoch")]
pub use multi_epoch::{
    MultiEpochReport, StatefulMultiEpochClogFuzzInput, StatefulMultiEpochFuzzInput,
    fuzz_stateful_cert_mock_multi_epoch, run_stateful_multi_epoch,
};
#[cfg(feature = "stateful-cert-mock-restarts-db-clog")]
pub use net_faults::{
    NetFaults, NetFaultsReport, StatefulDbRestartsClogFuzzInput,
    fuzz_stateful_cert_mock_restarts_db_clog, run_stateful_db_restarts_clog,
};
#[cfg(feature = "stateful-probe")]
pub use probe::{ProbeReport, fuzz_stateful_probe, run_stateful_probe};
#[cfg(any(
    feature = "stateful-cert-mock-restarts",
    feature = "stateful-cert-mock-restarts-db"
))]
pub use restarts::{fuzz_stateful_cert_mock_restarts, run_stateful_restarts};
#[cfg(feature = "stateful-cert-mock-rollback-db")]
pub use rollback::{
    DOWN_STEP, FIRST_TARGET_VIEW, MAX_DOWN_STEPS, MAX_TERM_OFFSET, ROLLBACK_TAG, Roles,
    RollbackPlan, RollbackReport, STAGE_DELAYS_MS, Sighting, fuzz_stateful_cert_mock_rollback_db,
    run_stateful_rollback_db, target_view,
};
pub use runner::{Outcome, RunReport};
pub use stack::PipelineConfig;
#[cfg(feature = "stateful-cert-mock-state-sync")]
pub use state_sync::{fuzz_stateful_cert_mock_state_sync, run_stateful_state_sync};
use std::{
    num::{NonZeroU16, NonZeroU64, NonZeroUsize},
    time::Duration,
};
#[cfg(feature = "stateful-db-sync")]
pub use torn_crash::TornCrash;
#[cfg(feature = "stateful-cert-mock-twins")]
pub use twins::{fuzz_stateful_cert_mock_twins, run_stateful_twins};
#[cfg(feature = "stateful-cert-mock-twins-coding")]
pub use twins::{fuzz_stateful_cert_mock_twins_coding, run_stateful_twins_coding};
#[cfg(feature = "stateful-cert-mock-twins-coding-db")]
pub use twins::{fuzz_stateful_cert_mock_twins_coding_db, run_stateful_twins_coding_db};
#[cfg(feature = "stateful-cert-mock-twins-db")]
pub use twins::{fuzz_stateful_cert_mock_twins_db, run_stateful_twins_db};

/// Identity key type.
pub(crate) type PublicKey = ed25519::PublicKey;

/// Block and state digest type.
pub(crate) type Digest = sha256::Digest;

/// The mock certificate scheme. No real cryptography is used in the
/// signing or certificate path.
///
/// Non-attributable: the twins pair equivocates by construction, and this
/// harness has no use for the fault evidence attribution would produce.
pub(crate) type Scheme = MockScheme<PublicKey, false>;

/// The consensus context embedded in every block: the payload votes and
/// certificates name is the marshal variant's.
type Ctx<M> = Context<<M as Marshal>::Payload, PublicKey>;

/// Namespace for the mock certificate scheme fixture.
pub(crate) const NAMESPACE: &[u8] = b"glue_fuzz_stateful";

/// Identities in the validator set of every cluster target but the committee
/// target (`cluster_n7`). Quorum is three of four.
pub(crate) const NUM_IDENTITIES: u32 = 4;

/// Most identities in the validator set of any cluster target: the largest
/// committee of the committee target.
pub(crate) const MAX_IDENTITIES: u32 = 7;

/// Most adversarial twins rounds a run may script before its synchronous
/// suffix. A run may also script every round and have no suffix.
pub(crate) const MAX_PREFIX_ROUNDS: u8 = 16;

/// Upper bound on the suffix heights a run may require. The exact number
/// is drawn per run; reaching it is not required, since the run is also bounded.
pub(crate) const MAX_REQUIRED_HEIGHTS: u8 = 10;

/// Longest leader term a run may draw.
pub(crate) const MAX_TERM_LENGTH: u32 = 4;

/// Most finalized blocks between pruning attempts a restart run may draw.
pub(crate) const MAX_MAINTENANCE_INTERVAL: u8 = 8;

/// Most finalized blocks a restart run may retain beyond the acknowledgement
/// window before pruning.
pub(crate) const MAX_RETAINED_BLOCKS: u8 = 6;

/// Most heights the state-sync target's serving nodes apply before the
/// joiner starts.
pub(crate) const MAX_JOIN_AFTER: u8 = 6;

/// The unit of the state-sync target's joiner crash delay. The input's
/// documentation states this value.
pub(crate) const JOINER_CRASH_STEP: Duration = Duration::from_millis(10);

/// Most crash-delay steps the state-sync target's joiner may be given.
pub(crate) const MAX_JOINER_CRASH_STEPS: u8 = 40;

/// Most heights the database-set target's serving set applies before the
/// sync starts.
pub(crate) const MAX_SERVED_HEIGHTS: u8 = 8;

/// Most heights the database-set target's serving set applies while the sync
/// runs.
pub(crate) const MAX_EXTRA_HEIGHTS: u8 = 6;

/// Most heights the database-set target's serving set applies after the
/// sync converges.
pub(crate) const MAX_POST_HEIGHTS: u8 = 4;

/// Largest fetch or apply batch the database-set target syncs in.
pub(crate) const MAX_SYNC_BATCH: u64 = 16;

/// Answers in a peer's schedule before it repeats.
pub(crate) const PEER_SCHEDULE_LEN: usize = 32;

/// How long a delayed peer answer waits.
pub(crate) const PEER_DELAY: Duration = Duration::from_millis(50);

/// The unit of the tape-driven pause before each height served during a
/// sync.
pub(crate) const TIP_UPDATE_DELAY: Duration = Duration::from_millis(100);

/// Bound on the simulated duration of a database-set sync. Unlike the
/// cluster targets, reaching it is a failure: the peers answer honestly
/// eventually and the history is finite, so the coordinator must converge.
pub(crate) const SYNC_RUN_TIMEOUT: Duration = Duration::from_secs(600);

/// Bound on the simulated duration of a Twins run. A Twins run normally ends
/// when every correct node has applied its required suffix heights; this bound
/// exists so a stalled Twins cluster still terminates, and a run that hits it
/// is healthy, not a failure. Recovery targets bound Phase 2 through
/// `liveness.rs` instead.
pub(crate) const RUN_TIMEOUT: Duration = Duration::from_secs(30);

/// Twins cases sampled before one is selected.
pub(crate) const MAX_CASES: usize = 64;

/// Storage page size of every page cache but a cluster engine's database's.
pub(crate) const PAGE_SIZE: NonZeroU16 = NZU16!(1024);

/// Storage page size of a cluster engine's database partitions (`stack`),
/// below the size of an operation-log blob, so a closed log blob has
/// non-final pages a bit flip can land in.
pub(crate) const QMDB_PAGE_SIZE: NonZeroU16 = NZU16!(128);

/// Storage page cache size.
pub(crate) const PAGE_CACHE_SIZE: NonZeroUsize = NZUsize!(8);

/// Storage read/write buffer size.
pub(crate) const IO_BUFFER_SIZE: NonZeroUsize = NZUsize!(1024);

/// QMDB write buffer size.
pub(crate) const QMDB_INIT_BUFFER: NonZeroUsize = NZUsize!(1 << 12);

/// Tasks a QMDB initialization spawns to scan its log. With 1 it spawns none and builds its
/// index serially.
pub(crate) const QMDB_INIT_CONCURRENCY: NonZeroUsize = NZUsize!(1);

/// Actor mailbox capacity.
pub(crate) const MAILBOX_SIZE: NonZeroUsize = NZUsize!(100);

/// Epoch length of every cluster target but the multi-epoch one: one epoch
/// spans the whole run, so no engine crosses an epoch boundary.
pub(crate) const EPOCH_LENGTH: NonZeroU64 = NZU64!(u64::MAX);

/// Source probes in the probe target. With the discovering probe they form the
/// four-member committee, so `f + 1` is two.
pub(crate) const NUM_SOURCES: u8 = 3;

/// Highest finalized height a probe source may hold.
pub(crate) const MAX_SOURCE_HEIGHT: u8 = 5;

/// Heights per epoch in the probe target, so the source heights span three
/// epochs: heights 1 fall in epoch 0, 2 and 3 in epoch 1, 4 and 5 in epoch 2.
pub(crate) const PROBE_EPOCH_LENGTH: NonZeroU64 = NZU64!(2);

/// Epochs the discovering probe's provider can verify: 0 and 1. A
/// finalization from epoch 2 is unjudgeable.
pub(crate) const PROBE_KNOWN_EPOCHS: u64 = 2;

/// Highest minimum epoch a probe run may configure. At 1, epoch-0
/// finalizations are stale.
pub(crate) const MAX_MINIMUM_EPOCH: u8 = 1;

/// Longest event program a probe run may draw.
pub(crate) const MAX_PROBE_EVENTS: u8 = 24;

/// Largest junk payload a probe event may deliver. It is shorter than any
/// encoded response, so junk is never mistaken for a valid one.
pub(crate) const MAX_RAW_PAYLOAD: u8 = 32;

/// Most time steps one probe event may advance.
pub(crate) const MAX_ADVANCE_STEPS: u8 = 15;

/// The probe target's time unit: what one advance step spans, and how long
/// every event lets the actors settle.
pub(crate) const PROBE_STEP: Duration = Duration::from_millis(100);

/// How long the discovering probe waits for replies before re-requesting:
/// ten event settles and well within one advance, offset by a millisecond so
/// a retry never coincides with an event boundary.
pub(crate) const PROBE_RETRY_TIMEOUT: Duration = Duration::from_millis(1001);

/// Bound on the simulated duration of a probe run.
pub(crate) const PROBE_RUN_TIMEOUT: Duration = Duration::from_secs(20);
