//! Restarts of a four-node cluster on the storage a released version of the
//! code wrote.
//!
//! [`capture`] runs four correct engines under round-robin terms of one view
//! until each applies [`CAPTURED_HEIGHTS`], with every storage write applied
//! in call order ([`FaultConfig::in_call_order`]), runs the blocking check
//! (I20), the tracing oracle (I17) and the end-of-run checks, stops every
//! engine and takes a [`storage_fixture::snapshot`] of their partitions. It
//! then reads every voter journal from a copy of its partition, checks that
//! the journals hold every signature and certificate the run's mock ledger
//! issued, reads each node's canonical database root from a copy of its
//! database partitions, and starts each node once more, alone, to read the
//! processed height and the sync height its startup recovers. Its facts name
//! each node's identity, that root and those heights, the number and digest
//! of the records of its voter journal ([`JournalContent`], under
//! [`CHECK_JOURNAL_CONTENT`]), the ledger, and each node's records
//! (`EngineObservations::carried`), with the stop recorded as a crash of
//! every engine.
//!
//! [`restart`] checks, before any engine starts, that the fixture is of a
//! scenario of [`SCENARIOS`], that its identities are in participant order,
//! that it holds only partitions of the scenario's backend and a voter
//! journal for every node, that each node's carried records name only known
//! fields, hold no count above `carry::MAX_COUNT` and give an applied history
//! recording could have written, that the ledger names at most
//! `ledger::MAX_ISSUED` signatures and certificates, and that a height of
//! [`FRESH_HEIGHTS`] above the highest captured one exists
//! ([`INVALID_FIXTURE`]), and issues the ledger again from the schemes of
//! those identities. It restores the snapshot into a fresh runtime and,
//! reading every journal and database from a copy, requires each journal to
//! replay the number and digest of records its node's facts name, the
//! journals together to hold exactly the ledger's signatures and certificates
//! ([`JOURNAL_DIVERGED`]), and every database to give the captured root
//! ([`STATE_DIVERGED`]). It restarts the four engines on the restored storage
//! with the carried records, and requires every node to apply
//! [`FRESH_HEIGHTS`] above the highest height a node applied or processed
//! before the capture stopped it, within [`WINDOW`]. Then it runs, in order,
//! the blocking check (I20), the tracing oracle (I17) over the restart's
//! events, and the end-of-run checks over the records of both runs, requires
//! each restart's startup to recover at least the captured processed and sync
//! heights ([`STATE_DIVERGED`]), and fails last on missing progress
//! ([`NO_PROGRESS`]).

mod ledger;

use super::{
    Digest, NAMESPACE, NUM_IDENTITIES, PublicKey, QMDB_PAGE_SIZE, Scheme,
    app::Block,
    backend::{Any, Backend, Current, Databases},
    input::DatabaseKind,
    invariants::{self, EngineObservations},
    knobs::ClusterSettings,
    marshal::Standard,
    reject_override,
    run_digest::RecordedRunner as _,
    runner::{self, Cluster, CorrectEngine, NodeConfig},
    sizes,
    stack::{self, PipelineConfig},
    storage_io, trace_oracle,
    yielding_sync::{self, YieldingSyncContext},
};
use commonware_codec::{DecodeExt as _, Encode as _};
use commonware_consensus::{
    Handoff,
    simplex::elector::RoundRobin,
    types::{Height, TermLength, ViewDelta},
};
use commonware_consensus_fuzz_core::{
    journal_content::{CHECK_JOURNAL_CONTENT, JournalContent, try_journaled_artifacts},
    storage_fixture::{self, Fixture, StoredBlob, from_hex, hex},
};
use commonware_cryptography::{Sha256, certificate::mocks::Shared};
use commonware_glue::stateful::db::DatabaseSet as _;
use commonware_runtime::{
    Supervisor as _,
    buffer::paged::CacheRef,
    deterministic::{self, FaultConfig},
};
use commonware_utils::{Participant, ordered::Set};
use ledger::Ledger;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::Duration,
};

/// The scenarios a fixture can hold, each with the database backend its
/// cluster runs.
pub const SCENARIOS: [(&str, DatabaseKind); 2] = [
    ("glue_db_restarts_any", DatabaseKind::Any),
    ("glue_db_restarts_current", DatabaseKind::Current),
];

/// The seed of the capture's runtime, which a restart's runtime reuses.
pub const SEED: u64 = 0x5eed_0002;

/// Heights every node applies before the capture stops the cluster.
pub const CAPTURED_HEIGHTS: u64 = 6;

/// Heights above the highest captured one every node must apply after a
/// restart.
pub const FRESH_HEIGHTS: u64 = 4;

/// How long each wait of a run may take.
pub const WINDOW: Duration = Duration::from_secs(60);

/// The panic prefix of a restart whose nodes do not all apply
/// [`FRESH_HEIGHTS`] new heights within [`WINDOW`].
pub const NO_PROGRESS: &str = "glue release restart: no progress";

/// The panic prefix of a fixture a restart refuses before any engine starts.
pub const INVALID_FIXTURE: &str = "glue release restart: invalid fixture";

/// The panic prefix of a restored voter journal that does not replay the
/// number and digest of records its node's facts name, or of journals that
/// do not hold exactly the signatures and certificates of the fixture's
/// ledger.
pub const JOURNAL_DIVERGED: &str = "glue release restart: journal diverged";

/// The panic prefix of a restored database whose root differs from the
/// captured one, or of a restarted startup that recovers a lower processed
/// or sync height than the captured one.
pub const STATE_DIVERGED: &str = "glue release restart: state diverged";

/// A run's runtime timeout.
const TIMEOUT: Duration = Duration::from_secs(300);

/// The prefix of the partitions a database root is read from, followed by
/// the node's index.
const ROOT_COPY: &str = "release-root";

/// The prefix of the partitions a voter journal is read from, followed by
/// the node's index.
const JOURNAL_COPY: &str = "release-journal";

type Engine<B> = CorrectEngine<B, Standard, RoundRobin<Sha256>>;

/// What a restart measured, for comparing two restarts of one fixture.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Restarted {
    /// The highest height each node applied, in participant order.
    pub applied: Vec<u64>,
    /// The processed height each node's restarted startup recovered.
    pub processed: Vec<Option<u64>>,
    /// The runtime's auditor state when the run ended.
    pub auditor: String,
}

/// The scenario of the cluster over `kind`, if one is captured.
pub fn scenario(kind: DatabaseKind) -> Option<&'static str> {
    SCENARIOS
        .iter()
        .find(|(_, scenario)| *scenario == kind)
        .map(|(name, _)| *name)
}

/// Runs the capture scenario over `kind` and returns its fixture, which
/// names `release` as the release that wrote it.
///
/// # Panics
///
/// Panics when no scenario of [`SCENARIOS`] runs `kind`, when the run fails
/// a check, or when the knob override is set: the capture draws no cluster
/// settings.
pub fn capture(kind: DatabaseKind, release: &str) -> Fixture {
    reject_override("release::capture");
    let Some(name) = scenario(kind) else {
        panic!("glue release capture: no scenario runs {kind:?}");
    };
    match kind {
        DatabaseKind::Any => capture_over::<Any>(release, name),
        DatabaseKind::Current => capture_over::<Current>(release, name),
        other => panic!("glue release capture: no scenario runs {other:?}"),
    }
}

/// Restores `fixture` into a fresh runtime and restarts its cluster on it.
///
/// # Panics
///
/// Panics with one of [`INVALID_FIXTURE`], [`JOURNAL_DIVERGED`],
/// [`STATE_DIVERGED`] and [`NO_PROGRESS`], with the message of the failed
/// end-of-run check, or when the knob override is set: the restart draws no
/// cluster settings.
pub fn restart(fixture: &Fixture) -> Restarted {
    reject_override("release::restart");
    let kind = SCENARIOS
        .iter()
        .find(|(name, _)| *name == fixture.scenario)
        .map(|(_, kind)| *kind);
    match kind {
        Some(DatabaseKind::Any) => restart_over::<Any>(fixture),
        Some(DatabaseKind::Current) => restart_over::<Current>(fixture),
        _ => panic!("{INVALID_FIXTURE}: scenario {}", fixture.scenario),
    }
}

/// The pipeline every node runs: no early handoff, no lookahead, and the
/// branch key.
const fn pipeline() -> PipelineConfig {
    PipelineConfig {
        handoff: Handoff::Wait,
        optimistic_views: ViewDelta::zero(),
        branch_key: true,
    }
}

/// What node `index` runs with.
fn node_config(index: usize) -> NodeConfig<RoundRobin<Sha256>> {
    let nodes = ClusterSettings::DEFAULT.nodes(pipeline(), TermLength::ONE);
    NodeConfig::round_robin(TermLength::ONE, None, pipeline(), nodes[index])
}

/// Starts the four correct engines of `cluster`, each recording into its
/// entry of `observations`.
async fn start<B: Backend>(
    context: &deterministic::Context,
    cluster: &Cluster<Standard>,
    observations: &[EngineObservations],
) -> Vec<Engine<B>> {
    let mut engines = Vec::with_capacity(observations.len());
    for (index, node) in observations.iter().enumerate() {
        engines.push(
            Engine::<B>::start(context, cluster, index, node_config(index), node.clone()).await,
        );
    }
    engines
}

/// The partition prefix of node `index`.
fn prefix(index: usize) -> String {
    format!("engine-{index}")
}

/// Every storage partition of node `index`.
fn partitions<B: Backend>(index: usize) -> Vec<String> {
    stack::partitions::<B>(&prefix(index))
        .into_iter()
        .map(|partition| partition.name)
        .collect()
}

/// The voter-journal partition of node `index`.
fn journal(index: usize) -> String {
    format!("{}-simplex", prefix(index))
}

/// The cluster of `participants`, in participant order, on a fresh network
/// and a fresh mock ledger.
async fn cluster_of<B: Backend>(
    context: &deterministic::Context,
    participants: Vec<PublicKey>,
) -> Cluster<Standard> {
    let set = Set::try_from(participants.clone()).expect("the identities are distinct");
    let shared = Shared::default();
    let schemes = (0..NUM_IDENTITIES)
        .map(|index| {
            Scheme::signer(
                NAMESPACE,
                set.clone(),
                Participant::new(index),
                shared.clone(),
            )
            .expect("every identity is a participant")
        })
        .collect();
    let participants: Arc<[PublicKey]> = participants.into();
    let oracle = runner::network(context, &participants).await;
    let genesis = Block::genesis(participants[0].clone(), B::initial());
    Cluster {
        participants,
        schemes,
        oracle,
        genesis,
    }
}

/// The identities `fixture` names, which must be in strictly ascending
/// order, as the participant set orders them: every fact of a node is keyed
/// by its index in that order.
fn identities(fixture: &Fixture) -> Result<Vec<PublicKey>, String> {
    let mut participants = Vec::new();
    for index in 0..NUM_IDENTITIES {
        let text = fixture
            .fact(&format!("node.{index}.identity"))
            .map_err(|error| error.to_string())?;
        let identity = from_hex(text)
            .and_then(|bytes| PublicKey::decode(bytes).ok())
            .ok_or_else(|| format!("identity of node {index}"))?;
        participants.push(identity);
    }
    if participants.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err("the identities are not in strictly ascending order".to_string());
    }
    Ok(participants)
}

/// Checks that `fixture` holds only partitions of nodes over backend `B`,
/// and a voter journal for every node.
fn check_partitions<B: Backend>(fixture: &Fixture) -> Result<(), String> {
    let known: BTreeSet<String> = (0..NUM_IDENTITIES as usize)
        .flat_map(partitions::<B>)
        .collect();
    let held: BTreeSet<&str> = fixture.partitions().into_iter().collect();
    if let Some(unknown) = held.iter().find(|held| !known.contains(**held)) {
        return Err(format!("partition {unknown} of no node over {}", B::NAME));
    }
    if let Some(index) =
        (0..NUM_IDENTITIES as usize).find(|index| !held.contains(journal(*index).as_str()))
    {
        return Err(format!("no voter journal of node {index}"));
    }
    Ok(())
}

/// Records into `ledger` the signatures and certificates of the voter
/// journal of node `index` in `blobs`, read with `scheme` from a copy of its
/// partition so the journal itself stays unopened until its engine opens it.
/// Returns, when [`CHECK_JOURNAL_CONTENT`] is on, the number and digest of
/// the journal's records ([`JournalContent`]), certifications included.
async fn record_journal(
    context: &deterministic::Context,
    blobs: &[StoredBlob],
    scheme: &Scheme,
    index: usize,
    ledger: &mut Ledger,
) -> Result<Option<JournalContent>, String> {
    let partition = journal(index);
    let copy = format!("{JOURNAL_COPY}-{index}");
    let copied: Vec<StoredBlob> = blobs
        .iter()
        .filter(|blob| blob.partition == partition)
        .map(|blob| StoredBlob {
            partition: copy.clone(),
            ..blob.clone()
        })
        .collect();
    storage_fixture::restore(context, &copied)
        .await
        .map_err(|error| format!("node {index}: {error}"))?;
    let artifacts = try_journaled_artifacts::<Scheme, Digest>(
        context.child("release_journal"),
        scheme,
        &copy,
        index as u64,
    )
    .await
    .map_err(|error| format!("node {index}: {error}"))?;
    for (position, artifact) in artifacts.iter().enumerate() {
        ledger
            .record(scheme, artifact)
            .map_err(|error| format!("node {index}: record {position}: {error}"))?;
    }
    if !CHECK_JOURNAL_CONTENT {
        return Ok(None);
    }
    JournalContent::of(&artifacts)
        .map(Some)
        .map_err(|error| format!("node {index}: {error}"))
}

/// The fact keys of the number of records, and of their digest, that the
/// voter journal of node `index` replays ([`JournalContent`]).
fn content_facts(index: usize) -> [String; 2] {
    [
        format!("node.{index}.content.records"),
        format!("node.{index}.content.digest"),
    ]
}

/// The canonical root of the database of node `index` in `blobs`, read from
/// a copy of its database partitions so its own storage stays unopened.
async fn database_root<B: Backend>(
    context: &deterministic::Context,
    blobs: &[StoredBlob],
    index: usize,
) -> Result<Digest, String> {
    let node = prefix(index);
    let copy = format!("{ROOT_COPY}-{index}");
    let names: BTreeSet<String> = B::partitions(&node, QMDB_PAGE_SIZE)
        .into_iter()
        .map(|partition| partition.name)
        .collect();
    let copied: Vec<StoredBlob> = blobs
        .iter()
        .filter(|blob| names.contains(&blob.partition))
        .filter_map(|blob| {
            let rest = blob.partition.strip_prefix(&node)?;
            Some(StoredBlob {
                partition: format!("{copy}{rest}"),
                ..blob.clone()
            })
        })
        .collect();
    storage_fixture::restore(context, &copied)
        .await
        .map_err(|error| format!("node {index}: {error}"))?;
    let databases = Databases::<B>::init(
        storage_io::passthrough(YieldingSyncContext::new(
            context.child("release_root").with_attribute("node", index),
            yielding_sync::turns(),
        )),
        B::config(&copy, CacheRef::new(QMDB_PAGE_SIZE, sizes::page_cache())),
        None,
    )
    .await;
    let reader = databases.reader();
    let db = reader.read().await.expect("the database writer is live");
    Ok(B::canonical_root(&db))
}

/// A height fact: the height, or `none`.
fn height_fact(height: Option<Height>) -> String {
    height.map_or_else(|| "none".to_string(), |height| height.get().to_string())
}

/// The height fact `key` of `fixture`.
fn height_of(fixture: &Fixture, key: &str) -> Result<Option<Height>, String> {
    match fixture.fact(key).map_err(|error| error.to_string())? {
        "none" => Ok(None),
        text => text
            .parse()
            .map(|height| Some(Height::new(height)))
            .map_err(|_| format!("fact {key}={text}")),
    }
}

/// Runs the capture scenario `scenario` over backend `B`.
fn capture_over<B: Backend>(release: &str, scenario: &str) -> Fixture {
    let config = deterministic::Config::new()
        .with_seed(SEED)
        .with_timeout(Some(TIMEOUT))
        .with_storage_fault_config(FaultConfig::in_call_order());
    trace_oracle::run_with_oracle(|trace| {
        deterministic::Runner::new(config).start_recorded(|mut context| async move {
            let cluster = runner::setup::<B, Standard>(&mut context).await;
            let observations: Vec<EngineObservations> = (0..NUM_IDENTITIES)
                .map(|_| EngineObservations::new())
                .collect();
            let mut engines = start::<B>(&context, &cluster, &observations).await;
            let reached = runner::wait_for_progress(&context, WINDOW, || {
                observations
                    .iter()
                    .all(|node| node.max_applied() >= CAPTURED_HEIGHTS)
            })
            .await;
            assert!(reached, "capture: every node applies the captured heights");
            invariants::check_no_correct_blocked(&cluster.oracle, &cluster.participants, None)
                .await;
            trace_oracle::check(&trace);
            runner::check_invariants(&engines, &observations, &cluster.genesis, None);
            // The restart is a crash of every engine, in another process.
            for (engine, node) in engines.iter_mut().zip(&observations) {
                let live = node.live();
                engine.stop(&context).await;
                node.note_restart(live);
                node.clear_waiters();
            }
            let mut blobs = Vec::new();
            for index in 0..NUM_IDENTITIES as usize {
                blobs.extend(
                    storage_fixture::snapshot(&context, &partitions::<B>(index))
                        .await
                        .expect("the partitions are readable"),
                );
            }
            blobs.sort_by(|a, b| (&a.partition, &a.name).cmp(&(&b.partition, &b.name)));

            let mut ledger = Ledger::default();
            let mut contents = Vec::with_capacity(cluster.schemes.len());
            for (index, scheme) in cluster.schemes.iter().enumerate() {
                let content = record_journal(&context, &blobs, scheme, index, &mut ledger)
                    .await
                    .unwrap_or_else(|error| panic!("capture: journal of {error}"));
                contents.push(content);
            }
            ledger
                .complete(&cluster.schemes)
                .unwrap_or_else(|error| panic!("capture: {error}"));

            let mut facts: BTreeMap<String, String> = ledger.facts().into_iter().collect();
            for (index, content) in contents.into_iter().enumerate() {
                if let Some(content) = content {
                    let [records, digest] = content_facts(index);
                    facts.insert(records, content.records.to_string());
                    facts.insert(digest, hex(content.digest.as_ref()));
                }
            }
            for (index, node) in observations.iter().enumerate() {
                let root = database_root::<B>(&context, &blobs, index)
                    .await
                    .unwrap_or_else(|error| panic!("capture: database of {error}"));
                // Start the node alone on its stopped storage to read what its
                // startup recovers; the snapshot is already taken.
                let probe = EngineObservations::new();
                let mut engine = Engine::<B>::start(
                    &context,
                    &cluster,
                    index,
                    node_config(index),
                    probe.clone(),
                )
                .await;
                let started =
                    runner::wait_for_progress(&context, WINDOW, || probe.last_startup().is_some())
                        .await;
                assert!(started, "capture: node {index} starts again");
                engine.stop(&context).await;
                probe.clear_waiters();
                let startup = probe.last_startup().expect("checked above");
                facts.insert(
                    format!("node.{index}.identity"),
                    hex(&cluster.participants[index].encode()),
                );
                facts.insert(format!("node.{index}.root"), hex(root.as_ref()));
                facts.insert(
                    format!("node.{index}.processed"),
                    height_fact(startup.marshal_processed),
                );
                facts.insert(
                    format!("node.{index}.sync_height"),
                    height_fact(startup.sync_height),
                );
                for (name, value) in node.carried() {
                    facts.insert(format!("node.{index}.records.{name}"), value);
                }
            }
            Fixture::new(release, scenario, SEED, facts, blobs).expect("the capture is a fixture")
        })
    })
}

/// The records of node `index` that `fixture` carries.
fn carried(fixture: &Fixture, index: usize) -> Result<EngineObservations, String> {
    let prefix = format!("node.{index}.records.");
    let fields: BTreeMap<&str, &str> = fixture
        .facts
        .iter()
        .filter_map(|(key, value)| Some((key.strip_prefix(&prefix)?, value.as_str())))
        .collect();
    EngineObservations::from_carried(&fields).map_err(|reason| format!("node {index}: {reason}"))
}

/// What `fixture` records for node `index` before any engine starts: its
/// root, processed height and sync height.
fn captured_state(
    fixture: &Fixture,
    index: usize,
) -> Result<(Digest, Option<Height>, Option<Height>), String> {
    let key = format!("node.{index}.root");
    let root = fixture
        .fact(&key)
        .ok()
        .and_then(from_hex)
        .and_then(|bytes| Digest::decode(bytes).ok())
        .ok_or_else(|| format!("fact {key}"))?;
    Ok((
        root,
        height_of(fixture, &format!("node.{index}.processed"))?,
        height_of(fixture, &format!("node.{index}.sync_height"))?,
    ))
}

/// The height every node must apply after a restart: [`FRESH_HEIGHTS`] above
/// the highest height a node applied or processed before the capture
/// stopped it, by the carried records `observations` and the `captured`
/// states. Fails when no node applied or processed a height, or when the
/// target overflows.
fn fresh_target(
    observations: &[EngineObservations],
    captured: &[(Digest, Option<Height>, Option<Height>)],
) -> Result<u64, String> {
    let applied = observations.iter().map(EngineObservations::max_applied);
    let processed = captured
        .iter()
        .filter_map(|(_, processed, _)| processed.map(|height| height.get()));
    let highest = applied.chain(processed).max().unwrap_or(0);
    if highest == 0 {
        return Err("no node applied or processed a height".to_string());
    }
    highest
        .checked_add(FRESH_HEIGHTS)
        .ok_or_else(|| format!("height {highest} leaves no room for {FRESH_HEIGHTS} more"))
}

/// Fails a restart on a fixture it refuses for `reason`.
fn invalid<T>(reason: String) -> T {
    panic!("{INVALID_FIXTURE}: {reason}")
}

/// Restores `fixture` into a fresh runtime and restarts its cluster, over
/// backend `B`, on it.
fn restart_over<B: Backend>(fixture: &Fixture) -> Restarted {
    let participants = identities(fixture).unwrap_or_else(invalid);
    check_partitions::<B>(fixture).unwrap_or_else(invalid);
    let recorded = Ledger::from_facts(&fixture.facts).unwrap_or_else(invalid);
    let observations: Vec<EngineObservations> = (0..NUM_IDENTITIES as usize)
        .map(|index| carried(fixture, index).unwrap_or_else(invalid))
        .collect();
    let captured: Vec<_> = (0..NUM_IDENTITIES as usize)
        .map(|index| captured_state(fixture, index).unwrap_or_else(invalid))
        .collect();
    let target = fresh_target(&observations, &captured).unwrap_or_else(invalid);
    let config = deterministic::Config::new()
        .with_seed(fixture.seed)
        .with_timeout(Some(TIMEOUT));
    trace_oracle::run_with_oracle(|trace| {
        deterministic::Runner::new(config).start_recorded(|context| async move {
            let cluster = cluster_of::<B>(&context, participants).await;
            recorded
                .reseed(&cluster.schemes)
                .unwrap_or_else(|error| invalid(format!("ledger: {error}")));
            storage_fixture::restore(&context, &fixture.blobs)
                .await
                .unwrap_or_else(|error| invalid(error.to_string()));

            let mut journaled = Ledger {
                issued_signatures: recorded.issued_signatures,
                issued_certificates: recorded.issued_certificates,
                ..Ledger::default()
            };
            for (index, scheme) in cluster.schemes.iter().enumerate() {
                let content =
                    record_journal(&context, &fixture.blobs, scheme, index, &mut journaled)
                        .await
                        .unwrap_or_else(|error| panic!("{JOURNAL_DIVERGED}: {error}"));
                if let Some(content) = content {
                    let [records, digest] = content_facts(index);
                    let recorded = (fixture.fact(&records), fixture.fact(&digest));
                    let (Ok(records), Ok(digest)) = recorded else {
                        panic!("{INVALID_FIXTURE}: node {index} has no journal content facts");
                    };
                    let read = (content.records.to_string(), hex(content.digest.as_ref()));
                    assert!(
                        (records, digest) == (read.0.as_str(), read.1.as_str()),
                        "{JOURNAL_DIVERGED}: node {index}: the fixture records {records} records \
                         with digest {digest}, the journal replays {} with digest {}",
                        read.0,
                        read.1
                    );
                }
            }
            if journaled != recorded {
                let lost = recorded
                    .signatures
                    .keys()
                    .find(|id| !journaled.signatures.contains_key(id));
                panic!(
                    "{JOURNAL_DIVERGED}: the journals hold {} signatures and {} certificates, the \
                     ledger {} and {}; first lost signature {lost:?}",
                    journaled.signatures.len(),
                    journaled.certificates.len(),
                    recorded.signatures.len(),
                    recorded.certificates.len()
                );
            }
            for (index, (root, _, _)) in captured.iter().enumerate() {
                let restored = database_root::<B>(&context, &fixture.blobs, index)
                    .await
                    .unwrap_or_else(invalid);
                if restored != *root {
                    panic!(
                        "{STATE_DIVERGED}: node {index} database root {restored}, captured {root}"
                    );
                }
            }

            let starts: Vec<usize> = observations
                .iter()
                .map(EngineObservations::starts)
                .collect();
            let engines = start::<B>(&context, &cluster, &observations).await;
            let reached = runner::wait_for_progress(&context, WINDOW, || {
                observations.iter().all(|node| node.max_applied() >= target)
            })
            .await;
            invariants::check_no_correct_blocked(&cluster.oracle, &cluster.participants, None)
                .await;
            trace_oracle::check(&trace);
            runner::check_invariants(&engines, &observations, &cluster.genesis, None);
            let mut processed = Vec::with_capacity(observations.len());
            for (index, node) in observations.iter().enumerate() {
                let startup = (node.starts() > starts[index])
                    .then(|| node.last_startup())
                    .flatten()
                    .unwrap_or_else(|| panic!("{NO_PROGRESS}: node {index} never started"));
                let (_, captured_processed, captured_sync) = captured[index];
                if startup.marshal_processed < captured_processed
                    || startup.sync_height < captured_sync
                {
                    panic!(
                        "{STATE_DIVERGED}: node {index} recovered processed height {:?} and sync \
                         height {:?}, captured {captured_processed:?} and {captured_sync:?}",
                        startup.marshal_processed, startup.sync_height
                    );
                }
                processed.push(startup.marshal_processed.map(|height| height.get()));
            }
            let applied: Vec<u64> = observations
                .iter()
                .map(EngineObservations::max_applied)
                .collect();
            assert!(
                reached,
                "{NO_PROGRESS}: applied {applied:?}, every node must reach {target}"
            );
            Restarted {
                applied,
                processed,
                auditor: context.auditor().state(),
            }
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_cryptography::Digest as _;

    #[test]
    fn two_captures_write_the_same_fixture() {
        let first = capture(DatabaseKind::Current, "v0");
        let second = capture(DatabaseKind::Current, "v0");
        assert!(first == second, "two captures on one seed differ");
    }

    /// A fixture of the `current` backend holds a partition no node over
    /// `any` has, and every partition of a node over `current`.
    #[test]
    fn partitions_name_their_backend() {
        let blobs = (0..NUM_IDENTITIES as usize)
            .flat_map(partitions::<Current>)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(|partition| StoredBlob {
                partition,
                name: vec![0],
                version: 0,
                bytes: Vec::new(),
            })
            .collect();
        let fixture =
            Fixture::new("v0", SCENARIOS[1].0, SEED, BTreeMap::new(), blobs).expect("a fixture");
        assert_eq!(check_partitions::<Current>(&fixture), Ok(()));
        let error = check_partitions::<Any>(&fixture).expect_err("a partition of current");
        assert!(error.contains("of no node over any"), "{error}");
    }

    #[test]
    fn every_scenario_names_its_backend() {
        for (name, kind) in SCENARIOS {
            assert_eq!(scenario(kind), Some(name));
        }
        assert_eq!(scenario(DatabaseKind::KeylessCompact), None);
    }

    /// A fixture whose identities are not in participant order is refused
    /// before any engine starts.
    #[test]
    fn a_fixture_naming_unordered_identities_is_refused() {
        let mut keys =
            commonware_consensus::simplex::mocks::scheme::fixture_with::<false, true, true, _>(
                &mut commonware_utils::TestRng::new(1),
                NAMESPACE,
                NUM_IDENTITIES,
            )
            .participants;
        keys.reverse();
        let facts = keys
            .iter()
            .map(|key| hex(&key.encode()))
            .enumerate()
            .map(|(index, key)| (format!("node.{index}.identity"), key))
            .collect();
        let blob = StoredBlob {
            partition: journal(0),
            name: vec![0],
            version: 0,
            bytes: Vec::new(),
        };
        let fixture =
            Fixture::new("v0", SCENARIOS[1].0, SEED, facts, vec![blob]).expect("a fixture");
        let failure = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| restart(&fixture)))
            .expect_err("the restart refuses the fixture");
        let message = failure
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| failure.downcast_ref::<&str>().copied())
            .unwrap_or_default();
        assert!(message.starts_with(INVALID_FIXTURE), "{message}");
    }

    /// A live control of I17: the first candidate the restarted correct
    /// application processes is declined although its commitment matches,
    /// so the processor emits a forbidden event. I17 runs before the
    /// end-of-run checks, so it is the one that fires.
    #[test]
    fn a_declined_candidate_fails_the_restart_on_the_trace_oracle() {
        use crate::stateful::trace_oracle::plant::{self, Candidate};
        let root =
            std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/restarting"));
        let fixture = storage_fixture::load_releases(root, SCENARIOS[1].0)
            .expect("the release fixtures load")
            .pop()
            .expect("a fixture");
        let _planted = plant::arm(Candidate::Declined);
        let message = runner::failure(|| restart(&fixture));
        assert!(
            message.starts_with(&plant::violation("application rejected block")),
            "{message}"
        );
    }

    /// The fresh target counts from the highest applied or processed height
    /// and refuses a fixture with no height or no room above it.
    #[test]
    fn the_fresh_target_counts_from_every_captured_height() {
        let none = [EngineObservations::new()];
        let root = Digest::EMPTY;
        let state = |processed: Option<u64>| (root, processed.map(Height::new), None);
        assert_eq!(
            fresh_target(&none, &[state(Some(6))]),
            Ok(6 + FRESH_HEIGHTS)
        );
        assert!(fresh_target(&none, &[state(None)]).is_err());
        assert!(fresh_target(&none, &[state(Some(0))]).is_err());
        assert!(fresh_target(&none, &[state(Some(u64::MAX - FRESH_HEIGHTS + 1))]).is_err());
    }
}
