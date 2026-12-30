//! Restarts of a Simplex committee on the voter journals a released version
//! of the code wrote.
//!
//! [`capture`] runs four honest validators on the production ed25519 scheme
//! over a connected network, cuts one of them off for a while so the others
//! nullify the views it leads, heals the network, and aborts every engine
//! once all four finalized past the heal. It returns a
//! [`storage_fixture::Fixture`] of scenario [`SCENARIO`] that holds the four
//! voter-journal partitions as their synced bytes, each validator's signing
//! key, the durable content of each journal ([`journal_facts`]), the
//! number and digest of its records ([`JournalContent`], under
//! [`CHECK_JOURNAL_CONTENT`]) and the highest finalization any journal holds
//! (the frontier). It reads each journal from a copy of the snapshot. The
//! capture runs
//! with [`FaultConfig::in_call_order`], so reopening a journal after the
//! abort discards every write no sync covered, as a crash does.
//!
//! [`restart`] restores such a fixture into a fresh runtime and checks, in
//! order:
//!
//! - the durable content of every restored journal, and the number and
//!   digest of its records, read from a copy before any engine starts and
//!   with the journal itself unopened, are what the fixture recorded (panic
//!   message starts with [`JOURNAL_DIVERGED`]), so a journal the current code
//!   cannot read, or reads to other records, fails here; and the frontier the
//!   fixture names
//!   is the highest finalization the restored journals hold (panic message
//!   starts with [`INVALID_FIXTURE`]);
//! - with all four engines started on the restored journals and given
//!   [`RESTART_WINDOW`] from GST to finalize a view at least [`FRESH_VIEWS`]
//!   above the frontier and above every view finalized at GST: the Simplex
//!   safety invariants ([`crate::invariants`]) over the
//!   four engines, which judge the replayed records and the new ones in one
//!   log; that each engine reported every record of its restored journal
//!   (panic message starts with [`JOURNAL_NOT_REPLAYED`]); the state bounds of
//!   every engine; that no engine blocked another; and, with every engine
//!   aborted, that each journal holds what its engine reported
//!   ([`crate::invariants::check_reported_votes_durable`]), the records the
//!   current code appended to the release's journal included;
//! - last, that every validator finalized that view (panic message starts
//!   with [`NO_PROGRESS`]), so a stalled restart still runs every check above.
//!
//! [`fuzz`] restarts the fixture [`EMBEDDED_RELEASE`] wrote, compiled into
//! the target, under the faults its [`FuzzInput`] draws: a runtime tape from
//! the input's first bytes, under the runtime's full storage fault model,
//! and, outside the baseline, a partition of the validators over lossy, slow
//! links from before the engines start until GST, when the network heals. It
//! runs every check of [`restart`]. [`restart`] runs with the fixture's seed
//! and no network fault: GST is the start of the engines.
//!
//! The signing keys come from the fixture, so the engines sign and verify
//! with the keys the journals were written under. Each engine reports to an
//! [`ActivityRecorder`], whose log holds no application result: the votes a
//! restored journal replays were proposed and verified in the capture's
//! process, so the checks that read an application result as evidence judge
//! no log of a restart, and every other history check judges all of it.

use crate::{check_honest_blocks, check_managed_engines, check_state_bounds, invariants};
use arbitrary::{Arbitrary, Unstructured};
use commonware_actor::Feedback;
use commonware_codec::{DecodeExt as _, Encode as _};
use commonware_consensus::{
    Handoff, Reporter,
    simplex::{
        ForwardPolicy,
        mocks::{application, relay, reporter},
        scheme::ed25519,
        types::Activity,
    },
    types::{Epoch, TermLength, View, ViewDelta},
};
use commonware_consensus_fuzz_core::{
    CertifyChoice, DEFAULT_MAILBOX_SIZE, EPOCH, EngineSettings, HarnessReporter, JournaledVotes,
    MAX_RAW_BYTES, ManagedValidator, N4F0C4, NAMESPACE, PublicKeyOf, ReporterWiring,
    build_validator_with_settings, default_link,
    durability::ReportedArtifacts,
    journal_content::{CHECK_JOURNAL_CONTENT, JournalContent, try_journaled_artifacts},
    knobs::reject_override,
    progress::{self, DEADLINE_MARGIN, HealMode, Phase, TargetPolicy},
    reach, read_journaled_votes,
    run_digest::RecordedRunner as _,
    simplex::{Simplex, SimplexEd25519},
    simplex_audit::{ActivityRecorder, RecordingReporter, summaries},
    start_network, state_bounds,
    storage_fixture::{self, Fixture, StoredBlob, from_hex, hex},
    utils::{Action, Partition, SetPartition, apply_partition, link_peers, register_plain},
};
use commonware_cryptography::{Signer as _, ed25519::PrivateKey, sha256::Digest as Sha256Digest};
use commonware_p2p::simulated::{Link, Oracle};
use commonware_runtime::{
    Clock as _, Supervisor as _,
    deterministic::{self, FaultConfig},
};
use commonware_utils::{
    FuzzRng, Probability,
    ordered::{BiMap, Set},
};
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    sync::{Arc, OnceLock},
    time::{Duration, SystemTime},
};

/// The scenario name of a Simplex restart fixture.
pub const SCENARIO: &str = "simplex_chaos";

/// The seed of the capture's runtime, which a restart's runtime reuses.
pub const SEED: u64 = 0x5eed_0001;

/// Validators in the committee, all honest.
pub const VALIDATORS: usize = 4;

/// The index of the validator the capture cuts off.
pub const ISOLATED: usize = VALIDATORS - 1;

/// Views above the frontier every validator must finalize after a restart.
pub const FRESH_VIEWS: u64 = 4;

/// How long a restart's validators have to finalize [`FRESH_VIEWS`] views
/// above the frontier, from GST: the start of their engines for [`restart`],
/// the heal for [`fuzz`].
pub const RESTART_WINDOW: Duration = Duration::from_secs(60);

/// The start of the panic message of a restored journal whose durable content
/// differs from the content its fixture recorded, or that cannot be read.
pub const JOURNAL_DIVERGED: &str = "release restart: journal diverged";

/// The start of the panic message of a restart whose validators did not
/// finalize [`FRESH_VIEWS`] views above the frontier within
/// [`RESTART_WINDOW`].
pub const NO_PROGRESS: &str = "release restart: no progress";

/// The start of the panic message of a fixture that does not describe a
/// committee this module can restart.
pub const INVALID_FIXTURE: &str = "release restart: invalid fixture";

/// The start of the panic message of a restarted engine that did not report a
/// record of its restored journal.
pub const JOURNAL_NOT_REPLAYED: &str = "release restart: journal not replayed";

/// Every engine's leader timeout.
const LEADER_TIMEOUT: Duration = Duration::from_secs(1);

/// Every engine's certification timeout.
const CERTIFICATION_TIMEOUT: Duration = Duration::from_secs(2);

/// How often a wait reads the validators' finalizations.
const POLL: Duration = Duration::from_millis(50);

/// The view every validator finalizes before the capture cuts one off.
const LEAD_IN_VIEW: u64 = 4;

/// Nullifications the connected validators certify while one is cut off.
const NULLIFICATIONS: usize = 2;

/// Views every validator finalizes after the heal, above the highest view
/// finalized before it.
const HEALED_VIEWS: u64 = 8;

/// How long each phase of the capture may take.
const CAPTURE_PHASE: Duration = Duration::from_secs(60);

/// The capture's runtime timeout.
const CAPTURE_TIMEOUT: Duration = Duration::from_secs(300);

/// A restart's runtime timeout: the latest GST, the window after it and the
/// margin a runner leaves after its deadline.
const RESTART_TIMEOUT: Duration = Duration::from_millis(MAX_GST_MS)
    .saturating_add(RESTART_WINDOW)
    .saturating_add(DEADLINE_MARGIN);

/// The release whose fixture [`fuzz`] restarts.
pub const EMBEDDED_RELEASE: &str = "v2026.12.0";

/// One in this many inputs is the baseline: no network fault.
const BASELINE_ONE_IN: u8 = 4;

/// The bounds of a faulted link's latency, in milliseconds.
const MIN_LATENCY_MS: u64 = 1;
const MAX_LATENCY_MS: u64 = 500;

/// The bound of a faulted link's jitter, in milliseconds.
const MAX_JITTER_MS: u64 = 100;

/// The lowest delivery rate of a faulted link, in percent.
const MIN_SUCCESS_PERCENT: u8 = 50;

/// The bounds of how long the network faults last before GST, in
/// milliseconds.
const MIN_GST_MS: u64 = 100;
const MAX_GST_MS: u64 = 10_000;

/// The path of a file of the embedded fixture, from the parts of its name.
macro_rules! embedded_path {
    ($($part:literal),+) => {
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/fixtures/restarting/v2026.12.0/simplex_chaos/",
            $($part),+
        )
    };
}

/// A blob file of the embedded fixture, by name.
macro_rules! embedded_blob {
    ($name:literal) => {
        ($name, include_bytes!(embedded_path!("blobs/", $name)))
    };
}

/// The manifest of the embedded fixture.
const EMBEDDED_MANIFEST: &str = include_str!(embedded_path!("manifest.txt"));

/// The blob files of the embedded fixture, by name.
const EMBEDDED_BLOBS: [(&str, &[u8]); 8] = [
    embedded_blob!("0000.bin"),
    embedded_blob!("0001.bin"),
    embedded_blob!("0002.bin"),
    embedded_blob!("0003.bin"),
    embedded_blob!("0004.bin"),
    embedded_blob!("0005.bin"),
    embedded_blob!("0006.bin"),
    embedded_blob!("0007.bin"),
];

type P = SimplexEd25519;
type PublicKey = PublicKeyOf<P>;
type Scheme = ed25519::Scheme<PublicKey>;
type Elector = <P as Simplex>::Elector;
type Recorder = RecordingReporter<deterministic::Context, Scheme, Elector, Sha256Digest>;
type Validator = ManagedValidator<P, Activities>;

/// The reporter of every engine: an [`ActivityRecorder`], with the
/// application the engine drives left unproxied.
#[derive(Clone)]
struct Activities(ActivityRecorder<deterministic::Context, Scheme, Elector, Sha256Digest>);

impl Activities {
    /// The recording reporter holding the summaries and the history.
    const fn recording(&self) -> &Recorder {
        self.0.recording()
    }
}

impl Reporter for Activities {
    type Activity = Activity<Scheme, Sha256Digest>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        self.0.report(activity)
    }
}

impl HarnessReporter<P, Elector, application::Mailbox<Sha256Digest, PublicKey>> for Activities {
    type Automaton = application::Mailbox<Sha256Digest, PublicKey>;

    fn create(
        context: deterministic::Context,
        observer: PublicKey,
        config: reporter::Config<Scheme, Elector>,
    ) -> Self {
        Self(ActivityRecorder::new(context, observer, config))
    }

    fn automaton(
        &self,
        _context: &deterministic::Context,
        application: application::Mailbox<Sha256Digest, PublicKey>,
    ) -> Self::Automaton {
        application
    }
}

/// What a restart measured, for comparing two restarts of one fixture.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Restarted {
    /// The highest finalization any restored journal held.
    pub frontier: u64,
    /// The highest view each validator finalized, in participant order.
    pub finalized: Vec<u64>,
    /// The runtime's auditor state when the run ended.
    pub auditor: String,
}

/// The validators of a run: their keys, in participant order, and their
/// schemes.
struct Committee {
    keys: Vec<PrivateKey>,
    participants: Vec<PublicKey>,
    schemes: Vec<Scheme>,
}

impl Committee {
    /// The committee of `keys`, ordered by public key.
    fn new(mut keys: Vec<PrivateKey>) -> Self {
        keys.sort_by_key(|key| key.public_key());
        let participants: Vec<PublicKey> = keys.iter().map(|key| key.public_key()).collect();
        let set = Set::try_from(participants.clone()).expect("the keys are distinct");
        let roster = BiMap::from(set);
        let schemes = keys
            .iter()
            .map(|key| {
                Scheme::signer(NAMESPACE, roster.clone(), key.clone())
                    .expect("every key is a participant")
            })
            .collect();
        Self {
            keys,
            participants,
            schemes,
        }
    }

    /// The committee whose keys `fixture` recorded, which must be in strictly
    /// ascending public-key order, as [`Self::new`] orders them: the journal
    /// facts of a validator are keyed by its index in that order.
    fn of(fixture: &Fixture) -> Result<Self, String> {
        let mut keys = Vec::with_capacity(VALIDATORS);
        for index in 0..VALIDATORS {
            let text = fixture
                .fact(&key_fact(index))
                .map_err(|error| error.to_string())?;
            let bytes = from_hex(text).ok_or_else(|| format!("key of validator {index}"))?;
            keys.push(
                PrivateKey::decode(bytes)
                    .map_err(|error| format!("key of validator {index}: {error}"))?,
            );
        }
        for (index, pair) in keys.windows(2).enumerate() {
            if pair[0].public_key() >= pair[1].public_key() {
                return Err(format!(
                    "the keys of validators {index} and {} are not in strictly ascending \
                     public-key order",
                    index + 1
                ));
            }
        }
        let committee = Self::new(keys);
        let expected: BTreeSet<String> = committee.partitions().into_iter().collect();
        let held: BTreeSet<String> = fixture.partitions().into_iter().map(String::from).collect();
        if expected != held {
            return Err(format!("partitions {held:?}, the keys name {expected:?}"));
        }
        Ok(committee)
    }

    /// The voter-journal partition of each validator, in participant order.
    fn partitions(&self) -> Vec<String> {
        self.participants.iter().map(ToString::to_string).collect()
    }
}

/// The fact key of the signing key of the validator at `index`.
fn key_fact(index: usize) -> String {
    format!("validator.{index}.key")
}

/// The fact key of the frontier.
const FRONTIER: &str = "frontier";

/// The fact keys of the number of records, and of their digest, that the
/// voter journal of the validator at `index` replays ([`JournalContent`]).
fn content_facts(index: usize) -> [String; 2] {
    [
        format!("validator.{index}.content.records"),
        format!("validator.{index}.content.digest"),
    ]
}

/// The partition that holds a copy of the voter journal of the validator at
/// `index` while a capture or a restart reads it.
fn journal_copy(index: usize) -> String {
    format!("release-journal-{index}")
}

/// Reads the voter journal `blobs` holds in `partition`, from a copy of it
/// under [`journal_copy`], so `partition` itself stays unopened until its
/// engine opens it: its durable content and, when [`CHECK_JOURNAL_CONTENT`]
/// is on, its record count and digest.
async fn read_copy(
    context: &deterministic::Context,
    blobs: &[StoredBlob],
    partition: &str,
    scheme: &Scheme,
    index: usize,
) -> Result<(JournaledVotes, Option<JournalContent>), String> {
    let copy = journal_copy(index);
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
        .map_err(|error| format!("the copy of {partition}: {error}"))?;
    let artifacts = try_journaled_artifacts::<Scheme, Sha256Digest>(
        context.child("release_journal"),
        scheme,
        &copy,
        index as u64,
    )
    .await
    .map_err(|error| format!("the journal does not replay: {error:?}"))?;
    let content = if CHECK_JOURNAL_CONTENT {
        Some(JournalContent::of(&artifacts)?)
    } else {
        None
    };
    Ok((JournaledVotes::of(artifacts), content))
}

/// The facts that record the durable content `votes` of the voter journal of
/// the validator at `index`, by key.
pub fn journal_facts(index: usize, votes: &JournaledVotes) -> BTreeMap<String, String> {
    let views = |views: &BTreeSet<View>| {
        views
            .iter()
            .map(|view| view.get().to_string())
            .collect::<Vec<_>>()
            .join(",")
    };
    let proposals = |proposals: &BTreeSet<(View, Sha256Digest)>| {
        proposals
            .iter()
            .map(|(view, payload)| format!("{}:{}", view.get(), hex(payload.as_ref())))
            .collect::<Vec<_>>()
            .join(",")
    };
    let view =
        |view: Option<View>| view.map_or_else(|| "none".to_string(), |v| v.get().to_string());
    [
        ("floor", view(votes.floor)),
        ("notarizes", proposals(&votes.notarizes)),
        ("nullifies", views(&votes.nullifies)),
        ("finalizes", proposals(&votes.finalizes)),
        ("notarizations", proposals(&votes.notarizations)),
        ("nullifications", views(&votes.nullifications)),
        ("finalizations", proposals(&votes.finalizations)),
        ("certifications", views(&votes.certifications)),
        ("max_finalized", view(votes.max_finalized)),
    ]
    .into_iter()
    .map(|(field, value)| (format!("validator.{index}.journal.{field}"), value))
    .collect()
}

/// The facts of `facts` that record the journal of the validator at `index`.
fn recorded_journal(facts: &BTreeMap<String, String>, index: usize) -> BTreeMap<String, String> {
    let prefix = format!("validator.{index}.journal.");
    facts
        .iter()
        .filter(|(key, _)| key.starts_with(&prefix))
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect()
}

/// The keys whose values differ between `recorded` and `read`, with both
/// values, for a failure message.
fn journal_differences(
    recorded: &BTreeMap<String, String>,
    read: &BTreeMap<String, String>,
) -> String {
    let keys: BTreeSet<&String> = recorded.keys().chain(read.keys()).collect();
    keys.into_iter()
        .filter(|key| recorded.get(*key) != read.get(*key))
        .map(|key| {
            format!(
                " {key}: recorded {:?}, read {:?}",
                recorded.get(key),
                read.get(key)
            )
        })
        .collect()
}

/// The first record of `journaled` that `reported` lacks, for a failure
/// message, in the order: notarize, nullify and finalize votes, then
/// notarization, nullification and finalization certificates, then
/// certifications, each by view.
fn first_unreplayed(
    journaled: &JournaledVotes,
    reported: &ReportedArtifacts<Sha256Digest>,
) -> Option<String> {
    let proposals = |kind: &str,
                     journaled: &BTreeSet<(View, Sha256Digest)>,
                     reported: &BTreeSet<(View, Sha256Digest)>| {
        journaled
            .difference(reported)
            .next()
            .map(|(view, payload)| format!("its {kind} in view {view} (payload {payload})"))
    };
    let views = |kind: &str, journaled: &BTreeSet<View>, reported: &BTreeSet<View>| {
        journaled
            .difference(reported)
            .next()
            .map(|view| format!("its {kind} in view {view}"))
    };
    proposals("notarize vote", &journaled.notarizes, &reported.notarizes)
        .or_else(|| views("nullify vote", &journaled.nullifies, &reported.nullifies))
        .or_else(|| proposals("finalize vote", &journaled.finalizes, &reported.finalizes))
        .or_else(|| {
            proposals(
                "notarization",
                &journaled.notarizations,
                &reported.notarizations,
            )
        })
        .or_else(|| {
            views(
                "nullification",
                &journaled.nullifications,
                &reported.nullifications,
            )
        })
        .or_else(|| {
            proposals(
                "finalization",
                &journaled.finalizations,
                &reported.finalizations,
            )
        })
        .or_else(|| {
            views(
                "certification",
                &journaled.certifications,
                &reported.certifications,
            )
        })
}

/// The highest view `validator` finalized; zero before its first.
fn finalized(validator: &Validator) -> u64 {
    validator
        .reporter()
        .recording()
        .inner()
        .finalizations
        .lock()
        .keys()
        .map(|view| view.get())
        .max()
        .unwrap_or(0)
}

/// The network and engines of a running committee.
struct Cluster {
    oracle: Oracle<PublicKey, deterministic::Context>,
    validators: Vec<Validator>,
}

impl Cluster {
    /// Starts a network and one engine per validator of `committee`, each on
    /// its own voter-journal partition. The network is connected over default
    /// links, or, with `network`, takes its partition and links before any
    /// engine starts.
    async fn start(
        context: &mut deterministic::Context,
        committee: &Committee,
        network: Option<&NetworkFaults>,
    ) -> Self {
        let participants = &committee.participants;
        let mut oracle = start_network::<P>(context, participants).await;
        let mut registrations = register_plain(context, &mut oracle, participants).await;
        let (link, partition) = network.map_or_else(
            || (default_link(), Partition::Connected),
            |faults| (faults.link(), faults.partition()),
        );
        link_peers(
            &mut oracle,
            participants,
            Action::Link(link),
            partition.set_partition(),
        )
        .await;
        let relay = Arc::new(relay::Relay::new());
        let term_length = TermLength::ONE;
        let validators = participants
            .iter()
            .zip(&committee.schemes)
            .map(|(validator, scheme)| {
                let (pending, recovered, resolver) =
                    registrations.remove(validator).expect("registered");
                build_validator_with_settings::<P, _, Activities, _, _, _, _, _, _>(
                    None,
                    context
                        .child("validator")
                        .with_attribute("public_key", validator),
                    &oracle,
                    participants,
                    scheme.clone(),
                    validator.clone(),
                    P::elector(term_length, ViewDelta::zero()),
                    relay.clone(),
                    LEADER_TIMEOUT,
                    CERTIFICATION_TIMEOUT,
                    DEFAULT_MAILBOX_SIZE,
                    ForwardPolicy::Disabled,
                    validator.to_string(),
                    pending,
                    recovered,
                    resolver,
                    CertifyChoice::Always,
                    Handoff::Wait,
                    ReporterWiring::Solo,
                    EngineSettings::default(),
                )
            })
            .collect();
        Self { oracle, validators }
    }

    /// Removes, or with `connected` restores, every link of the validator at
    /// `index`.
    async fn set_links(&self, participants: &[PublicKey], index: usize, connected: bool) {
        for (other, peer) in participants.iter().enumerate() {
            if other == index {
                continue;
            }
            for (from, to) in [(index, other), (other, index)] {
                let (from, to) = (participants[from].clone(), participants[to].clone());
                let changed = if connected {
                    self.oracle.add_link(from, to, default_link()).await
                } else {
                    self.oracle.remove_link(from, to).await
                };
                changed.unwrap_or_else(|error| panic!("link of {peer}: {error:?}"));
            }
        }
    }

    /// Aborts every engine and application and awaits each one.
    async fn abort(&mut self) {
        for validator in &mut self.validators {
            if let Some(handle) = validator.take_engine_handle() {
                handle.abort();
                let _ = handle.await;
            }
            if let Some(handle) = validator.take_app_handle() {
                handle.abort();
                let _ = handle.await;
            }
        }
    }
}

/// Waits until `reached` holds, reading it every [`POLL`], and panics with
/// `what` if it does not hold by `deadline`.
async fn capture_wait(
    context: &deterministic::Context,
    deadline: SystemTime,
    what: &str,
    mut reached: impl FnMut() -> bool,
) {
    while !reached() {
        assert!(
            context.current() < deadline,
            "capture: {what} by the deadline"
        );
        context.sleep(POLL).await;
    }
}

/// Runs the capture scenario on the current code and returns its fixture,
/// which names `release` as the release that wrote it.
///
/// # Panics
///
/// Panics if a phase of the scenario does not complete, if the journals of
/// the connected validators do not hold a notarization, a nullification and
/// a finalization, or if a knob override is set
/// ([`reject_override`]): the capture applies none.
pub fn capture(release: &str) -> Fixture {
    reject_override("release::capture");
    let config = deterministic::Config::new()
        .with_seed(SEED)
        .with_timeout(Some(CAPTURE_TIMEOUT))
        .with_storage_fault_config(FaultConfig::in_call_order());
    let release = release.to_string();
    deterministic::Runner::new(config).start_recorded(|mut context| async move {
        let committee = Committee::new(
            (0..VALIDATORS as u64)
                .map(|seed| PrivateKey::from_seed(SEED ^ seed))
                .collect(),
        );
        let participants = committee.participants.clone();
        let mut cluster = Cluster::start(&mut context, &committee, None).await;

        let all_reach = |cluster: &Cluster, target: u64| {
            cluster
                .validators
                .iter()
                .all(|validator| finalized(validator) >= target)
        };
        let deadline = context.current() + CAPTURE_PHASE;
        capture_wait(
            &context,
            deadline,
            "every validator finalizes the lead-in",
            || all_reach(&cluster, LEAD_IN_VIEW),
        )
        .await;

        cluster.set_links(&participants, ISOLATED, false).await;
        let cut_at = cluster.validators[0..ISOLATED]
            .iter()
            .map(finalized)
            .max()
            .unwrap_or(0);
        let deadline = context.current() + CAPTURE_PHASE;
        capture_wait(
            &context,
            deadline,
            "the connected validators nullify",
            || {
                cluster.validators[0..ISOLATED].iter().all(|validator| {
                    validator
                        .reporter()
                        .recording()
                        .inner()
                        .nullifications
                        .lock()
                        .len()
                        >= NULLIFICATIONS
                        && finalized(validator) > cut_at
                })
            },
        )
        .await;

        cluster.set_links(&participants, ISOLATED, true).await;
        let healed_at = cluster.validators.iter().map(finalized).max().unwrap_or(0);
        let deadline = context.current() + CAPTURE_PHASE;
        capture_wait(
            &context,
            deadline,
            "every validator finalizes past the heal",
            || all_reach(&cluster, healed_at + HEALED_VIEWS),
        )
        .await;
        cluster.abort().await;

        let partitions = committee.partitions();
        let blobs = storage_fixture::snapshot(&context, &partitions)
            .await
            .expect("the journals are readable");
        let mut facts = BTreeMap::new();
        let mut frontier = 0;
        for (index, (partition, scheme)) in partitions.iter().zip(&committee.schemes).enumerate() {
            let (votes, content) = read_copy(&context, &blobs, partition, scheme, index)
                .await
                .unwrap_or_else(|error| panic!("capture: validator {index}: {error}"));
            if let Some(content) = content {
                let [records, digest] = content_facts(index);
                facts.insert(records, content.records.to_string());
                facts.insert(digest, hex(content.digest.as_ref()));
            }
            if index != ISOLATED {
                assert!(
                    !votes.notarizations.is_empty()
                        && !votes.nullifications.is_empty()
                        && !votes.finalizations.is_empty(),
                    "capture: the journal of validator {index} lacks a certificate kind: {votes:?}"
                );
            }
            frontier = frontier.max(votes.max_finalized.map_or(0, |view| view.get()));
            facts.extend(journal_facts(index, &votes));
            facts.insert(key_fact(index), hex(&committee.keys[index].encode()));
        }
        facts.insert(FRONTIER.to_string(), frontier.to_string());
        Fixture::new(&release, SCENARIO, SEED, facts, blobs).expect("the capture is a fixture")
    })
}

/// Restores `fixture` into a fresh runtime, checks its journals, restarts
/// its committee on them and checks the restarted run (see the module
/// documentation).
///
/// # Panics
///
/// Panics with [`INVALID_FIXTURE`], [`JOURNAL_DIVERGED`],
/// [`JOURNAL_NOT_REPLAYED`] or [`NO_PROGRESS`] as the module documentation
/// describes, on a violation of the safety suite, or if a knob override is
/// set ([`reject_override`]): the restart applies none.
pub fn restart(fixture: &Fixture) -> Restarted {
    reject_override("release::restart");
    restart_under(fixture, None, None)
}

/// The network faults of a fuzzed restart, which last until GST.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetworkFaults {
    /// The index in [`SetPartition::N4`] of the partition the validators
    /// take; index zero keeps them connected.
    pub partition: usize,
    /// The latency of every link that stays up, in milliseconds.
    pub latency_ms: u64,
    /// The jitter of every link that stays up, in milliseconds.
    pub jitter_ms: u64,
    /// The delivery rate of every link that stays up, in percent.
    pub success_percent: u8,
    /// How long the faults last, in milliseconds.
    pub gst_ms: u64,
}

impl NetworkFaults {
    /// The link of every pair the partition keeps connected.
    fn link(&self) -> Link {
        Link {
            latency: Duration::from_millis(self.latency_ms),
            jitter: Duration::from_millis(self.jitter_ms),
            success_rate: Probability::new(u64::from(self.success_percent), 100)
                .expect("a percentage is a probability"),
        }
    }

    /// The partition the validators take until GST.
    fn partition(&self) -> Partition {
        match self.partition {
            0 => Partition::Connected,
            index => Partition::Static(SetPartition::N4[index]),
        }
    }
}

/// The input of a fuzzed restart ([`fuzz`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FuzzInput {
    /// The runtime's tape: a copy of the input's first bytes, so short
    /// inputs that read the same fields still differ in their runs.
    pub raw_bytes: Vec<u8>,
    /// The network faults until GST, or none for the baseline.
    pub network: Option<NetworkFaults>,
}

impl Arbitrary<'_> for FuzzInput {
    fn arbitrary(u: &mut Unstructured<'_>) -> arbitrary::Result<Self> {
        let raw_bytes = u
            .peek_bytes(u.len().min(MAX_RAW_BYTES))
            .map(<[u8]>::to_vec)
            .unwrap_or_default();
        // The empty input reads zero: the baseline.
        let network = if u.int_in_range(0..=BASELINE_ONE_IN - 1)? == 0 {
            None
        } else {
            Some(NetworkFaults {
                partition: u.int_in_range(0..=SetPartition::N4.len() - 1)?,
                latency_ms: u.int_in_range(MIN_LATENCY_MS..=MAX_LATENCY_MS)?,
                jitter_ms: u.int_in_range(0..=MAX_JITTER_MS)?,
                success_percent: u.int_in_range(MIN_SUCCESS_PERCENT..=100)?,
                gst_ms: u.int_in_range(MIN_GST_MS..=MAX_GST_MS)?,
            })
        };
        Ok(Self { raw_bytes, network })
    }
}

/// The partition a fuzzed restart takes until GST.
fn partition_of(input: &FuzzInput) -> Partition {
    input
        .network
        .as_ref()
        .map_or(Partition::Connected, NetworkFaults::partition)
}

/// Records the modes of `input` that [`fuzz`] records before its run.
pub fn record_modes(input: &FuzzInput) {
    reach::record_partition(&partition_of(input));
}

/// The fixture [`EMBEDDED_RELEASE`] wrote, as compiled into this crate.
///
/// # Panics
///
/// Panics when the compiled-in fixture does not read back.
pub fn embedded() -> Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE
        .get_or_init(|| {
            Fixture::from_manifest(EMBEDDED_MANIFEST, |file| {
                EMBEDDED_BLOBS
                    .iter()
                    .find(|(name, _)| *name == file)
                    .map(|(_, bytes)| bytes.to_vec())
                    .ok_or_else(|| storage_fixture::Error::Invalid(format!("no blob {file}")))
            })
            .expect("the embedded fixture reads back")
        })
        .clone()
}

/// Restarts the [`embedded`] fixture under the faults of `input` and runs
/// every check of [`restart`]. Fails at its start when a knob override is
/// set ([`reject_override`]): the target applies none.
pub fn fuzz(input: FuzzInput) {
    reject_override("release::fuzz");
    let _reach = reach::RunLog::start();
    record_modes(&input);
    restart_under(&embedded(), Some(&input.raw_bytes), input.network);
}

/// [`restart`] with the runtime drawing from `tape`, when given, instead of
/// the fixture's seed, and with `network` faulting the links until GST.
fn restart_under(
    fixture: &Fixture,
    tape: Option<&[u8]>,
    network: Option<NetworkFaults>,
) -> Restarted {
    if fixture.scenario != SCENARIO {
        panic!(
            "{INVALID_FIXTURE}: scenario {}, not {SCENARIO}",
            fixture.scenario
        );
    }
    let committee =
        Committee::of(fixture).unwrap_or_else(|error| panic!("{INVALID_FIXTURE}: {error}"));
    let named_frontier: Option<u64> = fixture
        .fact(FRONTIER)
        .ok()
        .and_then(|frontier| frontier.parse().ok());
    let config = match tape {
        Some(tape) => deterministic::Config::new().with_rng(FuzzRng::new(tape.to_vec())),
        None => deterministic::Config::new().with_seed(fixture.seed),
    }
    .with_timeout(Some(RESTART_TIMEOUT));
    deterministic::Runner::new(config).start_recorded(|mut context| async move {
        storage_fixture::restore(&context, &fixture.blobs)
            .await
            .unwrap_or_else(|error| panic!("{INVALID_FIXTURE}: {error}"));
        let partitions = committee.partitions();
        let mut journals = Vec::with_capacity(VALIDATORS);
        for (index, (partition, scheme)) in partitions.iter().zip(&committee.schemes).enumerate() {
            let (votes, content) = read_copy(&context, &fixture.blobs, partition, scheme, index)
                .await
                .unwrap_or_else(|error| panic!("{JOURNAL_DIVERGED}: validator {index}: {error}"));
            if let Some(content) = content {
                let [records, digest] = content_facts(index);
                let recorded = (fixture.fact(&records), fixture.fact(&digest));
                let (Ok(records), Ok(digest)) = recorded else {
                    panic!("{INVALID_FIXTURE}: validator {index} has no journal content facts");
                };
                let read = (content.records.to_string(), hex(content.digest.as_ref()));
                assert!(
                    (records, digest) == (read.0.as_str(), read.1.as_str()),
                    "{JOURNAL_DIVERGED}: validator {index}: the fixture records {records} records \
                     with digest {digest}, the journal replays {} with digest {}",
                    read.0,
                    read.1
                );
            }
            let recorded = recorded_journal(&fixture.facts, index);
            let read = journal_facts(index, &votes);
            assert!(
                recorded.keys().eq(read.keys()),
                "{INVALID_FIXTURE}: validator {index}: the fixture lacks or adds journal facts:{}",
                journal_differences(&recorded, &read)
            );
            assert!(
                recorded == read,
                "{JOURNAL_DIVERGED}: validator {index}:{}",
                journal_differences(&recorded, &read)
            );
            journals.push(votes);
        }
        let frontier = journals
            .iter()
            .filter_map(|votes| votes.max_finalized)
            .map(|view| view.get())
            .max()
            .unwrap_or(0);
        if frontier == 0 || named_frontier != Some(frontier) {
            panic!(
                "{INVALID_FIXTURE}: the fixture names frontier {named_frontier:?}, its journals \
                 finalize up to view {frontier}"
            );
        }

        let mut cluster = Cluster::start(&mut context, &committee, network.as_ref()).await;
        if let Some(faults) = network {
            context.sleep(Duration::from_millis(faults.gst_ms)).await;
            apply_partition(
                &cluster.oracle,
                &committee.participants,
                None,
                &default_link(),
            )
            .await;
        }
        let nodes: Vec<usize> = (0..VALIDATORS).collect();
        let baselines: Vec<u64> = cluster.validators.iter().map(finalized).collect();
        let target = baselines
            .iter()
            .copied()
            .fold(frontier, u64::max)
            .checked_add(FRESH_VIEWS)
            .unwrap_or_else(|| panic!("{INVALID_FIXTURE}: frontier {frontier} has no fresh view"));
        let watched = progress::watch(&nodes, &baselines, TargetPolicy::Fixed(target));
        let phase = Phase {
            failure: NO_PROGRESS,
            name: "fresh-views",
            since: context.current(),
            window: RESTART_WINDOW,
            mode: HealMode::Progress,
        };
        let waiting = async {
            loop {
                let reached = watched
                    .iter()
                    .all(|watch| finalized(&cluster.validators[watch.node]) >= watch.target);
                if reached {
                    return true;
                }
                context.sleep(POLL).await;
            }
        };
        let reached = progress::race(&context, &phase, waiting).await;

        check_managed_engines(cluster.validators.iter_mut());
        let reporters: Vec<Recorder> = cluster
            .validators
            .iter()
            .map(|validator| validator.reporter().recording().clone())
            .collect();
        let summaries = summaries(&reporters);
        for summary in &summaries {
            summary.assert_no_faults();
        }
        invariants::check_no_invalid_certificates(&reporters);
        invariants::check_no_invalid_reports(&summaries);
        invariants::check_recorded_vote_invariants(
            0,
            P::elector(TermLength::ONE, ViewDelta::zero()),
            Epoch::new(EPOCH),
            TermLength::ONE,
            ViewDelta::zero(),
            Handoff::Wait,
            &reporters,
        );
        invariants::check_history(TermLength::ONE, Handoff::Wait, &reporters);
        invariants::check::<P>(
            N4F0C4,
            TermLength::ONE,
            ViewDelta::zero(),
            invariants::extract(&summaries, VALIDATORS),
        );
        reach::record(reach::labels::oracle::SAFETY_MEASURED);
        for (index, (validator, journaled)) in
            committee.participants.iter().zip(&journals).enumerate()
        {
            let reported = invariants::reported_artifacts(validator, reporters[index].inner());
            if let Some(lost) = first_unreplayed(journaled, &reported) {
                panic!("{JOURNAL_NOT_REPLAYED}: validator {index} did not report {lost}");
            }
        }
        let restarted = Restarted {
            frontier,
            finalized: cluster.validators.iter().map(finalized).collect(),
            auditor: context.auditor().state(),
        };
        check_honest_blocks(&cluster.oracle, &committee.participants, &HashSet::new()).await;
        let engines: Vec<_> = committee
            .participants
            .iter()
            .zip(&reporters)
            .map(|(validator, reporter)| {
                (state_bounds::Node::public_key(validator), reporter.clone())
            })
            .collect();
        check_state_bounds::<P, _>(
            &context,
            N4F0C4,
            TermLength::ONE,
            |_| (ViewDelta::zero(), state_bounds::VIEW_RETENTION),
            &engines,
        );

        cluster.abort().await;
        for (index, (partition, scheme)) in partitions.iter().zip(&committee.schemes).enumerate() {
            let votes = read_journaled_votes::<P>(
                context.child("restarted"),
                scheme,
                partition,
                (VALIDATORS + index) as u64,
            )
            .await
            .unwrap_or_else(|error| {
                panic!(
                    "{JOURNAL_DIVERGED}: validator {index} cannot replay its journal after the \
                     restart: {error:?}"
                )
            });
            invariants::check_reported_votes_durable(
                &committee.participants[index],
                reporters[index].inner(),
                &votes,
            );
        }

        progress::conclude(
            &phase,
            &watched,
            reached,
            |node| finalized(&cluster.validators[node]),
            |_| Some(format!(" frontier={frontier} network={network:?}")),
        );
        reach::record(reach::labels::oracle::LIVENESS_CHECKED);
        restarted
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_cryptography::{Hasher as _, Sha256};

    fn digest(byte: u8) -> Sha256Digest {
        Sha256::hash(&[&[byte]])
    }

    #[test]
    fn journal_facts_spell_every_field_of_the_journal() {
        let votes = JournaledVotes {
            floor: Some(View::new(3)),
            notarizes: BTreeSet::from([(View::new(3), digest(1)), (View::new(4), digest(2))]),
            nullifies: BTreeSet::from([View::new(5)]),
            finalizes: BTreeSet::new(),
            notarizations: BTreeSet::from([(View::new(3), digest(1))]),
            nullifications: BTreeSet::from([View::new(5), View::new(9)]),
            finalizations: BTreeSet::from([(View::new(3), digest(1))]),
            certifications: BTreeSet::from([View::new(3)]),
            max_finalized: Some(View::new(3)),
        };
        let facts = journal_facts(2, &votes);
        assert_eq!(facts.len(), 9);
        assert_eq!(facts["validator.2.journal.floor"], "3");
        assert_eq!(
            facts["validator.2.journal.notarizes"],
            format!(
                "3:{},4:{}",
                hex(digest(1).as_ref()),
                hex(digest(2).as_ref())
            )
        );
        assert_eq!(facts["validator.2.journal.nullifications"], "5,9");
        assert_eq!(facts["validator.2.journal.finalizes"], "");
        assert_eq!(facts["validator.2.journal.max_finalized"], "3");
        assert_eq!(
            journal_facts(0, &JournaledVotes::default())["validator.0.journal.floor"],
            "none"
        );
    }

    #[test]
    fn journal_differences_name_every_changed_missing_or_extra_key() {
        let recorded = BTreeMap::from([
            ("a".to_string(), "1".to_string()),
            ("b".to_string(), "2".to_string()),
        ]);
        let read = BTreeMap::from([
            ("b".to_string(), "3".to_string()),
            ("c".to_string(), "4".to_string()),
        ]);
        let differences = journal_differences(&recorded, &read);
        for key in [" a:", " b:", " c:"] {
            assert!(differences.contains(key), "{differences}");
        }
        assert_eq!(journal_differences(&recorded, &recorded), "");
    }

    #[test]
    fn first_unreplayed_names_the_first_lost_record() {
        let journaled = JournaledVotes {
            floor: Some(View::new(3)),
            notarizes: BTreeSet::from([(View::new(3), digest(1))]),
            nullifies: BTreeSet::from([View::new(4)]),
            finalizations: BTreeSet::from([(View::new(3), digest(1))]),
            certifications: BTreeSet::from([View::new(3)]),
            max_finalized: Some(View::new(3)),
            ..JournaledVotes::default()
        };
        let mut reported = ReportedArtifacts {
            notarizes: journaled.notarizes.clone(),
            nullifies: journaled.nullifies.clone(),
            finalizations: journaled.finalizations.clone(),
            certifications: journaled.certifications.clone(),
            ..ReportedArtifacts::default()
        };
        assert_eq!(first_unreplayed(&journaled, &reported), None);
        reported.notarizes.insert((View::new(9), digest(9)));
        assert_eq!(first_unreplayed(&journaled, &reported), None);

        let mut other = reported.clone();
        other.finalizations = BTreeSet::from([(View::new(3), digest(2))]);
        let lost = first_unreplayed(&journaled, &other).expect("a lost record");
        assert!(lost.starts_with("its finalization in view 3"), "{lost}");
        let mut other = reported.clone();
        other.nullifies.clear();
        other.certifications.clear();
        let lost = first_unreplayed(&journaled, &other).expect("a lost record");
        assert!(lost.starts_with("its nullify vote in view 4"), "{lost}");
    }

    #[test]
    fn a_committee_round_trips_through_its_fixture_facts() {
        let committee = Committee::new((0..VALIDATORS as u64).map(PrivateKey::from_seed).collect());
        let mut facts = BTreeMap::new();
        for (index, key) in committee.keys.iter().enumerate() {
            facts.insert(key_fact(index), hex(&key.encode()));
        }
        let blobs = committee
            .partitions()
            .into_iter()
            .map(|partition| storage_fixture::StoredBlob {
                partition,
                name: vec![0],
                version: 0,
                bytes: vec![1],
            })
            .collect::<Vec<_>>();
        let mut sorted = blobs.clone();
        sorted.sort_by(|a, b| a.partition.cmp(&b.partition));
        let fixture = Fixture::new("v1", SCENARIO, 0, facts.clone(), sorted).unwrap();
        let restored = Committee::of(&fixture).unwrap();
        assert_eq!(restored.participants, committee.participants);

        let mut other = fixture.clone();
        other.blobs.pop();
        assert!(Committee::of(&other).is_err());
        let mut keyless = fixture.clone();
        keyless.facts.remove(&key_fact(1));
        assert!(Committee::of(&keyless).is_err());

        let mut swapped = fixture.clone();
        let (first, second) = (facts[&key_fact(0)].clone(), facts[&key_fact(1)].clone());
        swapped.facts.insert(key_fact(0), second.clone());
        swapped.facts.insert(key_fact(1), first);
        assert!(Committee::of(&swapped).is_err());
        let mut repeated = fixture;
        repeated.facts.insert(key_fact(0), second);
        assert!(Committee::of(&repeated).is_err());
    }

    /// The fixture compiled into the target is the committed one.
    #[test]
    fn the_embedded_fixture_is_the_committed_one() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures/restarting")
            .join(EMBEDDED_RELEASE)
            .join(SCENARIO);
        assert!(embedded() == Fixture::read(&dir).expect("the committed fixture reads"));
    }

    /// The empty input is the baseline, and a faulted input names a
    /// partition of four validators and links within their bounds.
    #[test]
    fn the_empty_input_is_the_baseline() {
        let decode =
            |data: &[u8]| reach::decode_input::<FuzzInput>(data).expect("every input decodes");
        assert_eq!(decode(&[]).network, None);
        let faulted = decode(&[1; 64]).network.expect("a faulted input");
        assert!(faulted.partition < SetPartition::N4.len());
        assert!((MIN_SUCCESS_PERCENT..=100).contains(&faulted.success_percent));
        assert!((MIN_GST_MS..=MAX_GST_MS).contains(&faulted.gst_ms));
    }

    /// The empty input and a few small inputs run without a panic.
    #[test]
    fn small_inputs_restart() {
        for data in [&[][..], &[0, 7], &[1, 0, 0, 0], &[2, 9, 1, 5, 200, 3, 3]] {
            fuzz(reach::decode_input::<FuzzInput>(data).expect("every small input decodes"));
        }
    }
}
