//! Restarts of a Marshal cluster on the storage a released version of the
//! code wrote.
//!
//! [`capture`] runs four honest validators on the production ed25519 scheme,
//! each a standard deferred Marshal over its Simplex engine, with every
//! storage write applied in call order ([`FaultConfig::in_call_order`]),
//! until each delivered [`CAPTURED_HEIGHTS`]. It runs the block-ordering,
//! agreement, finalized-delivery and blocking checks, removes every link so
//! nothing new finalizes, lets the deliveries and their acknowledgements
//! drain, reads from each marshal its processed height and the finalization
//! of every height it delivered, aborts every node and takes a
//! [`storage_fixture::snapshot`] of every partition the nodes opened: the
//! voter journals and the Marshal archives, caches and metadata. Its facts
//! name each validator's signing key, the number and digest of the records of
//! its voter journal ([`JournalContent`], under [`CHECK_JOURNAL_CONTENT`]),
//! read from a copy of the snapshot, the digest of every block it delivered,
//! the round and block of every finalization its marshal returned, the
//! heights its recovery bracket gives (`RecoveryBracket`), and the highest
//! delivered height (the frontier). The capture fails unless every marshal
//! delivered up to the frontier, returned a finalization and made durable and
//! acknowledged every height it delivered, and it refuses its own fixture as a
//! restart would, so each restarted marshal resumes at the frontier's
//! successor. Once every engine stopped, it also fails unless its
//! finalized-store writes, all of them recorded before they were made, hold no
//! block and no finalization above the frontier: no marshal stored a block it
//! would deliver on restart without storing it again.
//!
//! [`restart`] checks, before any runtime starts, that the fixture is of
//! [`SCENARIO`], that its keys are in participant order, that it holds only
//! partitions of the four validators and a voter journal of each, that it
//! names only known facts, each canonical and in bounds, that each
//! validator's deliveries run from genesis without a gap and agree with every
//! other's, that every finalization fact finalizes the block delivered at its
//! height, that each validator has one and made durable and acknowledged
//! every height it delivered, and that the frontier is the highest delivery
//! and leaves
//! [`FRESH_HEIGHTS`] below the epoch boundary ([`INVALID_FIXTURE`]). It
//! restores the snapshot into a fresh runtime and, reading every voter
//! journal from a copy so the journal itself stays unopened until its engine
//! opens it, requires each journal to replay the number and digest of records
//! its facts name ([`JOURNAL_DIVERGED`]). It restarts the four nodes on the
//! restored storage and checks, in order:
//!
//! - that the height each marshal dispatches first is inside its recovery
//!   bracket;
//! - after every node delivered [`FRESH_HEIGHTS`] above the frontier, or
//!   reached the epoch boundary, within [`RESTART_WINDOW`] from GST, or the
//!   window ended: that each marshal still returns every block it delivered,
//!   at its height, hashing to its digest, with the captured block below as
//!   its parent and embedded consensus parent, and every finalization it
//!   returned before the capture stopped it, of the same round and block,
//!   with a certificate that verifies under the committee's scheme
//!   ([`STATE_DIVERGED`]); that each node's deliveries continue its captured
//!   ones in order, without a gap, with the captured block at every captured
//!   height and the block above the captured ones naming the captured one
//!   below as its parent and embedded consensus parent; the cross-node
//!   agreement; that every delivery of the restart is on the chain below a
//!   finalization, over the finalized-store writes of the restart; and that
//!   no honest node blocked another;
//! - last, that every node reached its target ([`NO_PROGRESS`]), so a stalled
//!   restart still runs every check above.
//!
//! Every task of every node is watched while the restart waits: one that
//! ends fails the run (`ACTOR_LIVENESS`). Both runs run under
//! the Marshal tracing oracle of an all-honest, single-epoch run.
//!
//! [`fuzz`] restarts the fixture [`EMBEDDED_RELEASE`] wrote, compiled into
//! the target, under the faults its [`FuzzInput`] draws: a runtime tape from
//! the input's first bytes and, outside the baseline, a partition of the
//! validators over lossy, slow links from before the nodes start until GST,
//! when the network heals. It runs every check of [`restart`]. [`restart`]
//! runs with the fixture's seed and no network fault: GST is the start of the
//! nodes.
//!
//! A restart runs in a new process, so what lives only in memory does not
//! cross it: the signing keys come from the fixture. Each marshal resumes at
//! the frontier's successor and, as the capture checked, stored nothing above
//! the frontier, so every block it delivers is one it stores during the
//! restart, and the finalized-delivery check judges the deliveries of the
//! restart over the finalized-store writes of the restart. The facts do not
//! state what the storage holds above the frontier, so a fixture the capture
//! did not write can fail that check. The storage the release wrote is judged
//! by what each marshal returns from it, and the captured genesis digest by the
//! genesis block of the restart.

use super::{
    MAX_REQUIRED,
    app::{
        AlwaysAcceptBlockBuilderApp, ApplicationChoice, BlockContextRegistry, DeliveryReporter,
        FaultyConfig,
    },
    finalized_log::{FinalizedLog, Linked as _},
    invariants::{
        self, CertificationAgreementInvariant, FinalizationTap, HeaderMismatchInvariant,
        HonestFinalizations, RecoveryBracket, Restart,
    },
    node_task,
    runner::{check_live_tasks, highest_delivered},
    storage_io,
    trace_oracle::{self, TraceProfile},
    twins::{
        B, Ctx, ObservedMarshal, PublicKeyOf, SchemeOf,
        stack::{
            DEFAULT_MAX_PENDING_ACKS, DeferredMarshal, MarshalChoice, TwinsBlockBuilder,
            TwinsMarshal, genesis_block, register_engine_networks, setup_network,
            setup_network_links, setup_validator_tapped, start_engine_with,
        },
    },
};
use commonware_codec::{DecodeExt as _, Encode as _};
use commonware_consensus::{
    Block as _, Handoff,
    simplex::{
        Floor, ForwardPolicy,
        marshal::{
            Start,
            core::Mailbox,
            mocks::{application::Application, block::ready, harness::LINK},
            standard::Standard,
        },
    },
    types::{Epoch, Height, Round, TermLength, View, ViewDelta},
};
pub use commonware_consensus_fuzz_core::release::FuzzInput;
use commonware_consensus_fuzz_core::{
    journal_content::{CHECK_JOURNAL_CONTENT, JournalContent, try_journaled_artifacts},
    knobs::{KnobPlan, reject_override},
    progress::{self, DEADLINE_MARGIN, HealMode, Phase, TargetPolicy},
    reach,
    release::{Committee, MAX_GST_MS, NetworkFaults, key_fact, record_modes},
    simplex::{Simplex, SimplexEd25519},
    storage_fixture::{self, Fixture, StoredBlob, from_hex, hex},
    storage_io::{StorageFaultController, scope},
    utils::{Action, apply_partition, link_peers},
};
use commonware_cryptography::{
    Digestible as _, Signer as _, certificate::ConstantProvider, ed25519::PrivateKey,
    sha256::Digest as Sha256Digest,
};
use commonware_p2p::simulated::Oracle;
use commonware_parallel::Sequential;
use commonware_runtime::{
    Clock as _, Handle, Supervisor as _,
    deterministic::{self, FaultConfig},
};
use commonware_utils::{FuzzRng, sync::Mutex, test_rng};
use std::{
    collections::BTreeMap,
    sync::{Arc, OnceLock},
    time::Duration,
};

/// The scenario name of a Marshal restart fixture.
pub const SCENARIO: &str = "marshal_standard_deferred";

/// The seed of the capture's runtime, which a restart's runtime reuses.
pub const SEED: u64 = 0x5eed_0003;

/// Validators in the committee, all honest.
pub const VALIDATORS: usize = 4;

/// Heights every validator delivers before the capture stops the cluster.
pub const CAPTURED_HEIGHTS: u64 = 6;

/// Heights above the frontier every validator must deliver after a restart,
/// short of the epoch boundary.
pub const FRESH_HEIGHTS: u64 = 4;

/// How long a restart's validators have to reach their target, from GST: the
/// start of their nodes for [`restart`], the heal for [`fuzz`].
pub const RESTART_WINDOW: Duration = Duration::from_secs(60);

/// The start of the panic message of a fixture that does not describe a
/// cluster this module can restart.
pub const INVALID_FIXTURE: &str = "marshal release restart: invalid fixture";

/// The start of the panic message of a restored voter journal that does not
/// replay the number and digest of records its facts name, or that cannot be
/// read.
pub const JOURNAL_DIVERGED: &str = "marshal release restart: journal diverged";

/// The start of the panic message of a restarted marshal that does not return
/// a block or a finalization it returned before the capture stopped it.
pub const STATE_DIVERGED: &str = "marshal release restart: state diverged";

/// The start of the panic message of a restart whose validators did not reach
/// their target within [`RESTART_WINDOW`].
pub const NO_PROGRESS: &str = "marshal release restart: no progress";

/// The stack label of every check's failure message.
const STACK: &str = "marshal-release";

/// The tracing profile of both runs: four honest validators in one epoch.
const TRACE: TraceProfile = TraceProfile {
    all_honest: true,
    single_epoch: true,
};

/// How often a wait reads the validators' deliveries.
const POLL: Duration = Duration::from_millis(50);

/// How long the capture's validators have to deliver [`CAPTURED_HEIGHTS`].
const CAPTURE_PHASE: Duration = Duration::from_secs(60);

/// How long the capture waits, with every link removed, for the deliveries
/// and their acknowledgements to drain.
const QUIESCE: Duration = Duration::from_secs(5);

/// How long the capture waits after it read the marshals before it aborts
/// them, so every sync started before the reads has completed.
const SETTLE: Duration = Duration::from_secs(1);

/// The capture's runtime timeout.
const CAPTURE_TIMEOUT: Duration = Duration::from_secs(300);

/// A restart's runtime timeout: the latest GST, the window after it and the
/// margin a runner leaves after its deadline.
const RESTART_TIMEOUT: Duration = Duration::from_millis(MAX_GST_MS)
    .saturating_add(RESTART_WINDOW)
    .saturating_add(DEADLINE_MARGIN);

/// The release whose fixture [`fuzz`] restarts.
pub const EMBEDDED_RELEASE: &str = "v2026.12.0";

/// The path of a file of the embedded fixture, from the parts of its name.
macro_rules! embedded_path {
    ($($part:literal),+) => {
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/fixtures/restarting/v2026.12.0/marshal_standard_deferred/",
            $($part),+
        )
    };
}

/// The blob files of the embedded fixture, by name.
macro_rules! embedded_blobs {
    ($($name:literal),+ $(,)?) => {
        [$(($name, include_bytes!(embedded_path!("blobs/", $name)).as_slice())),+]
    };
}

/// The manifest of the embedded fixture.
const EMBEDDED_MANIFEST: &str = include_str!(embedded_path!("manifest.txt"));

/// The blob files of the embedded fixture, by name.
const EMBEDDED_BLOBS: &[(&str, &[u8])] = &embedded_blobs![
    "0000.bin", "0001.bin", "0002.bin", "0003.bin", "0004.bin", "0005.bin", "0006.bin", "0007.bin",
    "0008.bin", "0009.bin", "0010.bin", "0011.bin", "0012.bin", "0013.bin", "0014.bin", "0015.bin",
    "0016.bin", "0017.bin", "0018.bin", "0019.bin", "0020.bin", "0021.bin", "0022.bin", "0023.bin",
    "0024.bin", "0025.bin", "0026.bin", "0027.bin", "0028.bin", "0029.bin", "0030.bin", "0031.bin",
    "0032.bin", "0033.bin", "0034.bin", "0035.bin", "0036.bin", "0037.bin", "0038.bin", "0039.bin",
    "0040.bin", "0041.bin", "0042.bin", "0043.bin", "0044.bin", "0045.bin", "0046.bin", "0047.bin",
    "0048.bin", "0049.bin", "0050.bin", "0051.bin", "0052.bin", "0053.bin", "0054.bin", "0055.bin",
    "0056.bin", "0057.bin", "0058.bin", "0059.bin", "0060.bin", "0061.bin", "0062.bin", "0063.bin",
    "0064.bin", "0065.bin", "0066.bin", "0067.bin", "0068.bin", "0069.bin", "0070.bin", "0071.bin",
    "0072.bin", "0073.bin", "0074.bin", "0075.bin", "0076.bin", "0077.bin", "0078.bin", "0079.bin",
    "0080.bin", "0081.bin", "0082.bin", "0083.bin", "0084.bin", "0085.bin", "0086.bin", "0087.bin",
    "0088.bin", "0089.bin", "0090.bin", "0091.bin", "0092.bin", "0093.bin", "0094.bin", "0095.bin",
    "0096.bin", "0097.bin", "0098.bin", "0099.bin", "0100.bin", "0101.bin", "0102.bin", "0103.bin",
    "0104.bin", "0105.bin", "0106.bin", "0107.bin", "0108.bin", "0109.bin", "0110.bin", "0111.bin",
    "0112.bin", "0113.bin", "0114.bin", "0115.bin", "0116.bin", "0117.bin", "0118.bin", "0119.bin",
    "0120.bin", "0121.bin", "0122.bin", "0123.bin", "0124.bin", "0125.bin", "0126.bin", "0127.bin",
    "0128.bin", "0129.bin", "0130.bin", "0131.bin", "0132.bin", "0133.bin", "0134.bin", "0135.bin",
    "0136.bin", "0137.bin", "0138.bin", "0139.bin", "0140.bin", "0141.bin"
];

/// The highest view a finalization fact may name.
const MAX_VIEW: u64 = 1 << 32;

/// The prefix of the partitions a voter journal is read from, followed by
/// the validator's index.
const JOURNAL_COPY: &str = "release-journal";

/// The fact key of the frontier.
const FRONTIER: &str = "frontier";

type P = SimplexEd25519;
type PublicKey = PublicKeyOf<P>;
type Scheme = SchemeOf<P>;

/// What a restart measured, for comparing two restarts of one fixture.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Restarted {
    /// The highest height any validator delivered before the capture stopped.
    pub frontier: u64,
    /// The height each restarted marshal dispatched first, in participant
    /// order.
    pub recovered: Vec<u64>,
    /// The highest height each validator delivered, in participant order.
    pub delivered: Vec<u64>,
    /// The runtime's auditor state when the run ended.
    pub auditor: String,
}

/// What the capture recorded of one validator.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Captured {
    /// The digest of the block it delivered at each height.
    blocks: BTreeMap<Height, Sha256Digest>,
    /// The round and block of each finalization its marshal returned, by
    /// height.
    finalizations: BTreeMap<Height, (Round, Sha256Digest)>,
    /// Its durable processed height ([`RecoveryBracket::min_durable`]).
    durable: Option<Height>,
    /// The highest height its application acknowledged
    /// ([`RecoveryBracket::max_acked`]).
    acked: Option<Height>,
}

impl Captured {
    /// The highest height it delivered.
    fn top(&self) -> Height {
        self.blocks
            .last_key_value()
            .map_or(Height::zero(), |(height, _)| *height)
    }

    /// Its deliveries as a delivery log, one per height in height order.
    fn log(&self) -> Vec<(Height, Sha256Digest)> {
        self.blocks
            .iter()
            .map(|(height, digest)| (*height, *digest))
            .collect()
    }

    /// Its facts, as validator `index`.
    fn facts(&self, index: usize) -> BTreeMap<String, String> {
        let mut facts = BTreeMap::new();
        let height = |height: Option<Height>| {
            height.map_or_else(|| "none".to_string(), |height| height.get().to_string())
        };
        facts.insert(format!("validator.{index}.durable"), height(self.durable));
        facts.insert(format!("validator.{index}.acked"), height(self.acked));
        for (at, digest) in &self.blocks {
            facts.insert(
                format!("validator.{index}.block.{}", at.get()),
                hex(digest.as_ref()),
            );
        }
        for (at, (round, digest)) in &self.finalizations {
            facts.insert(
                format!("validator.{index}.finalization.{}", at.get()),
                format!(
                    "{} {} {}",
                    round.epoch().get(),
                    round.view().get(),
                    hex(digest.as_ref())
                ),
            );
        }
        facts
    }

    /// Its recovery bracket.
    const fn bracket(&self) -> RecoveryBracket {
        RecoveryBracket::between(self.durable, self.acked)
    }
}

/// A decimal fact value with no sign and no leading zero.
fn decimal(text: &str) -> Result<u64, String> {
    text.parse::<u64>()
        .ok()
        .filter(|value| value.to_string() == text)
        .ok_or_else(|| format!("{text:?} is not a canonical decimal"))
}

/// A height fact value at or below [`MAX_REQUIRED`].
fn height(text: &str) -> Result<Height, String> {
    let value = decimal(text)?;
    if value > MAX_REQUIRED {
        return Err(format!("height {value} is above {MAX_REQUIRED}"));
    }
    Ok(Height::new(value))
}

/// A height fact value, or `none`.
fn optional_height(text: &str) -> Result<Option<Height>, String> {
    match text {
        "none" => Ok(None),
        text => height(text).map(Some),
    }
}

/// A digest fact value.
fn digest(text: &str) -> Result<Sha256Digest, String> {
    from_hex(text)
        .and_then(|bytes| Sha256Digest::decode(bytes).ok())
        .ok_or_else(|| format!("{text:?} is not a digest"))
}

/// A round of the single epoch, from its epoch and view fact values.
fn round(epoch: &str, view: &str) -> Result<Round, String> {
    if decimal(epoch)? != 0 {
        return Err(format!("epoch {epoch} is not the single epoch"));
    }
    let view = decimal(view)?;
    if view > MAX_VIEW {
        return Err(format!("view {view} is above {MAX_VIEW}"));
    }
    Ok(Round::new(Epoch::zero(), View::new(view)))
}

/// A fact value of `parts` parts separated by single spaces.
fn parts<const N: usize>(text: &str) -> Result<[&str; N], String> {
    let parts: Vec<&str> = text.split(' ').collect();
    parts
        .try_into()
        .map_err(|_| format!("{text:?} is not {N} parts"))
}

/// What the facts of a fixture name.
struct Facts {
    /// What the capture recorded of each validator, in participant order.
    captured: Vec<Captured>,
    /// The block every validator that delivered a height delivered there.
    agreed: BTreeMap<Height, Sha256Digest>,
    /// The highest height any validator delivered.
    frontier: u64,
    /// The content of each validator's voter journal, in participant order;
    /// `None` when [`CHECK_JOURNAL_CONTENT`] is off.
    contents: Vec<Option<JournalContent>>,
}

/// The facts of `fixture`, refusing any unknown fact, any fact out of its
/// bounds, and any set of facts that does not describe one chain the
/// validators agree on.
fn facts_of(fixture: &Fixture) -> Result<Facts, String> {
    let mut captured = vec![Captured::default(); VALIDATORS];
    let mut contents: Vec<[Option<&str>; 2]> = vec![[None, None]; VALIDATORS];
    let mut frontier = None;
    for (key, value) in &fixture.facts {
        let fail = |reason: String| format!("fact {key}={value}: {reason}");
        if key == FRONTIER {
            frontier = Some(height(value).map_err(fail)?.get());
            continue;
        }
        let Some(rest) = key.strip_prefix("validator.") else {
            return Err(fail("an unknown fact".to_string()));
        };
        let Some((index, field)) = rest.split_once('.') else {
            return Err(fail("an unknown fact".to_string()));
        };
        let index = usize::try_from(decimal(index).map_err(fail)?)
            .ok()
            .filter(|index| *index < VALIDATORS)
            .ok_or_else(|| fail(format!("no validator {index}")))?;
        let node = &mut captured[index];
        match field {
            "key" => {}
            "content.records" => contents[index][0] = Some(value),
            "content.digest" => contents[index][1] = Some(value),
            "durable" => node.durable = optional_height(value).map_err(fail)?,
            "acked" => node.acked = optional_height(value).map_err(fail)?,
            field => {
                if let Some(at) = field.strip_prefix("block.") {
                    node.blocks
                        .insert(height(at).map_err(fail)?, digest(value).map_err(fail)?);
                } else if let Some(at) = field.strip_prefix("finalization.") {
                    let [epoch, view, block] = parts(value).map_err(fail)?;
                    node.finalizations.insert(
                        height(at).map_err(fail)?,
                        (
                            round(epoch, view).map_err(fail)?,
                            digest(block).map_err(fail)?,
                        ),
                    );
                } else {
                    return Err(fail("an unknown fact".to_string()));
                }
            }
        }
    }
    for (index, node) in captured.iter().enumerate() {
        for field in ["durable", "acked"] {
            fixture
                .fact(&format!("validator.{index}.{field}"))
                .map_err(|error| error.to_string())?;
        }
        check_captured(index, node)?;
    }
    let mut agreed = BTreeMap::new();
    for node in &captured {
        for (at, digest) in &node.blocks {
            if *agreed.entry(*at).or_insert(*digest) != *digest {
                return Err(format!("the validators disagree at height {}", at.get()));
            }
        }
    }
    let highest = captured
        .iter()
        .map(|node| node.top().get())
        .max()
        .unwrap_or(0);
    if frontier != Some(highest) || highest == 0 {
        return Err(format!(
            "the fixture names frontier {frontier:?}, its validators deliver up to height \
             {highest}"
        ));
    }
    if let Some((index, node)) = captured
        .iter()
        .enumerate()
        .find(|(_, node)| node.top().get() != highest)
    {
        return Err(format!(
            "validator {index} delivers up to height {}, below the frontier {highest}",
            node.top().get()
        ));
    }
    if highest + FRESH_HEIGHTS > MAX_REQUIRED {
        return Err(format!(
            "frontier {highest} leaves no room for {FRESH_HEIGHTS} heights below the epoch \
             boundary"
        ));
    }
    let mut journal = Vec::with_capacity(VALIDATORS);
    for (index, [records, digest_text]) in contents.into_iter().enumerate() {
        match (records, digest_text) {
            (Some(records), Some(text)) => {
                let fail = |reason: String| format!("validator {index}: journal content: {reason}");
                let content = JournalContent {
                    records: decimal(records).map_err(fail)?,
                    digest: digest(text).map_err(fail)?,
                };
                journal.push(CHECK_JOURNAL_CONTENT.then_some(content));
            }
            (None, None) if !CHECK_JOURNAL_CONTENT => journal.push(None),
            _ => return Err(format!("validator {index} has no journal content facts")),
        }
    }
    Ok(Facts {
        captured,
        agreed,
        frontier: highest,
        contents: journal,
    })
}

/// Checks the facts of validator `index`: its deliveries run from genesis
/// without a gap, it has a finalization and each finalizes the block
/// delivered at its height above genesis, and its durable and acknowledged
/// heights are both the highest it delivered, so its marshal resumes above
/// its deliveries.
fn check_captured(index: usize, node: &Captured) -> Result<(), String> {
    let fail = |reason: String| format!("validator {index}: {reason}");
    let Some((first, _)) = node.blocks.first_key_value() else {
        return Err(fail("no delivery".to_string()));
    };
    if first.get() > 1 {
        return Err(fail(format!("first delivery at height {}", first.get())));
    }
    let span = node.top().get() - first.get() + 1;
    if span != node.blocks.len() as u64 {
        return Err(fail("a gap in the deliveries".to_string()));
    }
    for (at, (_, block)) in &node.finalizations {
        if at.is_zero() || node.blocks.get(at) != Some(block) {
            return Err(fail(format!(
                "the finalization at height {} finalizes no delivered block",
                at.get()
            )));
        }
    }
    if node.finalizations.is_empty() {
        return Err(fail("no finalization".to_string()));
    }
    let top = Some(node.top());
    if node.durable != top || node.acked != top {
        return Err(fail(format!(
            "durable height {:?} and acknowledged height {:?}, where it delivered up to \
             height {}: the deliveries did not drain",
            node.durable.map(Height::get),
            node.acked.map(Height::get),
            node.top().get()
        )));
    }
    Ok(())
}

/// Checks that every partition `fixture` holds belongs to one of the
/// validators of `committee`, under its Marshal prefix or as its voter
/// journal, and that each validator has its voter journal.
fn check_partitions(fixture: &Fixture, committee: &Committee) -> Result<(), String> {
    let held = fixture.partitions();
    let journals: Vec<String> = (0..VALIDATORS).map(storage_io::standard_journal).collect();
    let prefixes: Vec<String> = committee
        .participants
        .iter()
        .map(storage_io::marshal_prefix)
        .collect();
    let owned = |partition: &str| {
        journals.iter().any(|journal| journal == partition)
            || prefixes.iter().any(|prefix| {
                partition
                    .strip_prefix(prefix.as_str())
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with('-'))
            })
    };
    if let Some(foreign) = held.iter().find(|partition| !owned(partition)) {
        return Err(format!("partition {foreign} of no validator"));
    }
    if let Some(index) = (0..VALIDATORS).find(|index| !held.contains(journals[*index].as_str())) {
        return Err(format!("no voter journal of validator {index}"));
    }
    Ok(())
}

/// The number and digest of the records the voter journal of validator
/// `index` in `blobs` replays, read with `scheme` from a copy of its
/// partition so the journal itself stays unopened until its engine opens it;
/// `None` when [`CHECK_JOURNAL_CONTENT`] is off.
async fn journal_content(
    context: &deterministic::Context,
    blobs: &[StoredBlob],
    scheme: &Scheme,
    index: usize,
) -> Result<Option<JournalContent>, String> {
    let partition = storage_io::standard_journal(index);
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
        .map_err(|error| format!("the copy of {partition}: {error}"))?;
    let artifacts = try_journaled_artifacts::<Scheme, Sha256Digest>(
        context.child("release_journal"),
        scheme,
        &copy,
        index as u64,
    )
    .await
    .map_err(|error| format!("the journal does not replay: {error}"))?;
    if !CHECK_JOURNAL_CONTENT {
        return Ok(None);
    }
    JournalContent::of(&artifacts).map(Some)
}

/// The fact keys of the number of records, and of their digest, that the
/// voter journal of validator `index` replays ([`JournalContent`]).
fn content_facts(index: usize) -> [String; 2] {
    [
        format!("validator.{index}.content.records"),
        format!("validator.{index}.content.digest"),
    ]
}

/// One running validator: its sink, its marshal's mailbox, the height its
/// marshal dispatched first, its named tasks and the task its incarnation
/// runs under.
struct Node {
    application: Application<B<P>>,
    mailbox: Mailbox<Scheme, Standard<B<P>>>,
    dispatch_from: Height,
    tasks: Vec<(&'static str, Handle<()>)>,
    task: Option<Handle<()>>,
}

/// The network and nodes of a running cluster.
struct Cluster {
    oracle: Oracle<PublicKey, deterministic::Context>,
    participants: Vec<PublicKey>,
    genesis: Sha256Digest,
    nodes: Vec<Node>,
    finalized: HonestFinalizations,
    log: FinalizedLog,
}

impl Cluster {
    /// Starts a network and one node per validator of `committee`, each a
    /// standard deferred marshal under the always-accepting application over
    /// a Simplex engine of single-view terms, with its storage under its
    /// Marshal prefix and its voter journal, recording its finalized-store
    /// writes into `log`. The network is connected over the harness link, or,
    /// with `network`, takes its partition and links before any node starts.
    async fn start(
        context: &deterministic::Context,
        committee: &Committee,
        network: Option<&NetworkFaults>,
        log: FinalizedLog,
    ) -> Self {
        let participants = committee.participants.clone();
        let mut oracle = setup_network::<P>(context.child("network"), participants.clone()).await;
        match network {
            Some(faults) => {
                link_peers(
                    &mut oracle,
                    &participants,
                    Action::Link(faults.link()),
                    faults.partition().set_partition(),
                )
                .await;
            }
            None => setup_network_links::<P>(&mut oracle, &participants).await,
        }
        let genesis_block = genesis_block::<P>(participants[0].clone());
        let genesis = genesis_block.digest();
        let block_contexts = BlockContextRegistry::<Ctx<P>>::default();
        block_contexts.record(genesis, genesis_block.context.clone());
        let faulty = FaultyConfig::new(&mut FuzzRng::new(Vec::new()), 0, TermLength::ONE);
        let stack: Arc<str> = STACK.into();
        let certification_agreement = CertificationAgreementInvariant::new(
            stack.clone(),
            MarshalChoice::Deferred,
            TermLength::ONE,
        );
        let finalized = HonestFinalizations::default();
        let mut nodes = Vec::with_capacity(participants.len());
        for (idx, validator) in participants.iter().enumerate() {
            let scheme = committee.schemes[idx].clone();
            let (vote, certificate, resolver) =
                register_engine_networks::<P>(context, &oracle, validator.clone()).await;
            let (task, parent) = node_task(context).await;
            let validator_ctx = parent
                .child("validator")
                .with_attribute("public_key", validator);
            let mut node = setup_validator_tapped::<P>(
                validator_ctx.child("marshal"),
                &mut oracle,
                validator.clone(),
                ConstantProvider::new(scheme.clone()),
                Start::Genesis(ready(genesis_block.clone())),
                None,
                DEFAULT_MAX_PENDING_ACKS,
                None,
                None,
                None,
                Duration::ZERO,
                &log,
                None,
            )
            .await;
            let application =
                <AlwaysAcceptBlockBuilderApp<Ctx<P>, Scheme> as TwinsBlockBuilder<P>>::create(
                    ApplicationChoice::AlwaysAccept,
                    faulty,
                    None,
                    block_contexts.clone(),
                    DeliveryReporter::new(
                        idx,
                        node.application.clone(),
                        Some(DEFAULT_MAX_PENDING_ACKS),
                        stack.clone(),
                    ),
                    Handoff::Wait,
                );
            let builder = <DeferredMarshal as TwinsMarshal<P, _>>::create(
                MarshalChoice::Deferred,
                &validator_ctx,
                application.clone(),
                node.mailbox.clone(),
            );
            let actor = node.start(application);
            let observed = ObservedMarshal {
                validator: idx,
                probe_input: stack.clone(),
                context: Arc::new(Mutex::new(validator_ctx.child("automaton_invariants"))),
                inner: builder.clone(),
                certification_agreement: certification_agreement.clone(),
                header_mismatch: HeaderMismatchInvariant::<P, FaultyConfig>::new(
                    ApplicationChoice::AlwaysAccept,
                    faulty,
                    <AlwaysAcceptBlockBuilderApp<Ctx<P>, Scheme> as TwinsBlockBuilder<P>>::rejects,
                    block_contexts.clone(),
                    MarshalChoice::Deferred,
                    stack.clone(),
                ),
                verified: None,
                refused_blocks: None,
            };
            let reporter = FinalizationTap::new(builder.clone(), finalized.clone());
            let engine = start_engine_with::<P, _, _, _, _>(
                validator_ctx,
                oracle.control(validator.clone()),
                scheme,
                P::elector(TermLength::ONE, ViewDelta::zero()),
                observed,
                builder,
                reporter,
                Floor::Genesis(genesis),
                storage_io::standard_journal(idx),
                ForwardPolicy::Disabled,
                &KnobPlan::DEFAULT,
                vote,
                certificate,
                resolver,
            );
            let application = node.application.clone();
            let mailbox = node.mailbox.clone();
            let dispatch_from = node.dispatch_from;
            nodes.push(Node {
                application,
                mailbox,
                dispatch_from,
                tasks: vec![
                    ("actor", actor),
                    ("simplex", engine),
                    ("broadcast", node.broadcast),
                ],
                task: Some(task),
            });
        }
        Self {
            oracle,
            participants,
            genesis,
            nodes,
            finalized,
            log,
        }
    }

    /// The sink of every node, by index.
    fn apps(&self) -> Vec<(usize, Application<B<P>>)> {
        self.nodes
            .iter()
            .enumerate()
            .map(|(idx, node)| (idx, node.application.clone()))
            .collect()
    }

    /// The highest height each node delivered, in participant order.
    fn delivered(&self) -> Vec<u64> {
        self.nodes
            .iter()
            .map(|node| highest_delivered(&node.application))
            .collect()
    }

    /// Fails the run when a task of a node ended.
    fn check_tasks(&mut self) {
        for (idx, node) in self.nodes.iter_mut().enumerate() {
            check_live_tasks(idx, &mut node.tasks);
        }
    }

    /// The block-ordering, agreement, finalized-delivery and blocking checks
    /// of a cluster that started from genesis in this process.
    async fn check_from_genesis(&self) {
        let apps = self.apps();
        invariants::check_all_blocks(
            &apps,
            self.genesis,
            Height::zero(),
            &[],
            &|_| false,
            Some(STACK),
        );
        invariants::check_finalized_delivery(&apps, &self.finalized, &self.log, STACK);
        invariants::check_network_blocks(&self.oracle, &self.participants, |_| true).await;
    }

    /// Aborts every node and awaits each one.
    async fn abort(&mut self) {
        for node in &mut self.nodes {
            if let Some(task) = node.task.take() {
                task.abort();
                let _ = task.await;
            }
        }
    }
}

/// Waits until every node of `cluster` delivered `target`, reading them every
/// [`POLL`] and failing the run when a node's task ended, and panics with
/// `what` if they do not by `window` from now.
async fn capture_wait(
    context: &deterministic::Context,
    cluster: &mut Cluster,
    window: Duration,
    what: &str,
    target: u64,
) {
    let deadline = context.current() + window;
    loop {
        cluster.check_tasks();
        if cluster.delivered().iter().all(|height| *height >= target) {
            return;
        }
        assert!(
            context.current() < deadline,
            "capture: {what} by the deadline: {:?}",
            cluster.delivered()
        );
        context.sleep(POLL).await;
    }
}

/// Reads from the marshal of `node` its processed height and the finalization
/// of every height it delivered, each as its round and block, which must be
/// the block delivered there.
async fn observe(
    idx: usize,
    node: &Node,
) -> (Option<Height>, BTreeMap<Height, (Round, Sha256Digest)>) {
    let processed = node
        .mailbox
        .get_processed()
        .await
        .map(|processed| processed.height());
    let mut finalizations = BTreeMap::new();
    let delivered: BTreeMap<Height, Sha256Digest> =
        node.application.delivered().into_iter().collect();
    for (at, digest) in delivered.into_iter().filter(|(at, _)| !at.is_zero()) {
        if let Some(finalization) = node.mailbox.get_finalization(at).await {
            assert!(
                finalization.proposal.payload == digest,
                "capture: node{idx} returned a finalization of {:?} at height {}, where it \
                 delivered {digest:?}",
                finalization.proposal.payload,
                at.get()
            );
            finalizations.insert(at, (finalization.round(), digest));
        }
    }
    (processed, finalizations)
}

/// Runs the capture scenario on the current code and returns its fixture,
/// which names `release` as the release that wrote it.
///
/// # Panics
///
/// Panics if the validators do not deliver [`CAPTURED_HEIGHTS`] in time, on a
/// failed check, or if a knob override is set ([`reject_override`]): the
/// capture applies none.
pub fn capture(release: &str) -> Fixture {
    reject_override("release::capture");
    let committee = Committee::new(
        (0..VALIDATORS as u64)
            .map(|seed| PrivateKey::from_seed(SEED ^ seed))
            .collect(),
    );
    // A disarmed controller over every partition of every node records the
    // partitions they open, so the snapshot holds all of them.
    let prefixes = committee
        .participants
        .iter()
        .enumerate()
        .flat_map(|(idx, validator)| storage_io::standard_prefixes(validator, idx))
        .collect();
    let recorder = Arc::new(StorageFaultController::new_prefixes(prefixes, &[]));
    let _scope = scope(recorder.clone());
    let config = deterministic::Config::new()
        .with_seed(SEED)
        .with_timeout(Some(CAPTURE_TIMEOUT))
        .with_storage_fault_config(FaultConfig::in_call_order());
    let release = release.to_string();
    trace_oracle::start(
        TRACE,
        deterministic::Runner::new(config),
        |context| async move {
            let mut cluster =
                Cluster::start(&context, &committee, None, FinalizedLog::default()).await;
            capture_wait(
                &context,
                &mut cluster,
                CAPTURE_PHASE,
                "every validator delivers the captured heights",
                CAPTURED_HEIGHTS,
            )
            .await;
            cluster.check_from_genesis().await;

            // Nothing finalizes once every link is gone: the deliveries and their
            // acknowledgements drain.
            link_peers(
                &mut cluster.oracle,
                &committee.participants,
                Action::Unlink,
                None,
            )
            .await;
            context.sleep(QUIESCE).await;
            cluster.check_tasks();
            let mut observed = Vec::with_capacity(VALIDATORS);
            for (idx, node) in cluster.nodes.iter().enumerate() {
                observed.push(observe(idx, node).await);
            }
            context.sleep(SETTLE).await;
            cluster.check_tasks();
            let captured: Vec<Captured> = cluster
                .nodes
                .iter()
                .zip(observed)
                .map(|(node, (processed, finalizations))| {
                    let delivered = node.application.delivered();
                    let bracket = RecoveryBracket::new(
                        processed,
                        &delivered,
                        node.application.pending_ack_heights().len(),
                        DEFAULT_MAX_PENDING_ACKS,
                    );
                    Captured {
                        blocks: delivered.into_iter().collect(),
                        finalizations,
                        durable: bracket.min_durable(),
                        acked: bracket.max_acked(),
                    }
                })
                .collect();
            let log = cluster.log.clone();
            cluster.abort().await;

            let blobs = storage_fixture::snapshot(&context, &recorder.opened_partitions())
                .await
                .expect("the partitions are readable");
            let mut facts = BTreeMap::new();
            let mut frontier = 0;
            for (index, node) in captured.iter().enumerate() {
                let content = journal_content(&context, &blobs, &committee.schemes[index], index)
                    .await
                    .unwrap_or_else(|error| panic!("capture: validator {index}: {error}"));
                if let Some(content) = content {
                    let [records, digest] = content_facts(index);
                    facts.insert(records, content.records.to_string());
                    facts.insert(digest, hex(content.digest.as_ref()));
                }
                frontier = frontier.max(node.top().get());
                facts.extend(node.facts(index));
                facts.insert(key_fact(index), hex(&committee.keys[index].encode()));
            }
            facts.insert(FRONTIER.to_string(), frontier.to_string());
            assert!(
                log.holds_nothing_above(Height::new(frontier)),
                "capture: a marshal stored a block or a finalization above the frontier {frontier}"
            );
            let fixture = Fixture::new(&release, SCENARIO, SEED, facts, blobs)
                .expect("the capture is a fixture");
            facts_of(&fixture).unwrap_or_else(|error| panic!("capture: {error}"));
            fixture
        },
    )
}

/// Restores `fixture` into a fresh runtime, checks its journals, restarts its
/// cluster on it and checks the restarted run (see the module
/// documentation).
///
/// # Panics
///
/// Panics with [`INVALID_FIXTURE`], [`JOURNAL_DIVERGED`], [`STATE_DIVERGED`]
/// or [`NO_PROGRESS`] as the module documentation describes, on a violation
/// of a Marshal invariant, or if a knob override is set ([`reject_override`]):
/// the restart applies none.
pub fn restart(fixture: &Fixture) -> Restarted {
    reject_override("release::restart");
    restart_under(fixture, None, None)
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

/// Fails a restart on a fixture it refuses for `reason`.
fn invalid<T>(reason: String) -> T {
    panic!("{INVALID_FIXTURE}: {reason}")
}

/// Checks that each node of `cluster` continues its captured deliveries
/// `captured`, whose blocks agree across nodes as `agreed`: its log of the
/// capture, then its log of the restart, delivers in order from the height
/// its marshal recovered; every block it delivers at a captured height is the
/// captured one; and the lowest block it delivers above genesis names the
/// captured block below it as its parent and embedded consensus parent.
fn check_continued(
    cluster: &Cluster,
    captured: &[Captured],
    agreed: &BTreeMap<Height, Sha256Digest>,
) {
    for (idx, (node, captured)) in cluster.nodes.iter().zip(captured).enumerate() {
        let before = captured.log();
        let mut log = before.clone();
        log.extend(node.application.delivered());
        invariants::check_in_order(
            idx,
            &log,
            Height::zero(),
            &[Restart {
                at: before.len(),
                from: node.dispatch_from,
            }],
            STACK,
        );
        let blocks = node.application.blocks();
        invariants::check_parent_linkage(idx, &blocks, cluster.genesis, node.dispatch_from, STACK);
        for (at, digest) in node.application.delivered() {
            if let Some(expected) = agreed.get(&at) {
                assert!(
                    *expected == digest,
                    "Invariant violation: release_continues: node{idx} delivered {digest:?} at \
                     height {} after the restart, where the capture delivered {expected:?}; \
                     stack={STACK}",
                    at.get()
                );
            }
        }
        let lowest = blocks.iter().find(|(at, _)| !at.is_zero());
        if let Some((at, block)) = lowest
            && let Some(below) = at.previous().and_then(|below| agreed.get(&below))
        {
            assert!(
                block.parent() == *below,
                "Invariant violation: release_continues: node{idx} delivered at height {} a \
                 block whose parent is {:?}, where the capture delivered {below:?} below it; \
                 stack={STACK}",
                at.get(),
                block.parent()
            );
            assert!(
                block.context.parent.1 == *below,
                "Invariant violation: release_continues: node{idx} delivered at height {} a \
                 block whose embedded consensus parent is {:?}, where the capture delivered \
                 {below:?} below it; stack={STACK}",
                at.get(),
                block.context.parent.1
            );
        }
    }
}

/// Checks that each node of `cluster` still returns every block and every
/// finalization it returned before the capture stopped it: each block at its
/// height, hashing to its captured digest, with the block the capture
/// delivered below it (genesis at height 1) as its parent and embedded
/// consensus parent; each finalization of its captured round and block, with
/// a certificate that verifies under the scheme of the validator in
/// `committee`.
async fn check_served(cluster: &Cluster, committee: &Committee, captured: &[Captured]) {
    for (idx, (node, captured)) in cluster.nodes.iter().zip(captured).enumerate() {
        if let Some(digest) = captured.blocks.get(&Height::zero()) {
            assert!(
                *digest == cluster.genesis,
                "{STATE_DIVERGED}: validator {idx} delivered {digest:?} at height 0, where the \
                 genesis block of the restart is {:?}",
                cluster.genesis
            );
        }
        for (at, digest) in captured.blocks.iter().filter(|(at, _)| !at.is_zero()) {
            let below = match at.previous().filter(|below| !below.is_zero()) {
                Some(below) => *captured
                    .blocks
                    .get(&below)
                    .expect("the captured deliveries have no gap"),
                None => cluster.genesis,
            };
            // The block's digest, height and parent as its contents give them,
            // and its embedded consensus parent.
            let served = node.mailbox.get_block(*at).await.map(|block| {
                let block = block.inner_shared();
                (block.link(), block.context.parent.1)
            });
            assert!(
                served == Some((Some((*digest, (*at, below))), below)),
                "{STATE_DIVERGED}: validator {idx} returns at height {} the block {served:?}, \
                 where it delivered {digest:?} over {below:?}",
                at.get()
            );
        }
        for (at, (round, digest)) in &captured.finalizations {
            let served = node
                .mailbox
                .get_finalization(*at)
                .await
                .map(|finalization| {
                    let verified =
                        finalization.verify(&mut test_rng(), &committee.schemes[idx], &Sequential);
                    (
                        finalization.round(),
                        finalization.proposal.payload,
                        verified,
                    )
                });
            assert!(
                served == Some((*round, *digest, true)),
                "{STATE_DIVERGED}: validator {idx} returns the finalization {served:?} at height \
                 {} (round, block, verified), where it returned one of round {round} finalizing \
                 {digest:?}",
                at.get()
            );
        }
    }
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
    let committee = Committee::of(fixture, VALIDATORS).unwrap_or_else(invalid);
    check_partitions(fixture, &committee).unwrap_or_else(invalid);
    let Facts {
        captured,
        agreed,
        frontier,
        contents,
    } = facts_of(fixture).unwrap_or_else(invalid);
    let config = match tape {
        Some(tape) => deterministic::Config::new().with_rng(FuzzRng::new(tape.to_vec())),
        None => deterministic::Config::new().with_seed(fixture.seed),
    }
    .with_timeout(Some(RESTART_TIMEOUT));
    trace_oracle::start(
        TRACE,
        deterministic::Runner::new(config),
        |context| async move {
            storage_fixture::restore(&context, &fixture.blobs)
                .await
                .unwrap_or_else(|error| invalid(error.to_string()));
            for (index, (scheme, recorded)) in committee.schemes.iter().zip(&contents).enumerate() {
                let read = journal_content(&context, &fixture.blobs, scheme, index)
                    .await
                    .unwrap_or_else(|error| {
                        panic!("{JOURNAL_DIVERGED}: validator {index}: {error}")
                    });
                assert!(
                    read == *recorded,
                    "{JOURNAL_DIVERGED}: validator {index}: the fixture records {recorded:?}, the \
                 journal replays {read:?}"
                );
            }

            let mut cluster = Cluster::start(
                &context,
                &committee,
                network.as_ref(),
                FinalizedLog::default(),
            )
            .await;
            for (idx, (node, captured)) in cluster.nodes.iter().zip(&captured).enumerate() {
                captured.bracket().check(idx, node.dispatch_from, STACK);
            }
            if let Some(faults) = network {
                let gst = context.current() + Duration::from_millis(faults.gst_ms);
                while context.current() < gst {
                    cluster.check_tasks();
                    context
                        .sleep(POLL.min(gst.duration_since(context.current()).unwrap_or_default()))
                        .await;
                }
                apply_partition(&cluster.oracle, &cluster.participants, None, &LINK).await;
            }
            let nodes: Vec<usize> = (0..VALIDATORS).collect();
            let baselines = cluster.delivered();
            let target = baselines
                .iter()
                .copied()
                .fold(frontier, u64::max)
                .saturating_add(FRESH_HEIGHTS)
                .min(MAX_REQUIRED);
            let watched = progress::watch(&nodes, &baselines, TargetPolicy::Fixed(target));
            let phase = Phase {
                failure: NO_PROGRESS,
                name: "fresh-heights",
                since: context.current(),
                window: RESTART_WINDOW,
                mode: HealMode::Progress,
            };
            let waiting = async {
                loop {
                    cluster.check_tasks();
                    if cluster.delivered().iter().all(|height| *height >= target) {
                        return true;
                    }
                    context.sleep(POLL).await;
                }
            };
            let reached = progress::race(&context, &phase, waiting).await;
            cluster.check_tasks();

            check_served(&cluster, &committee, &captured).await;
            check_continued(&cluster, &captured, &agreed);
            let apps = cluster.apps();
            invariants::agreement(&apps, STACK);
            invariants::check_finalized_delivery(&apps, &cluster.finalized, &cluster.log, STACK);
            reach::record(reach::labels::oracle::SAFETY_MEASURED);
            invariants::check_network_blocks(&cluster.oracle, &cluster.participants, |_| true)
                .await;
            let restarted = Restarted {
                frontier,
                recovered: cluster
                    .nodes
                    .iter()
                    .map(|node| node.dispatch_from.get())
                    .collect(),
                delivered: cluster.delivered(),
                auditor: context.auditor().state(),
            };
            cluster.abort().await;

            progress::conclude(
                &phase,
                &watched,
                reached,
                |node| restarted.delivered[node],
                |_| Some(format!(" frontier={frontier} network={network:?}")),
            );
            reach::record(reach::labels::oracle::LIVENESS_CHECKED);
            restarted
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_cryptography::{Hasher as _, Sha256};

    /// The digests of a chain of `len` blocks from genesis.
    fn chain(len: u64) -> Vec<Sha256Digest> {
        (0..len)
            .map(|at| Sha256::hash(&[&at.to_be_bytes()]))
            .collect()
    }

    /// A validator that delivered `chain` and acknowledged and made durable
    /// all of it, with a finalization of view `h` at every height `h` above
    /// genesis.
    fn delivered(chain: &[Sha256Digest]) -> Captured {
        let top = Height::new(chain.len() as u64 - 1);
        Captured {
            blocks: chain
                .iter()
                .enumerate()
                .map(|(at, digest)| (Height::new(at as u64), *digest))
                .collect(),
            finalizations: chain
                .iter()
                .enumerate()
                .skip(1)
                .map(|(at, digest)| {
                    let round = Round::new(Epoch::zero(), View::new(at as u64));
                    (Height::new(at as u64), (round, *digest))
                })
                .collect(),
            durable: Some(top),
            acked: Some(top),
        }
    }

    /// The facts of four validators that delivered `chain`.
    fn facts(chain: &[Sha256Digest]) -> BTreeMap<String, String> {
        let committee = Committee::new((0..VALIDATORS as u64).map(PrivateKey::from_seed).collect());
        let mut facts = BTreeMap::new();
        for (index, key) in committee.keys.iter().enumerate() {
            facts.extend(delivered(chain).facts(index));
            facts.insert(key_fact(index), hex(&key.encode()));
            let [records, digest] = content_facts(index);
            facts.insert(records, "1".to_string());
            facts.insert(digest, hex(chain[0].as_ref()));
        }
        facts.insert(FRONTIER.to_string(), (chain.len() - 1).to_string());
        facts
    }

    fn fixture(facts: BTreeMap<String, String>) -> Fixture {
        let blobs = vec![StoredBlob {
            partition: storage_io::standard_journal(0),
            name: vec![0],
            version: 0,
            bytes: vec![1],
        }];
        Fixture::new("v1", SCENARIO, SEED, facts, blobs).expect("a fixture")
    }

    #[test]
    fn the_facts_of_a_capture_read_back() {
        let chain = chain(7);
        let read = facts_of(&fixture(facts(&chain))).expect("the facts read back");
        assert_eq!(read.captured, vec![delivered(&chain); VALIDATORS]);
        assert_eq!(read.frontier, 6);
        assert_eq!(read.agreed, delivered(&chain).blocks);
        assert!(
            read.contents
                .iter()
                .all(|content| content.is_some_and(|content| content.records == 1))
        );
    }

    #[test]
    fn facts_out_of_their_bounds_are_refused() {
        let chain = chain(7);
        let refused = |change: &dyn Fn(&mut BTreeMap<String, String>)| {
            let mut facts = facts(&chain);
            change(&mut facts);
            assert!(facts_of(&fixture(facts)).is_err(), "the facts are refused");
        };
        // A fact no capture writes.
        refused(&|facts| {
            facts.insert("validator.0.other".to_string(), "1".to_string());
        });
        // A non-canonical decimal.
        refused(&|facts| {
            facts.insert(FRONTIER.to_string(), "06".to_string());
        });
        // A validator outside the committee.
        refused(&|facts| {
            facts.insert("validator.4.durable".to_string(), "none".to_string());
        });
        // A height above the epoch boundary.
        refused(&|facts| {
            facts.insert(
                "validator.0.acked".to_string(),
                (MAX_REQUIRED + 1).to_string(),
            );
        });
        // A gap in the deliveries.
        refused(&|facts| {
            facts.remove("validator.0.block.3");
        });
        // Two validators that disagree on a height.
        refused(&|facts| {
            facts.insert("validator.1.block.0".to_string(), hex(chain[1].as_ref()));
        });
        // A finalization of a block not delivered at its height.
        refused(&|facts| {
            let value = format!("0 2 {}", hex(chain[1].as_ref()));
            facts.insert("validator.0.finalization.2".to_string(), value);
        });
        // A durable height above the acknowledged one.
        refused(&|facts| {
            facts.insert("validator.0.acked".to_string(), "5".to_string());
        });
        // A validator with no finalization.
        refused(&|facts| {
            facts.retain(|key, _| !key.starts_with("validator.0.finalization."));
        });
        // Deliveries that did not drain: a durable height below the highest
        // delivery.
        refused(&|facts| {
            facts.insert("validator.0.durable".to_string(), "5".to_string());
        });
        // An acknowledged height below the highest delivery.
        refused(&|facts| {
            facts.insert("validator.0.durable".to_string(), "5".to_string());
            facts.insert("validator.0.acked".to_string(), "5".to_string());
        });
        // A validator that delivered, and made durable and acknowledged, up to a
        // height below the frontier.
        refused(&|facts| {
            facts.retain(|key, _| {
                !key.starts_with("validator.3.block.")
                    && !key.starts_with("validator.3.finalization.")
            });
            facts.extend(delivered(&chain[..6]).facts(3));
        });
        // A frontier with no room for the fresh heights.
        let long = super::tests::chain(MAX_REQUIRED + 1 - FRESH_HEIGHTS + 1);
        assert!(
            facts_of(&fixture(facts(&long))).is_err(),
            "the frontier is refused"
        );
        // A missing journal content fact.
        refused(&|facts| {
            facts.remove(&content_facts(2)[0]);
        });
    }

    #[test]
    fn only_the_partitions_of_the_committee_are_accepted() {
        let committee = Committee::new((0..VALIDATORS as u64).map(PrivateKey::from_seed).collect());
        let blob = |partition: String| StoredBlob {
            partition,
            name: vec![0],
            version: 0,
            bytes: vec![1],
        };
        let mut blobs: Vec<StoredBlob> = (0..VALIDATORS)
            .map(|index| blob(storage_io::standard_journal(index)))
            .collect();
        blobs.push(blob(format!(
            "{}-application-metadata",
            storage_io::marshal_prefix(&committee.participants[1])
        )));
        let held = |blobs: &[StoredBlob]| {
            let mut blobs = blobs.to_vec();
            blobs.sort_by(|a, b| a.partition.cmp(&b.partition));
            Fixture::new("v1", SCENARIO, SEED, BTreeMap::new(), blobs).expect("a fixture")
        };
        check_partitions(&held(&blobs), &committee).expect("the partitions are the committee's");

        let mut foreign = blobs.clone();
        foreign.push(blob("validator-other-application-metadata".to_string()));
        assert!(check_partitions(&held(&foreign), &committee).is_err());
        let mut extended = blobs.clone();
        extended.push(blob(format!(
            "{}x-application-metadata",
            storage_io::marshal_prefix(&committee.participants[1])
        )));
        assert!(check_partitions(&held(&extended), &committee).is_err());
        let journalless = &blobs[1..];
        assert!(check_partitions(&held(journalless), &committee).is_err());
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

    /// A capture repeats, and its fixture passes the checks of a restart's
    /// facts.
    #[test]
    fn a_capture_repeats() {
        assert!(capture("v1") == capture("v1"), "two captures differ");
    }

    /// The empty input and a few small inputs run without a panic.
    #[test]
    fn small_inputs_restart() {
        for data in [&[][..], &[0, 7], &[1, 0, 0, 0], &[2, 9, 1, 5, 200, 3, 3]] {
            fuzz(reach::decode_input::<FuzzInput>(data).expect("every small input decodes"));
        }
    }
}
