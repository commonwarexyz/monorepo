//! The interface of the tests: the planted faults and the record of a run
//! (see `specs/design/interface.md`).

use super::table::EngineKnobs;
use commonware_consensus_fuzz_core::{
    simplex::Simplex, simplex_audit::ActivityRecorder, types::ReplicaState,
};
use commonware_cryptography::{Hasher as _, Sha256, sha256::Digest as Sha256Digest};
use commonware_runtime::deterministic;
use std::{cell::RefCell, fmt, time::Duration};

/// The recorder of an honest engine of a run.
pub type Recorder<P> = ActivityRecorder<
    deterministic::Context,
    <P as Simplex>::Scheme,
    <P as Simplex>::Elector,
    Sha256Digest,
>;

/// A function that changes the recorders of the honest engines (see
/// [`Plant::EditRecords`]).
pub type EditRecords<P> = Box<dyn FnOnce(&mut [Recorder<P>], &[<P as Simplex>::Scheme])>;

/// A function that changes the states the safety checks compare (see
/// [`Plant::EditStates`]).
pub type EditStates = Box<dyn FnOnce(&mut Vec<ReplicaState>)>;

/// A planted fault: one error on the fuzz side of a run. None changes the code
/// under test. An `usize` names an honest engine by its participant index (the
/// faulty participants come first, so honest indices start at the number of
/// faults). A plant that names no honest engine of the run does nothing.
pub enum Plant<P: Simplex> {
    /// Every honest engine is built with a replay buffer of twice the old target's
    /// size: a value that is not a knob.
    ExtraValue,
    /// Honest engine `i` is built with every default; the plan and the checks stay.
    EngineDefaults(usize),
    /// Honest engine `i` is built with one more view ahead than the scenario gives.
    EngineLookahead(usize),
    /// The safety check on kept views uses the default view retention, whatever the
    /// plan holds.
    DefaultRetention,
    /// The safety checks that need the leader of a view get the elector with the
    /// default leader order, whatever the plan holds.
    DefaultOrder,
    /// Every link of the network is removed before the engines start.
    Isolate,
    /// When the run ends, before the first safety check, the run panics with `no
    /// progress` when an honest engine finalized no block.
    ProgressCheck,
    /// Runs when the run has ended, before the first safety check, with the
    /// recorder of each honest engine (in build order) and the signing scheme of
    /// each honest engine (in the same order). It may report votes and
    /// certificates to the recorders.
    EditRecords(EditRecords<P>),
    /// Runs before the safety checks that compare the honest engines, with the
    /// state of each honest engine (in build order) as those checks read it. It may
    /// change them.
    EditStates(EditStates),
    /// In the vote history that the state-bounds checks read, honest engine `i` has
    /// one more peer vote: a nullify far beyond the views that it may admit.
    FarVote(usize),
    /// In the vote history that the state-bounds checks read, honest engine `i` has
    /// every peer vote a second time.
    DuplicateVotes(usize),
}

impl<P: Simplex> fmt::Debug for Plant<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ExtraValue => f.write_str("ExtraValue"),
            Self::EngineDefaults(i) => write!(f, "EngineDefaults({i})"),
            Self::EngineLookahead(i) => write!(f, "EngineLookahead({i})"),
            Self::DefaultRetention => f.write_str("DefaultRetention"),
            Self::DefaultOrder => f.write_str("DefaultOrder"),
            Self::Isolate => f.write_str("Isolate"),
            Self::ProgressCheck => f.write_str("ProgressCheck"),
            Self::EditRecords(_) => f.write_str("EditRecords(..)"),
            Self::EditStates(_) => f.write_str("EditStates(..)"),
            Self::FarVote(i) => write!(f, "FarVote({i})"),
            Self::DuplicateVotes(i) => write!(f, "DuplicateVotes({i})"),
        }
    }
}

/// Every value an honest engine was built with, read back from what was handed to
/// the engine. The storage partition, the blocker, the application and the reporter
/// are not values and are left out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EngineValues {
    /// The values that come from a plan.
    pub knobs: EngineKnobs,
    /// The term length of the elector.
    pub term_length: u64,
    /// The number of views ahead that the engine may vote (the elector's lookahead).
    pub lookahead: u64,
    /// The leader of each of the first terms, one term per participant, as the
    /// elector that the engine got elects them: participant indices.
    pub leaders: Vec<u32>,
    /// The mailbox size.
    pub mailbox_size: usize,
    /// The forwarding policy: `disabled`, `silent_voters` or `silent_leader`.
    pub forwarding: &'static str,
    /// The replay buffer in bytes.
    pub replay_buffer: usize,
    /// The write buffer in bytes.
    pub write_buffer: usize,
    /// The page size of the page cache.
    pub page_size: u16,
    /// The number of pages of the page cache.
    pub page_cache_size: usize,
    /// The epoch.
    pub epoch: u64,
    /// The number of participants.
    pub participants: usize,
    /// The floor: `genesis`.
    pub floor: &'static str,
    /// The parallel strategy: `sequential`.
    pub strategy: &'static str,
    /// The certify choice of the engine's application.
    pub certify: String,
    /// The handoff decision of the engine's application.
    pub handoff: String,
    /// The reporter wiring of the engine.
    pub reporting: String,
}

impl EngineValues {
    /// The names of the values that differ between `self` and `other`, in field
    /// order. The values of [`EngineKnobs`] are named by their own field names.
    pub fn diff(&self, other: &Self) -> Vec<&'static str> {
        let (a, b) = (&self.knobs, &other.knobs);
        let pairs = [
            ("leader_timeout", a.leader_timeout != b.leader_timeout),
            (
                "certification_timeout",
                a.certification_timeout != b.certification_timeout,
            ),
            ("timeout_retry", a.timeout_retry != b.timeout_retry),
            ("skip", a.skip != b.skip),
            ("fetch_timeout", a.fetch_timeout != b.fetch_timeout),
            (
                "fetch_retry_delay",
                a.fetch_retry_delay != b.fetch_retry_delay,
            ),
            ("view_retention", a.view_retention != b.view_retention),
            (
                "track_historical_votes",
                a.track_historical_votes != b.track_historical_votes,
            ),
            ("leader_order", a.leader_order != b.leader_order),
            ("term_length", self.term_length != other.term_length),
            ("lookahead", self.lookahead != other.lookahead),
            ("leaders", self.leaders != other.leaders),
            ("mailbox_size", self.mailbox_size != other.mailbox_size),
            ("forwarding", self.forwarding != other.forwarding),
            ("replay_buffer", self.replay_buffer != other.replay_buffer),
            ("write_buffer", self.write_buffer != other.write_buffer),
            ("page_size", self.page_size != other.page_size),
            (
                "page_cache_size",
                self.page_cache_size != other.page_cache_size,
            ),
            ("epoch", self.epoch != other.epoch),
            ("participants", self.participants != other.participants),
            ("floor", self.floor != other.floor),
            ("strategy", self.strategy != other.strategy),
            ("certify", self.certify != other.certify),
            ("handoff", self.handoff != other.handoff),
            ("reporting", self.reporting != other.reporting),
        ];
        pairs
            .into_iter()
            .filter_map(|(name, differs)| differs.then_some(name))
            .collect()
    }
}

/// One honest engine as it was built.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EngineRecord {
    /// The participant index of the engine.
    pub index: usize,
    /// The values the engine got.
    pub values: EngineValues,
}

/// What the check on kept views used for one honest engine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetentionRecord {
    /// The view retention that the check used.
    pub view_retention: u64,
    /// The most rounds the check allowed; `None` when the configuration is outside
    /// the fault model and the check on kept views did not run.
    pub limit: Option<u64>,
}

/// The record of a run, filled up to the point that the run reached. Per-engine
/// lists hold the honest engines in build order (ascending participant index).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Observation {
    /// Every honest engine that was built.
    pub engines: Vec<EngineRecord>,
    /// The simulated time between the start of the engines and the start of the
    /// checks; `None` when the run did not reach the checks.
    pub ended_at: Option<Duration>,
    /// For each honest engine: the number of views with a finalized block when the
    /// checks start.
    pub finalized: Vec<usize>,
    /// For each honest engine: the number of views with a nullification when the
    /// checks start.
    pub nullified: Vec<usize>,
    /// For each honest engine that the check on kept views measured.
    pub retention: Vec<RetentionRecord>,
    /// The leader of each of the first terms, one term per participant, as the
    /// elector of the safety checks elects them; `None` when the run did not reach
    /// the checks.
    pub leaders: Option<Vec<u32>>,
    /// The names of the check calls that returned, in the order the run makes
    /// them. A test sees from it in which call a run failed.
    pub checks_returned: Vec<&'static str>,
    /// The auditor state of the runtime when the checks start; `None` when the run
    /// did not reach them.
    pub auditor: Option<String>,
    /// The messages of the run; `None` when the run recorded none.
    pub transcript: Option<Transcript>,
}

/// The check calls of a run, in the order the run makes them.
pub(crate) const CHECKS: [&str; 5] = [
    "check_no_invalid_certificates",
    "check_no_invalid_reports_if_no_faults",
    "check_recorded_vote_invariants",
    "check",
    "check_state_bounds",
];

thread_local! {
    static LAST: RefCell<Option<Observation>> = const { RefCell::new(None) };
}

/// The record of the last run on this thread, filled up to the point that the run
/// reached, also after a panic. `None` before the first run, and in a fuzzing build
/// (`cfg(fuzzing)`) after a run of [`fuzz`](super::fuzz) that returned.
pub fn last_observation() -> Option<Observation> {
    LAST.with(|last| last.borrow().clone())
}

/// Starts the record of a new run.
pub(crate) fn begin() {
    LAST.with(|last| *last.borrow_mut() = Some(Observation::default()));
}

/// Frees the record of the last run.
#[cfg(fuzzing)]
pub(crate) fn clear() {
    LAST.with(|last| *last.borrow_mut() = None);
}

/// Changes the record of the current run.
pub(crate) fn note(change: impl FnOnce(&mut Observation)) {
    LAST.with(|last| {
        if let Some(observation) = last.borrow_mut().as_mut() {
            change(observation);
        }
    });
}

/// Whether a message was sent or received.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Direction {
    /// The honest engine sent the message.
    Send,
    /// The honest engine received the message.
    Receive,
}

/// The network channel of a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Channel {
    /// The channel of votes.
    Vote,
    /// The channel of certificates.
    Certificate,
    /// The channel of the resolver, which fetches missing certificates.
    Resolver,
}

/// One message that an honest engine sent or received.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct TranscriptEntry {
    /// Whether the honest engine sent or received the message.
    pub direction: Direction,
    /// The participant index of the honest engine.
    pub engine: u32,
    /// The channel of the message.
    pub channel: Channel,
    /// For a sent message, the participant index of each recipient that the network
    /// accepted it for; for a received message, the sender's.
    pub peers: Vec<u32>,
    /// The message, byte for byte.
    pub payload: Vec<u8>,
}

/// The messages of a run: their number and one SHA-256 digest over them, in the
/// order the runtime made the calls.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Transcript {
    /// The number of entries.
    pub entries: u64,
    /// The SHA-256 digest over the entries, in order. Every field of an entry is
    /// hashed, with a length before each variable-length field.
    pub digest: Sha256Digest,
}

impl Transcript {
    /// The transcript of `entries`. Pure.
    pub fn of(entries: &[TranscriptEntry]) -> Self {
        let mut builder = TranscriptBuilder::default();
        for entry in entries {
            builder.push(
                entry.direction,
                entry.engine,
                entry.channel,
                &entry.peers,
                [&entry.payload[..]],
            );
        }
        builder.finish()
    }
}

/// The running digest of a transcript.
#[derive(Default)]
pub(crate) struct TranscriptBuilder {
    entries: u64,
    hasher: Sha256,
}

impl TranscriptBuilder {
    /// Adds one entry, its payload given as chunks.
    pub(crate) fn push<'a>(
        &mut self,
        direction: Direction,
        engine: u32,
        channel: Channel,
        peers: &[u32],
        payload: impl IntoIterator<Item = &'a [u8]> + Clone,
    ) {
        self.entries += 1;
        let direction = match direction {
            Direction::Send => 0u8,
            Direction::Receive => 1,
        };
        let channel = match channel {
            Channel::Vote => 0u8,
            Channel::Certificate => 1,
            Channel::Resolver => 2,
        };
        self.hasher.update(&[direction, channel]);
        self.hasher.update(&engine.to_be_bytes());
        self.hasher.update(&(peers.len() as u64).to_be_bytes());
        for peer in peers {
            self.hasher.update(&peer.to_be_bytes());
        }
        let len: usize = payload.clone().into_iter().map(<[u8]>::len).sum();
        self.hasher.update(&(len as u64).to_be_bytes());
        for chunk in payload {
            self.hasher.update(chunk);
        }
    }

    /// The transcript of the entries pushed so far.
    pub(crate) fn finish(self) -> Transcript {
        Transcript {
            entries: self.entries,
            digest: self.hasher.finalize().1,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(payload: &[u8]) -> TranscriptEntry {
        TranscriptEntry {
            direction: Direction::Send,
            engine: 1,
            channel: Channel::Vote,
            peers: vec![2, 3],
            payload: payload.to_vec(),
        }
    }

    #[test]
    fn transcript_of_is_pure_and_sees_every_field() {
        let a = Transcript::of(&[entry(b"a"), entry(b"b")]);
        assert_eq!(a, Transcript::of(&[entry(b"a"), entry(b"b")]));
        assert_eq!(a.entries, 2);
        assert_ne!(a, Transcript::of(&[entry(b"b"), entry(b"a")]));
        let mut other = entry(b"a");
        other.direction = Direction::Receive;
        assert_ne!(
            Transcript::of(&[entry(b"a")]),
            Transcript::of(&[other.clone()])
        );
        other = entry(b"a");
        other.peers = vec![2];
        assert_ne!(Transcript::of(&[entry(b"a")]), Transcript::of(&[other]));
    }

    #[test]
    fn chunked_payload_hashes_as_one() {
        let mut builder = TranscriptBuilder::default();
        builder.push(
            Direction::Send,
            1,
            Channel::Vote,
            &[2, 3],
            [&b"a"[..], &b"b"[..]],
        );
        assert_eq!(builder.finish(), Transcript::of(&[entry(b"ab")]));
    }
}
