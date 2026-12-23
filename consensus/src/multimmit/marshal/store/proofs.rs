//! Proofs: the L-QCs, tip-history records and cut entries marshal orders its output from.
//!
//! One [`Log`] holds three immutable, content-addressed parts:
//!
//! - an L-QC, keyed by its [`CertificateId`] and linked to its leader's history commitment.
//! - a tip-history record, keyed by its commitment and linked to its parent commitment.
//! - a cut entry, keyed by the L-QC whose cut it closes, with the exact boundary blocks.
//!
//! Every row carries its key and link, so the [`Index`] is rebuilt at open from rows alone.
//! Records connect to the base (the genesis history, or the record of the floor marshal last
//! installed or pruned to) through parent links, and every connected record gets a local
//! ordinal, one above its parent's. Ordinals start at zero for the base at open and never
//! change while the store is open. A rebase keeps them, and a base that is not connected starts
//! a fresh range above every ordinal used so far. They are never persisted or sent to peers.
//!
//! Every part on the finalized history is quorum-authenticated before it is stored, so two
//! connected records at one ordinal mean the history forked, and a [`Fork`] is fatal.

use super::{
    Buffers, Error,
    log::{self, Durability, Log, OpenJob, ReadJob, Reader},
};
use crate::{
    Viewable as _,
    multimmit::{
        scheme::Scheme,
        types::{Artifact, BlockRef, CertificateId, CodecConfig, Lqc, LqcProof, TipRecord},
    },
    types::View,
};
use bytes::BufMut;
use commonware_codec::{
    Buf, EncodeSize, Error as CodecError, FixedSize, RangeCfg, Read, ReadExt as _, Write,
};
use commonware_cryptography::Digest;
use commonware_storage::{Context, journal::segmented::oversized::Record};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque},
    num::NonZeroU64,
    sync::Arc,
};

/// The kind of a stored part.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum Kind {
    Lqc = 0,
    Record = 1,
    Cut = 2,
}

impl Kind {
    const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Lqc),
            1 => Some(Self::Record),
            2 => Some(Self::Cut),
            _ => None,
        }
    }
}

/// An index row: a part's kind, key, link and number, and its location.
///
/// - L-QC: key = certificate identifier, link = leader history, number = view.
/// - Record: key = commitment, link = parent commitment, number = the newest view known to commit
///   to it, or zero when a peer or the epoch's genesis supplied it.
/// - Cut entry: key = the L-QC's identifier, link = the L-QC's leader history, number = the
///   output index the cut closes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Row<D: Digest> {
    kind: Kind,
    key: D,
    link: D,
    number: u64,
    offset: u64,
    size: u32,
}

impl<D: Digest> Row<D> {
    const fn new(kind: Kind, key: D, link: D, number: u64) -> Self {
        Self {
            kind,
            key,
            link,
            number,
            offset: 0,
            size: 0,
        }
    }
}

impl<D: Digest> Write for Row<D> {
    fn write(&self, buf: &mut impl BufMut) {
        (self.kind as u8).write(buf);
        self.key.write(buf);
        self.link.write(buf);
        self.number.write(buf);
        self.offset.write(buf);
        self.size.write(buf);
    }
}

impl<D: Digest> FixedSize for Row<D> {
    const SIZE: usize = u8::SIZE + 2 * D::SIZE + u64::SIZE + u64::SIZE + u32::SIZE;
}

impl<D: Digest> Read for Row<D> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let kind = u8::read(buf)?;
        let kind = Kind::from_u8(kind).ok_or(CodecError::InvalidEnum(kind))?;
        Ok(Self {
            kind,
            key: D::read(buf)?,
            link: D::read(buf)?,
            number: u64::read(buf)?,
            offset: u64::read(buf)?,
            size: u32::read(buf)?,
        })
    }
}

impl<D: Digest> Record for Row<D> {
    fn value_location(&self) -> (u64, u32) {
        (self.offset, self.size)
    }

    fn with_location(mut self, offset: u64, size: u32) -> Self {
        self.offset = offset;
        self.size = size;
        self
    }
}

/// The exact boundary of an L-QC's cut: the last emitted block of every chain once the order
/// the L-QC proves (its leader's history, then its final sweep) is emitted.
///
/// The rest of the cut follows from the L-QC: its history is the leader's history commitment,
/// its tips are that record's tips, and its index is the sum of the boundary heights.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CutEntry<D: Digest> {
    /// The L-QC whose cut this closes.
    pub(crate) lqc: CertificateId<D>,
    /// The last emitted block of every chain, in chain order.
    pub(crate) boundary: Vec<BlockRef<D>>,
}

impl<D: Digest> CutEntry<D> {
    /// Returns the output index of the cut.
    pub(crate) fn index(&self) -> u64 {
        self.boundary.iter().map(|block| block.height().get()).sum()
    }
}

impl<D: Digest> Write for CutEntry<D> {
    fn write(&self, buf: &mut impl BufMut) {
        self.lqc.write(buf);
        self.boundary.write(buf);
    }
}

impl<D: Digest> EncodeSize for CutEntry<D> {
    fn encode_size(&self) -> usize {
        self.lqc.encode_size() + self.boundary.encode_size()
    }
}

impl<D: Digest> Read for CutEntry<D> {
    /// The number of chains.
    type Cfg = usize;

    fn read_cfg(buf: &mut impl Buf, chains: &usize) -> Result<Self, CodecError> {
        Ok(Self {
            lqc: CertificateId::read(buf)?,
            boundary: Vec::<BlockRef<D>>::read_cfg(buf, &(RangeCfg::exact(*chains), ()))?,
        })
    }
}

/// A stored part.
///
/// An L-QC is held as the artifact consensus shares, so storing it copies nothing. Only
/// [`Part::lqc`] constructs one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Part<S: Scheme, D: Digest> {
    Lqc(Arc<Artifact<S, D>>),
    Record(Arc<TipRecord<D>>),
    Cut(Arc<CutEntry<D>>),
}

impl<S: Scheme, D: Digest> Part<S, D> {
    /// Returns the part holding the L-QC of `proof`.
    pub(crate) fn lqc(proof: &LqcProof<S, D>) -> Self {
        Self::Lqc(Arc::clone(proof.artifact()))
    }

    /// Returns the L-QC this part holds, as a proof identified by `id`.
    pub(crate) fn into_proof(self, id: CertificateId<D>) -> Option<LqcProof<S, D>> {
        match self {
            Self::Lqc(artifact) => LqcProof::new(id, artifact),
            Self::Record(_) | Self::Cut(_) => None,
        }
    }
}

/// Returns the L-QC an L-QC part's artifact holds.
fn inner<S: Scheme, D: Digest>(artifact: &Artifact<S, D>) -> &Lqc<S, D> {
    let Artifact::Lqc(lqc) = artifact else {
        unreachable!("an L-QC part must hold an L-QC");
    };
    lqc
}

impl<S: Scheme, D: Digest> Write for Part<S, D> {
    fn write(&self, buf: &mut impl BufMut) {
        match self {
            Self::Lqc(artifact) => {
                (Kind::Lqc as u8).write(buf);
                inner(artifact).write(buf);
            }
            Self::Record(record) => {
                (Kind::Record as u8).write(buf);
                record.write(buf);
            }
            Self::Cut(cut) => {
                (Kind::Cut as u8).write(buf);
                cut.write(buf);
            }
        }
    }
}

impl<S: Scheme, D: Digest> EncodeSize for Part<S, D> {
    fn encode_size(&self) -> usize {
        1 + match self {
            Self::Lqc(artifact) => inner(artifact).encode_size(),
            Self::Record(record) => record.encode_size(),
            Self::Cut(cut) => cut.encode_size(),
        }
    }
}

impl<S: Scheme, D: Digest> Read for Part<S, D> {
    type Cfg = CodecConfig;

    fn read_cfg(buf: &mut impl Buf, config: &CodecConfig) -> Result<Self, CodecError> {
        let kind = u8::read(buf)?;
        match Kind::from_u8(kind).ok_or(CodecError::InvalidEnum(kind))? {
            Kind::Lqc => Ok(Self::Lqc(Arc::new(Artifact::Lqc(Lqc::read_cfg(
                buf, config,
            )?)))),
            Kind::Record => Ok(Self::Record(Arc::new(TipRecord::read_cfg(buf, config)?))),
            Kind::Cut => Ok(Self::Cut(Arc::new(CutEntry::read_cfg(
                buf,
                &config.chains(),
            )?))),
        }
    }
}

/// A stored part's log position and frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Stored {
    /// The log position.
    pub(crate) position: u64,
    /// The frame location in its segment.
    pub(crate) location: (u64, u32),
}

/// A stored record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RecordEntry<D: Digest> {
    /// The parent commitment.
    pub(crate) parent: D,
    /// The newest view known to commit to it, or zero.
    pub(crate) view: View,
    /// Where it is stored.
    pub(crate) stored: Stored,
}

/// A stored L-QC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LqcEntry<D: Digest> {
    /// The leader's history commitment.
    pub(crate) history: D,
    /// The leader's view.
    pub(crate) view: View,
    /// Where it is stored.
    pub(crate) stored: Stored,
}

/// A stored cut entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CutRow<D: Digest> {
    /// The L-QC whose cut the entry closes.
    pub(crate) lqc: CertificateId<D>,
    /// The leader history of that L-QC.
    pub(crate) history: D,
    /// Where it is stored.
    pub(crate) stored: Stored,
}

/// L-QCs prove two different records that extend one, so the finalized history forked.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("finalized history forked")]
pub(crate) struct Fork;

/// The index of durable parts.
///
/// A record is content-addressed but proves nothing: consensus also reports records of leaders
/// that never became final. An L-QC proves its leader's history record and every ancestor of it.
/// A record is connected once it is proven and its proven ancestors reach the base, so an
/// unproven record is stored but never joins the chain.
pub(crate) struct Index<D: Digest> {
    /// The record (or genesis history) every connected record descends from.
    base: D,
    /// The base's ordinal.
    first: u64,
    /// The view of the floor's L-QC, if any.
    floor: Option<View>,
    /// Stored records by commitment.
    records: HashMap<D, RecordEntry<D>>,
    /// The proven child of a commitment, where one is known. Its record is stored.
    successors: HashMap<D, D>,
    /// Connected records in ordinal order: `chain[k]` has ordinal `first + k + 1`.
    chain: Vec<D>,
    /// Ordinals of the base and every connected record.
    ordinals: HashMap<D, u64>,
    /// Stored L-QCs.
    lqcs: HashMap<CertificateId<D>, LqcEntry<D>>,
    /// Stored L-QCs by leader history.
    by_history: HashMap<D, Vec<CertificateId<D>>>,
    /// Stored L-QCs whose leader history is connected, by that history's ordinal.
    by_ordinal: BTreeMap<u64, Vec<CertificateId<D>>>,
    /// Stored L-QCs newer than the floor whose leader history is not connected, by view.
    unconnected: BTreeSet<(View, CertificateId<D>)>,
    /// Stored cut entries by output index.
    cuts: BTreeMap<u64, Vec<CutRow<D>>>,
    /// Output indices of stored cut entries by L-QC.
    cut_of: HashMap<CertificateId<D>, u64>,
}

impl<D: Digest> Index<D> {
    /// Creates an empty index counting ordinals from `base`.
    pub(crate) fn new(base: D) -> Self {
        Self {
            base,
            first: 0,
            floor: None,
            records: HashMap::new(),
            successors: HashMap::new(),
            chain: Vec::new(),
            ordinals: HashMap::from([(base, 0)]),
            lqcs: HashMap::new(),
            by_history: HashMap::new(),
            by_ordinal: BTreeMap::new(),
            unconnected: BTreeSet::new(),
            cuts: BTreeMap::new(),
            cut_of: HashMap::new(),
        }
    }

    /// Returns the base commitment.
    #[cfg(test)]
    pub(crate) const fn base(&self) -> D {
        self.base
    }

    /// Returns the base's ordinal.
    #[cfg(test)]
    pub(crate) const fn first(&self) -> u64 {
        self.first
    }

    /// Returns the ordinal of a connected commitment (the base included).
    pub(crate) fn ordinal(&self, commitment: &D) -> Option<u64> {
        self.ordinals.get(commitment).copied()
    }

    /// Returns the connected commitment at `ordinal`.
    pub(crate) fn at(&self, ordinal: u64) -> Option<D> {
        match ordinal.checked_sub(self.first)? {
            0 => Some(self.base),
            offset => self.chain.get(offset as usize - 1).copied(),
        }
    }

    /// Returns the newest connected ordinal.
    pub(crate) const fn tip(&self) -> u64 {
        self.first + self.chain.len() as u64
    }

    /// Returns the stored record with `commitment`.
    pub(crate) fn record(&self, commitment: &D) -> Option<&RecordEntry<D>> {
        self.records.get(commitment)
    }

    /// Returns the stored L-QC with `id`.
    pub(crate) fn lqc(&self, id: &CertificateId<D>) -> Option<&LqcEntry<D>> {
        self.lqcs.get(id)
    }

    /// Returns the stored L-QCs whose leader history is `history`.
    #[cfg(test)]
    pub(crate) fn lqcs_of(&self, history: &D) -> &[CertificateId<D>] {
        self.by_history.get(history).map_or(&[], Vec::as_slice)
    }

    /// Returns the highest ordinal whose history a stored L-QC has as its leader's, and those
    /// L-QCs.
    pub(crate) fn newest_connected(&self) -> Option<(u64, &[CertificateId<D>])> {
        self.by_ordinal
            .last_key_value()
            .map(|(ordinal, ids)| (*ordinal, ids.as_slice()))
    }

    /// Returns the stored L-QCs whose leader history is connected at `ordinal`.
    pub(crate) fn connected_at(&self, ordinal: u64) -> &[CertificateId<D>] {
        self.by_ordinal.get(&ordinal).map_or(&[], Vec::as_slice)
    }

    /// Returns the stored L-QCs whose leader history is not connected, newest view first.
    pub(crate) fn unconnected(&self) -> impl Iterator<Item = (CertificateId<D>, &LqcEntry<D>)> {
        self.unconnected
            .iter()
            .rev()
            .filter_map(|(_, id)| self.lqcs.get(id).map(|entry| (*id, entry)))
    }

    /// Returns the newest connected cut entry closing an output index at most `at` (and, when
    /// `max_ordinal` is given, whose history ordinal is at most that bound), along with its output
    /// index.
    pub(crate) fn newest_cut(
        &self,
        at: u64,
        max_ordinal: Option<u64>,
    ) -> Option<(u64, &CutRow<D>)> {
        self.cuts.range(..=at).rev().find_map(|(index, rows)| {
            rows.iter()
                .filter_map(|row| {
                    let lqc = self.lqc(&row.lqc)?;
                    let _ = self.record(&row.history)?;
                    let ordinal = self.ordinal(&row.history)?;
                    if max_ordinal.is_some_and(|limit| ordinal > limit) {
                        return None;
                    }
                    Some(((ordinal, lqc.view, row.lqc), (*index, row)))
                })
                .max_by_key(|(key, _)| *key)
                .map(|(_, found)| found)
        })
    }

    /// Returns the output index and row of the cut entry of `lqc`.
    pub(crate) fn cut_of(&self, lqc: &CertificateId<D>) -> Option<(u64, &CutRow<D>)> {
        let index = *self.cut_of.get(lqc)?;
        self.cuts
            .get(&index)?
            .iter()
            .find(|row| row.lqc == *lqc)
            .map(|row| (index, row))
    }

    /// Returns whether a stored cut entry closes the leader history `history` at output `end`.
    pub(crate) fn closes(&self, history: &D, end: u64) -> bool {
        self.cuts
            .get(&end)
            .is_some_and(|rows| rows.iter().any(|row| row.history == *history))
    }

    /// Indexes a record, connecting what it completes when an L-QC already proves it. Returns
    /// whether it was new.
    ///
    /// The base's own record is indexed but connects nothing, since the base is connected by
    /// definition.
    fn insert_record(&mut self, commitment: D, entry: RecordEntry<D>) -> Result<bool, Fork> {
        if self.records.contains_key(&commitment) {
            return Ok(false);
        }
        self.records.insert(commitment, entry);
        let proven =
            self.by_history.contains_key(&commitment) || self.successors.contains_key(&commitment);
        if proven && commitment != self.base {
            self.prove(commitment)?;
        }
        Ok(true)
    }

    /// Follows the proven `commitment` back through stored records and connects them once they
    /// reach the chain.
    ///
    /// The walk ends at the first link proven before, so each record is visited once.
    fn prove(&mut self, commitment: D) -> Result<(), Fork> {
        let mut cursor = commitment;
        while !self.ordinals.contains_key(&cursor) {
            let Some(record) = self.records.get(&cursor) else {
                return Ok(());
            };
            match self.successors.insert(record.parent, cursor) {
                Some(known) if known != cursor => return Err(Fork),
                Some(_) => return Ok(()),
                None => cursor = record.parent,
            }
        }
        self.connect_from(cursor);
        Ok(())
    }

    /// Connects the proven descendants of the connected `from`.
    fn connect_from(&mut self, from: D) {
        let mut cursor = from;
        while let Some(next) = self.successors.get(&cursor).copied() {
            let ordinal = self.tip() + 1;
            self.chain.push(next);
            self.ordinals.insert(next, ordinal);
            for id in self.by_history.get(&next).into_iter().flatten() {
                if let Some(entry) = self.lqcs.get(id) {
                    self.unconnected.remove(&(entry.view, *id));
                    self.by_ordinal.entry(ordinal).or_default().push(*id);
                }
            }
            cursor = next;
        }
    }

    /// Indexes an L-QC and connects the records it proves. Returns whether it was new.
    fn insert_lqc(&mut self, id: CertificateId<D>, entry: LqcEntry<D>) -> Result<bool, Fork> {
        if self.lqcs.contains_key(&id) {
            return Ok(false);
        }
        self.lqcs.insert(id, entry);
        if self.detached(&entry) {
            return Ok(true);
        }
        self.by_history.entry(entry.history).or_default().push(id);
        if let Some(ordinal) = self.ordinals.get(&entry.history) {
            self.by_ordinal.entry(*ordinal).or_default().push(id);
            return Ok(true);
        }
        self.unconnected.insert((entry.view, id));
        self.prove(entry.history)?;
        Ok(true)
    }

    /// Returns whether an L-QC proves nothing above the base: the floor passed its leader. One is
    /// held only for those who ask for it by identifier.
    fn detached(&self, entry: &LqcEntry<D>) -> bool {
        self.floor.is_some_and(|floor| entry.view <= floor)
            && !self.ordinals.contains_key(&entry.history)
    }

    /// Rebuilds the L-QC indexes by connection after the connected chain changed wholesale.
    fn reindex_lqcs(&mut self) {
        self.by_ordinal.clear();
        self.unconnected.clear();
        for (id, entry) in &self.lqcs {
            match self.ordinals.get(&entry.history) {
                Some(ordinal) => self.by_ordinal.entry(*ordinal).or_default().push(*id),
                None if self.floor.is_some_and(|floor| entry.view <= floor) => {}
                None => {
                    self.unconnected.insert((entry.view, *id));
                }
            }
        }
    }

    /// Indexes a cut entry, returning whether its L-QC is stored and had none yet.
    ///
    /// The log holds an L-QC before its cut entry, so a missing one was pruned in between.
    fn insert_cut(&mut self, index: u64, row: CutRow<D>) -> bool {
        let Some(lqc) = self.lqcs.get(&row.lqc) else {
            return false;
        };
        if self.detached(lqc) || self.cut_of.contains_key(&row.lqc) {
            return false;
        }
        self.cut_of.insert(row.lqc, index);
        self.cuts.entry(index).or_default().push(row);
        true
    }

    /// Moves the base to `base` and drops what [`Self::drop_obsolete`] finds obsolete, returning
    /// the log positions dropped. `floor_view` is the view of the floor's L-QC.
    ///
    /// A connected base keeps its ordinal. A base that is not connected starts above every
    /// ordinal used so far.
    fn rebase(
        &mut self,
        base: D,
        floor_view: Option<View>,
        named: impl Fn(&CertificateId<D>) -> bool,
    ) -> Vec<u64> {
        self.first = self.ordinal(&base).unwrap_or(self.tip() + 1);
        self.base = base;
        self.chain.clear();
        self.ordinals = HashMap::from([(base, self.first)]);
        self.connect_from(base);
        self.drop_obsolete(floor_view, named)
    }

    /// Drops every part the base makes obsolete, returning their log positions:
    ///
    /// - L-QCs whose leader history is not connected, unless newer than the floor's L-QC (a
    ///   repair may still connect them) or `named` by what the node still holds, and their cut
    ///   entries.
    /// - records that are not connected, unless they are newer than the floor's L-QC (an L-QC may
    ///   still prove them) or a kept L-QC's history reaches them through parent links (a repair
    ///   in progress).
    fn drop_obsolete(
        &mut self,
        floor_view: Option<View>,
        named: impl Fn(&CertificateId<D>) -> bool,
    ) -> Vec<u64> {
        self.floor = floor_view;
        let mut dropped = Vec::new();
        let ordinals = &self.ordinals;
        let mut gone = HashSet::new();
        self.lqcs.retain(|id, entry| {
            let live = ordinals.contains_key(&entry.history)
                || floor_view.is_none_or(|floor| entry.view > floor);
            if !live {
                gone.insert(*id);
            }
            let keep = live || named(id);
            if !keep {
                dropped.push(entry.stored.position);
            }
            keep
        });
        let mut reached = HashSet::new();
        for (id, entry) in &self.lqcs {
            if gone.contains(id) {
                continue;
            }
            let mut cursor = entry.history;
            while !ordinals.contains_key(&cursor) && reached.insert(cursor) {
                match self.records.get(&cursor) {
                    Some(record) => cursor = record.parent,
                    None => break,
                }
            }
        }
        self.records.retain(|commitment, entry| {
            let keep = ordinals.contains_key(commitment)
                || reached.contains(commitment)
                || floor_view.is_none_or(|floor| entry.view > floor);
            if !keep {
                dropped.push(entry.stored.position);
            }
            keep
        });
        let base = self.base;
        self.successors.retain(|_, child| {
            *child != base && (ordinals.contains_key(child) || reached.contains(child))
        });
        self.by_history.retain(|_, ids| {
            ids.retain(|id| !gone.contains(id));
            !ids.is_empty()
        });
        self.cut_of.retain(|id, _| !gone.contains(id));
        self.cuts.retain(|_, rows| {
            rows.retain(|row| {
                let keep = !gone.contains(&row.lqc);
                if !keep {
                    dropped.push(row.stored.position);
                }
                keep
            });
            !rows.is_empty()
        });
        self.reindex_lqcs();
        dropped
    }
}

/// Construction inputs for [`Proofs`].
pub(crate) struct Config {
    /// Prefix from which every partition is derived.
    pub(crate) prefix: String,
    /// Journal buffers and page cache.
    pub(crate) buffers: Buffers,
    /// Decoding bounds for parts.
    pub(crate) codec: CodecConfig,
    /// Parts in each segment. It is fixed when the store is created.
    pub(crate) segment_capacity: NonZeroU64,
}

/// A storage job of the proofs log.
pub(crate) type Job<E, S, D> = log::Job<E, Row<D>, Part<S, D>>;

/// A completed storage job of the proofs log.
pub(crate) type Done<E, S, D> = log::Done<E, Row<D>, Part<S, D>>;

/// The log of proof parts.
type PartLog<E, S, D> = Log<E, Row<D>, Part<S, D>>;

/// What finishing a job produced.
pub(crate) enum Finished {
    /// Parts stored, not yet durable.
    Appended,
    /// A cut whose durability completes with its end.
    Cut(Durability),
    /// Segments reclaimed.
    Reclaimed,
}

/// Most L-QCs of one leader kept while its history record is not in memory, so that nobody can
/// tell which of them proves more.
pub(crate) const LEADER_LQCS: usize = 4;

/// Most records and cut entries that wait for the cut of the next L-QC.
///
/// No more than the smallest order window, so cut entries never pause the order without a cut on
/// its way.
const MAX_WAITING: u64 = 4;

/// The newest leader with a stored or queued L-QC.
///
/// Its history covers everything older leaders prove, so only an L-QC of a newer leader, or one of
/// its own that reaches further, proves more of the order. Closing leaders share one history and
/// count as one leader.
struct Newest<D: Digest> {
    history: D,
    view: View,
    /// L-QCs of the leader queued since the store opened.
    queued: usize,
    /// The furthest output index one of its L-QCs is known to prove the order to.
    end: Option<u64>,
}

/// Every proof part marshal holds.
pub(crate) struct Proofs<E: Context, S: Scheme, D: Digest> {
    index: Index<D>,
    log: PartLog<E, S, D>,
    /// The first verified closing L-QC, kept from the moment it is queued, even while its
    /// history is missing. Every closing leader shares the same final history, so no later floor
    /// prunes it. An earlier floor keeps L-QCs with newer views, and a closing floor keeps its
    /// own base.
    closing: Option<CertificateId<D>>,
    /// Parts waiting for the log, with their rows.
    queued: Vec<(Row<D>, Part<S, D>)>,
    /// Rows appended and not yet durable, in log order.
    uncut: VecDeque<(u64, Row<D>)>,
    /// Commitments of records queued or not yet durable.
    pending_records: HashSet<D>,
    /// Highest view reported for a pending record after it was queued.
    record_views: HashMap<D, View>,
    /// Identifiers of L-QCs queued or not yet durable.
    pending_lqcs: HashSet<CertificateId<D>>,
    /// Leader histories and outputs of the cut entries queued or not yet durable.
    pending_cuts: HashSet<(D, u64)>,
    /// The newest leader proven, if any.
    newest: Option<Newest<D>>,
    /// The position after the last L-QC stored or queued since the store opened.
    lqc_end: u64,
}

impl<E: Context, S: Scheme, D: Digest> Proofs<E, S, D> {
    /// Opens the store and rebuilds the index, counting ordinals from `base`, the history of the
    /// L-QC `floor` (or the genesis history). Duplicated rows and parts the base makes obsolete
    /// are released, as a live rebase would have released them.
    pub(crate) async fn open(
        context: E,
        config: Config,
        base: D,
        floor: Option<CertificateId<D>>,
        named: impl Fn(&CertificateId<D>) -> bool,
    ) -> Result<Self, Error> {
        let (mut log, rows) = PartLog::<E, S, D>::open(
            context,
            log::Config {
                prefix: config.prefix,
                buffers: config.buffers,
                codec: config.codec,
                segment_capacity: config.segment_capacity,
            },
        )
        .await?;
        let mut index = Index::new(base);
        let mut closing = None;

        // Rows are indexed in log order. Parents may follow children in the log, since walks
        // store records newest first, and indexing connects them in any order.
        for (position, row) in rows {
            let indexed = index_row(&mut index, position, &row)
                .map_err(|_| Error::Inconsistent("stored history forks"))?;
            if !indexed {
                log.release(position);
            } else if closing.is_none()
                && row.kind == Kind::Lqc
                && config.codec.closing(View::new(row.number))
            {
                closing = Some(CertificateId::new(row.key));
            }
        }
        let floor_view = floor
            .and_then(|floor| index.lqc(&floor))
            .map(|entry| entry.view);
        for position in index.drop_obsolete(floor_view, named) {
            log.release(position);
        }
        let newest = index
            .lqcs
            .values()
            .max_by_key(|entry| entry.view)
            .map(|entry| Newest {
                history: entry.history,
                view: entry.view,
                queued: 0,
                end: None,
            });
        Ok(Self {
            index,
            log,
            closing,
            queued: Vec::new(),
            uncut: VecDeque::new(),
            pending_records: HashSet::new(),
            record_views: HashMap::new(),
            pending_lqcs: HashSet::new(),
            pending_cuts: HashSet::new(),
            newest,
            lqc_end: 0,
        })
    }

    /// Returns the index of durable parts.
    pub(crate) const fn index(&self) -> &Index<D> {
        &self.index
    }

    /// Returns the first closing L-QC's identifier from the moment its write is queued.
    pub(crate) const fn closing(&self) -> Option<CertificateId<D>> {
        self.closing
    }

    /// Returns the position after every part stored or queued so far.
    pub(crate) const fn end(&self) -> u64 {
        self.log.next() + self.queued.len() as u64
    }

    /// Returns whether every part below `end` is durable.
    pub(crate) const fn durable_through(&self, end: u64) -> bool {
        end <= self.log.durable()
    }

    /// Returns whether a record with `commitment` is queued or not yet durable.
    pub(crate) fn pending_record(&self, commitment: &D) -> bool {
        self.pending_records.contains(commitment)
    }

    /// Returns whether a record with `commitment` is stored or queued.
    pub(crate) fn known_record(&self, commitment: &D) -> bool {
        self.pending_records.contains(commitment) || self.index.records.contains_key(commitment)
    }

    /// Returns whether an L-QC with `id` is stored or queued.
    pub(crate) fn known_lqc(&self, id: &CertificateId<D>) -> bool {
        self.pending_lqcs.contains(id) || self.index.lqcs.contains_key(id)
    }

    /// Queues a record whose commitment is `commitment`, returning whether it was new.
    ///
    /// `view` is the newest view known to commit to it, or zero.
    pub(crate) fn insert_record(
        &mut self,
        commitment: D,
        view: View,
        record: Arc<TipRecord<D>>,
    ) -> bool {
        if self.known_record(&commitment) {
            if let Some(entry) = self.index.records.get_mut(&commitment) {
                entry.view = entry.view.max(view);
            } else if view > View::zero() && self.pending_records.contains(&commitment) {
                self.record_views
                    .entry(commitment)
                    .and_modify(|held| *held = (*held).max(view))
                    .or_insert(view);
                for (row, _) in &mut self.queued {
                    if row.kind == Kind::Record && row.key == commitment {
                        row.number = row.number.max(view.get());
                    }
                }
            }
            return false;
        }
        let row = Row::new(Kind::Record, commitment, record.parent(), view.get());
        self.pending_records.insert(commitment);
        self.queued.push((row, Part::Record(record)));
        true
    }

    /// Returns whether an L-QC of the leader in `view` with history `history` proves more of the
    /// order than what is stored or queued. It proves the order to output `end`, if that is known.
    ///
    /// Every view quorum forms its own L-QC, and one signer can sign again and again, so the
    /// L-QCs of one leader are unlimited. Those that pass here are not: each reaches further than
    /// the last, or is one of [`LEADER_LQCS`] whose end nobody can tell yet.
    pub(crate) fn extends(&self, view: View, history: &D, end: Option<u64>) -> bool {
        let Some(newest) = &self.newest else {
            return true;
        };
        if *history != newest.history {
            return view > newest.view;
        }
        end.map_or(newest.queued < LEADER_LQCS, |end| {
            newest.end.is_none_or(|held| end > held)
        })
    }

    /// Returns whether an L-QC a peer has not proved yet could prove more of the order than what is
    /// stored or queued.
    pub(crate) fn may_extend(&self, view: View, history: &D) -> bool {
        self.newest
            .as_ref()
            .is_none_or(|newest| *history == newest.history || view > newest.view)
    }

    /// Records that a stored L-QC of the leader with history `history` proves the order to `end`.
    pub(crate) fn proves(&mut self, history: &D, end: u64) {
        if let Some(newest) = &mut self.newest
            && newest.history == *history
        {
            newest.end = newest.end.max(Some(end));
        }
    }

    /// Queues the L-QC of `proof`, which proves the order to output `end` if that is known,
    /// returning whether it was new.
    pub(crate) fn insert_lqc(&mut self, proof: &LqcProof<S, D>, end: Option<u64>) -> bool {
        let id = proof.id();
        if self.known_lqc(&id) {
            return false;
        }
        let leader = proof.lqc().leader();
        if leader.frozen().is_some() {
            self.closing.get_or_insert(id);
        }
        let history = leader.history();
        let row = Row::new(Kind::Lqc, id.get(), history, leader.view().get());
        self.pending_lqcs.insert(id);
        match &mut self.newest {
            Some(newest) if newest.history == history => {
                newest.view = newest.view.max(leader.view());
                newest.queued += 1;
                newest.end = newest.end.max(end);
            }
            Some(newest) if newest.view >= leader.view() => {}
            newest => {
                *newest = Some(Newest {
                    history,
                    view: leader.view(),
                    queued: 1,
                    end,
                });
            }
        }
        self.queued.push((row, Part::lqc(proof)));
        self.lqc_end = self.end();
        true
    }

    /// Queues the cut entry of the L-QC with leader history `history`, returning whether it was
    /// new.
    ///
    /// Any number of L-QCs prove one history to one output, and the entry of one serves as the
    /// floor of all.
    pub(crate) fn insert_cut(&mut self, history: D, cut: CutEntry<D>) -> bool {
        let end = cut.index();
        if self.index.closes(&history, end) || !self.pending_cuts.insert((history, end)) {
            return false;
        }
        let row = Row::new(Kind::Cut, cut.lqc.get(), history, end);
        self.queued.push((row, Part::Cut(Arc::new(cut))));
        true
    }

    /// Returns how many cut entries are not durable yet.
    pub(crate) fn pending_cuts(&self) -> usize {
        self.pending_cuts.len()
    }

    /// Returns whether appends no started cut covers exist.
    pub(crate) fn dirty(&self) -> bool {
        self.log.dirty()
    }

    /// Returns whether delivery, custody or a caller may wait for a part no started cut covers.
    ///
    /// They wait for every L-QC, and for every record while an L-QC lacks part of its history. A
    /// record that comes ahead of its L-QC and the cut entries of earlier ones prove nothing new,
    /// so up to [`MAX_WAITING`] of them share the next L-QC's cut.
    pub(crate) fn wanted(&self) -> bool {
        let captured = self.log.captured();
        self.lqc_end > captured
            || self.log.next() - captured >= MAX_WAITING
            || self.index.unconnected().next().is_some()
    }

    /// Returns whether no job runs.
    pub(crate) const fn idle(&self) -> bool {
        self.log.idle()
    }

    /// Starts appending queued parts, up to the current segment's room, or returns `None`.
    pub(crate) fn start_append(&mut self) -> Option<Job<E, S, D>> {
        if !self.log.idle() || self.queued.is_empty() {
            return None;
        }
        let room = self.log.room() as usize;
        let take = room.min(self.queued.len());
        let entries = self.queued.drain(..take).collect();
        Some(log::Job::Append(self.log.start_append(entries)))
    }

    /// Starts a cut, or returns `None` when nothing is dirty or a job runs.
    pub(crate) fn start_cut(&mut self) -> Result<Option<Job<E, S, D>>, Error> {
        if !self.log.idle() {
            return Ok(None);
        }
        Ok(self.log.start_cut()?.map(log::Job::Cut))
    }

    /// Starts reclaiming segments without retained parts, or returns `None`.
    pub(crate) fn start_reclaim(&mut self) -> Option<Job<E, S, D>> {
        if !self.log.idle() {
            return None;
        }
        self.log.start_reclaim().map(log::Job::Reclaim)
    }

    /// Takes back a completed job.
    pub(crate) fn finish(&mut self, done: Done<E, S, D>) -> Finished {
        match self.log.finish(done) {
            log::Finished::Appended(rows) => {
                self.uncut.extend(rows);
                Finished::Appended
            }
            log::Finished::Cut(durability) => Finished::Cut(durability),
            log::Finished::Reclaimed => Finished::Reclaimed,
        }
    }

    /// Indexes the parts below `end`, which a cut made durable, and returns the L-QCs among them.
    ///
    /// Nothing is indexed earlier. A record connects the ones above it, and delivery acknowledges
    /// what is connected, so a connection a crash can undo would leave an acknowledgement that the
    /// recovered index does not reach.
    pub(crate) fn mark_durable(&mut self, end: u64) -> Result<Vec<CertificateId<D>>, Error> {
        self.log.mark_durable(end);
        let mut lqcs = Vec::new();
        let durable = self.log.durable();
        while let Some((position, mut row)) =
            self.uncut.pop_front_if(|(position, _)| *position < durable)
        {
            match row.kind {
                Kind::Cut => {
                    self.pending_cuts.remove(&(row.link, row.number));
                }
                Kind::Record => {
                    self.pending_records.remove(&row.key);
                    if let Some(view) = self.record_views.remove(&row.key) {
                        row.number = row.number.max(view.get());
                    }
                }
                Kind::Lqc => {
                    self.pending_lqcs.remove(&CertificateId::new(row.key));
                }
            }
            let indexed = index_row(&mut self.index, position, &row)
                .map_err(|_| Error::Inconsistent("finalized history forked"))?;
            if !indexed {
                // A duplicate, or the cut entry of an L-QC pruned since.
                self.log.release(position);
            } else if row.kind == Kind::Lqc {
                lqcs.push(CertificateId::new(row.key));
            }
        }
        Ok(lqcs)
    }

    /// Moves the base to the connected `base`, the history of the L-QC `floor`, and releases
    /// everything it drops.
    ///
    /// The caller persists the new base first, so a crash cannot resurrect what is dropped here.
    pub(crate) fn rebase(
        &mut self,
        base: D,
        floor: Option<CertificateId<D>>,
        named: impl Fn(&CertificateId<D>) -> bool,
    ) {
        let floor_view = floor
            .and_then(|floor| self.index.lqc(&floor))
            .map(|entry| entry.view);
        let dropped = self.index.rebase(base, floor_view, named);
        for position in dropped {
            self.log.release(position);
        }
    }

    /// Returns a reader of the part at `stored` when its segment is open.
    pub(crate) fn reader(&mut self, stored: Stored) -> Option<Reader<E, Part<S, D>>> {
        self.log.reader(stored.position)
    }

    /// Starts opening the segment holding the part at `stored`, unless it is open or opening.
    pub(crate) fn start_open(&mut self, stored: Stored) -> Option<OpenJob<E, Part<S, D>>> {
        self.log.start_open(stored.position)
    }

    /// Starts reading the part at `stored`, unless it must wait for its segment.
    pub(crate) fn start_read(&mut self, stored: Stored) -> Option<ReadJob<E, Part<S, D>>> {
        self.log.start_read(stored.position)
    }

    /// Installs an opened segment.
    pub(crate) fn finish_open(&mut self, opened: log::Opened<E, Part<S, D>>) {
        self.log.finish_open(opened);
    }
}

/// Indexes one stored row, returning whether it belongs in the index. A duplicate does not, nor
/// does the cut entry of an L-QC that was pruned.
fn index_row<D: Digest>(index: &mut Index<D>, position: u64, row: &Row<D>) -> Result<bool, Fork> {
    let stored = Stored {
        position,
        location: (row.offset, row.size),
    };
    match row.kind {
        Kind::Record => index.insert_record(
            row.key,
            RecordEntry {
                parent: row.link,
                view: View::new(row.number),
                stored,
            },
        ),
        Kind::Lqc => index.insert_lqc(
            CertificateId::new(row.key),
            LqcEntry {
                history: row.link,
                view: View::new(row.number),
                stored,
            },
        ),
        Kind::Cut => Ok(index.insert_cut(
            row.number,
            CutRow {
                lqc: CertificateId::new(row.key),
                history: row.link,
                stored,
            },
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        multimmit::{
            mocks::{Committee, FnDsa},
            types::{ChainId, PathLimits},
        },
        types::{Height, Participant},
    };
    use commonware_cryptography::{Hasher as _, Sha256, sha256::Digest as Sha256Digest};
    use commonware_parallel::Sequential;
    use commonware_runtime::{
        Runner as _, Supervisor as _, buffer::paged::CacheRef, deterministic,
    };
    use commonware_utils::{NZU16, NZU64, NZUsize, test_rng};

    type D = Sha256Digest;
    type TestProofs = Proofs<deterministic::Context, FnDsa, D>;

    fn base() -> D {
        Sha256::hash(&[b"base"])
    }

    fn tip(chain: u32, height: u64) -> BlockRef<D> {
        BlockRef::new(
            ChainId::new(chain),
            Height::new(height),
            Sha256::hash(&[&chain.to_be_bytes(), &height.to_be_bytes()]),
        )
    }

    /// Returns a chain of `len` records above `from`, oldest first, with their commitments.
    fn records(from: D, len: u64) -> Vec<(D, Arc<TipRecord<D>>)> {
        let mut parent = from;
        (1..=len)
            .map(|height| {
                let record =
                    TipRecord::at_tips(parent, vec![tip(0, height), tip(1, height)]).unwrap();
                parent = record.commitment::<Sha256>();
                (parent, Arc::new(record))
            })
            .collect()
    }

    fn entry(parent: D, position: u64) -> RecordEntry<D> {
        RecordEntry {
            parent,
            view: View::zero(),
            stored: stored(position),
        }
    }

    const fn stored(position: u64) -> Stored {
        Stored {
            position,
            location: (0, 0),
        }
    }

    /// Returns the L-QC `name` of a leader in `view` that commits to `history`, stored at
    /// `position`.
    fn lqc(name: &[u8], history: D, view: u64, position: u64) -> (CertificateId<D>, LqcEntry<D>) {
        (
            CertificateId::new(Sha256::hash(&[name])),
            LqcEntry {
                history,
                view: View::new(view),
                stored: stored(position),
            },
        )
    }

    /// Indexes `chain` from `position` on.
    fn store(index: &mut Index<D>, chain: &[(D, Arc<TipRecord<D>>)], position: u64) {
        for (position, (commitment, record)) in (position..).zip(chain) {
            let entry = entry(record.parent(), position);
            assert!(index.insert_record(*commitment, entry).unwrap());
        }
    }

    /// Returns the connected commitments above the base, oldest first.
    fn connected(index: &Index<D>) -> Vec<D> {
        (index.first() + 1..=index.tip())
            .map(|ordinal| index.at(ordinal).unwrap())
            .collect()
    }

    fn commitments(chain: &[(D, Arc<TipRecord<D>>)]) -> Vec<D> {
        chain.iter().map(|(commitment, _)| *commitment).collect()
    }

    #[test]
    fn records_connect_in_any_arrival_order() {
        // Store the newest records first, as a walk does, with their L-QC before each of them and
        // after them all.
        let mut chain = records(base(), 4);
        let expected = commitments(&chain);
        chain.reverse();
        let (id, proof) = lqc(b"proof", expected[3], 9, 9);
        for before in 0..=chain.len() {
            let mut index = Index::new(base());
            store(&mut index, &chain[..before], 0);
            assert_eq!(index.tip(), 0);
            assert!(index.insert_lqc(id, proof).unwrap());
            store(&mut index, &chain[before..], 0);

            // The last arrival connects the whole chain.
            assert_eq!(connected(&index), expected);
            assert_eq!(index.at(0), Some(base()));
            for (ordinal, commitment) in (1..).zip(&expected) {
                assert_eq!(index.ordinal(commitment), Some(ordinal));
            }

            // Re-inserting indexes nothing.
            let (first, record) = &chain[3];
            let again = entry(record.parent(), 9);
            assert!(!index.insert_record(*first, again).unwrap());
            assert!(!index.insert_lqc(id, proof).unwrap());
        }
    }

    /// Consensus reports the records of leaders that never became final too.
    #[test]
    fn only_proven_records_join_the_chain() {
        let chain = records(base(), 2);
        let rival = |parent| {
            let record = TipRecord::at_tips(parent, vec![tip(0, 9), tip(1, 9)]).unwrap();
            (record.commitment::<Sha256>(), Arc::new(record))
        };
        let rivals = [rival(base()), rival(chain[0].0)];
        for rivals_first in [false, true] {
            let mut index = Index::new(base());
            let [early, late] = if rivals_first {
                [&rivals[..], &chain[..]]
            } else {
                [&chain[..], &rivals[..]]
            };
            store(&mut index, early, 0);
            assert_eq!(index.tip(), 0);
            let (id, entry) = lqc(b"proof", chain[1].0, 2, 2);
            index.insert_lqc(id, entry).unwrap();
            store(&mut index, late, 3);
            assert_eq!(connected(&index), commitments(&chain));

            // Every record stays stored, so a peer can still fetch it.
            assert!(rivals.iter().all(|(c, _)| index.record(c).is_some()));

            // An L-QC for a rival forks the finalized history.
            let (id, entry) = lqc(b"rival", rivals[1].0, 3, 5);
            assert_eq!(index.insert_lqc(id, entry), Err(Fork));
        }
    }

    #[test]
    fn rebase_drops_older_and_unconnected_parts() {
        let chain = records(base(), 4);
        let stray = records(Sha256::hash(&[b"unknown"]), 1);
        let mut index = Index::new(base());
        store(&mut index, &chain, 0);
        store(&mut index, &stray, 4);
        let (old, old_entry) = lqc(b"old", chain[0].0, 1, 10);
        let (kept, kept_entry) = lqc(b"kept", chain[1].0, 2, 11);
        let (newest, newest_entry) = lqc(b"newest", chain[3].0, 4, 14);
        for (id, entry) in [(old, old_entry), (kept, kept_entry), (newest, newest_entry)] {
            index.insert_lqc(id, entry).unwrap();
        }

        // No L-QC proves this record yet, but a leader above the floor commits to it.
        let next = records(chain[3].0, 1);
        index
            .insert_record(
                next[0].0,
                RecordEntry {
                    view: View::new(5),
                    ..entry(chain[3].0, 20)
                },
            )
            .unwrap();
        index.insert_cut(
            3,
            CutRow {
                lqc: old,
                history: chain[0].0,
                stored: stored(12),
            },
        );
        index.insert_cut(
            5,
            CutRow {
                lqc: kept,
                history: chain[1].0,
                stored: stored(13),
            },
        );

        // Rebasing at the second record drops what lies below it and what cannot connect.
        let mut dropped = index.rebase(chain[1].0, Some(View::new(2)), |_| false);
        dropped.sort_unstable();

        // Dropped are the first record, the stray, the old L-QC and its cut entry.
        assert_eq!(dropped, vec![0, 4, 10, 12]);
        assert_eq!(index.base(), chain[1].0);

        // Ordinals do not move.
        assert_eq!(index.ordinal(&chain[1].0), Some(2));
        assert_eq!(index.first(), 2);
        assert_eq!(index.ordinal(&chain[3].0), Some(4));
        assert_eq!(index.at(4), Some(chain[3].0));
        assert_eq!(index.at(1), None);
        assert!(index.record(&chain[1].0).is_some());
        assert!(index.lqc(&old).is_none());
        assert_eq!(index.lqcs_of(&chain[1].0), &[kept]);
        assert_eq!(index.newest_cut(10, None).map(|(at, _)| at), Some(5));

        // Records keep connecting above the new base.
        assert_eq!(index.tip(), 4);
        let (id, entry) = lqc(b"next", next[0].0, 5, 21);
        index.insert_lqc(id, entry).unwrap();
        assert_eq!(index.at(5), Some(next[0].0));

        // A base that is not connected starts a fresh range above every ordinal used so far.
        let unrelated = records(Sha256::hash(&[b"elsewhere"]), 2);
        store(&mut index, &unrelated, 30);
        let (id, entry) = lqc(b"jump", unrelated[1].0, 9, 32);
        index.insert_lqc(id, entry).unwrap();
        let mut dropped = index.rebase(unrelated[0].0, Some(View::new(8)), |_| false);
        dropped.sort_unstable();

        // Dropped are the four records left of the old chain, its three L-QCs and its cut entry.
        assert_eq!(dropped, vec![1, 2, 3, 11, 13, 14, 20, 21]);
        assert_eq!(index.ordinal(&unrelated[0].0), Some(6));
        assert_eq!(index.ordinal(&unrelated[1].0), Some(7));
    }

    fn committee() -> Committee<FnDsa> {
        Committee::builder(0, 6)
            .producers((0..2).map(Participant::new).collect())
            .limits(PathLimits::new(2, 1))
            .build()
    }

    /// Returns the L-QC of a leader in view 9 that commits to `history`.
    fn prove(history: D) -> LqcProof<FnDsa, D> {
        let committee = committee();
        let parent = committee.config.genesis().vqc();
        let leader = committee.empty_leader_block(View::new(9), parent, history);
        let votes = (0..5)
            .map(|signer| committee.vote(Participant::new(signer), &leader))
            .collect::<Vec<_>>();
        let lqc = committee
            .verifier
            .assemble_lqc::<_, Sha256, _>(
                &mut test_rng(),
                leader.block().clone(),
                &votes,
                &Sequential,
            )
            .unwrap();
        LqcProof::new(lqc.id::<Sha256>(), Arc::new(Artifact::Lqc(lqc))).unwrap()
    }

    fn config() -> Config {
        Config {
            prefix: "proofs".into(),
            buffers: Buffers {
                page_cache: CacheRef::new(NZU16!(1024), NZUsize!(16)),
                index_write_buffer: NZUsize!(1024),
                value_write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            },
            codec: committee().codec(),
            segment_capacity: NZU64!(2),
        }
    }

    /// Appends every queued part and cuts it durably.
    async fn flush(proofs: &mut TestProofs) {
        while let Some(job) = proofs.start_append() {
            let Finished::Appended = proofs.finish(job.run().await.unwrap()) else {
                panic!("the append must return Finished::Appended");
            };
        }
        let Some(job) = proofs.start_cut().unwrap() else {
            return;
        };
        let Finished::Cut(durability) = proofs.finish(job.run().await.unwrap()) else {
            panic!("the cut must return Finished::Cut");
        };
        let end = durability.await.unwrap();
        proofs.mark_durable(end).unwrap();
    }

    /// Reads the part at `stored`, opening its segment when needed.
    async fn read(proofs: &mut TestProofs, stored: Stored) -> Part<FnDsa, D> {
        let job = proofs.start_read(stored).unwrap();
        let read = job.run(stored.location).await.unwrap();
        if let Some(opened) = read.opened {
            proofs.finish_open(opened);
        }
        read.value
    }

    /// Delivery acknowledges what is connected, so nothing connects through a part that a crash can
    /// still lose.
    #[test]
    fn a_record_connects_only_once_it_is_durable() {
        deterministic::Runner::default().start(|context| async move {
            let chain = records(base(), 3);
            let mut proofs = TestProofs::open(context, config(), base(), None, |_| false)
                .await
                .unwrap();
            proofs.insert_lqc(&prove(chain[2].0), None);
            for (commitment, record) in [&chain[0], &chain[2]] {
                proofs.insert_record(*commitment, View::zero(), record.clone());
            }
            flush(&mut proofs).await;
            assert_eq!(proofs.index().tip(), 0);

            // The record that fills the gap is stored, but its cut has not started.
            proofs.insert_record(chain[1].0, View::zero(), chain[1].1.clone());
            let append = proofs.start_append().unwrap();
            proofs.finish(append.run().await.unwrap());
            assert!(proofs.known_record(&chain[1].0));
            assert_eq!(proofs.index().tip(), 0);
            flush(&mut proofs).await;
            assert_eq!(connected(proofs.index()), commitments(&chain));
        });
    }

    #[test]
    fn parts_survive_reopen_and_reconnect() {
        deterministic::Runner::default().start(|context| async move {
            let chain = records(base(), 3);
            let mut proofs =
                TestProofs::open(context.child("first"), config(), base(), None, |_| false)
                    .await
                    .unwrap();

            // Records stored newest first connect once flushed, and duplicates are refused.
            let proof = prove(chain[2].0);
            assert!(proofs.insert_lqc(&proof, None));
            assert!(!proofs.insert_lqc(&proof, None));
            for (commitment, record) in chain.iter().rev() {
                assert!(proofs.insert_record(*commitment, View::zero(), record.clone()));
                assert!(!proofs.insert_record(*commitment, View::zero(), record.clone()));
            }
            let lqc = proof.id();
            let cut = CutEntry {
                lqc,
                boundary: vec![tip(0, 3), tip(1, 2)],
            };
            assert!(proofs.insert_cut(chain[2].0, cut.clone()));
            assert!(!proofs.insert_cut(chain[2].0, cut.clone()));
            flush(&mut proofs).await;
            assert_eq!(connected(proofs.index()), commitments(&chain));
            let entry = *proofs.index().record(&chain[1].0).unwrap();
            assert_eq!(
                read(&mut proofs, entry.stored).await,
                Part::Record(chain[1].1.clone())
            );
            drop(proofs);

            // Reopening rebuilds the chain and the cut entry from rows alone.
            let mut proofs =
                TestProofs::open(context.child("second"), config(), base(), None, |_| false)
                    .await
                    .unwrap();
            assert_eq!(proofs.index().tip(), 3);
            let (index, row) = proofs.index().cut_of(&lqc).unwrap();
            assert_eq!(index, 5);
            let row = *row;
            assert_eq!(row.history, chain[2].0);
            assert_eq!(
                read(&mut proofs, row.stored).await,
                Part::Cut(Arc::new(cut))
            );

            // Rebasing drops the older records from disk, durably once the caller cuts.
            proofs.rebase(chain[1].0, Some(lqc), |_| false);
            assert!(proofs.index().record(&chain[0].0).is_none());
            if let Some(job) = proofs.start_reclaim() {
                proofs.finish(job.run().await.unwrap());
            }
            drop(proofs);
            let proofs = TestProofs::open(
                context.child("third"),
                config(),
                chain[1].0,
                Some(lqc),
                |_| false,
            )
            .await
            .unwrap();
            assert_eq!(proofs.index().tip(), 1);
            assert_eq!(proofs.index().ordinal(&chain[2].0), Some(1));

            // The base's own record stays indexed, so a floor at the base stays servable.
            assert!(proofs.index().record(&chain[1].0).is_some());
        });
    }

    /// Any number of L-QCs can prove one history to one output.
    #[test]
    fn one_cut_entry_serves_every_l_qc_with_the_same_end() {
        deterministic::Runner::default().start(|context| async move {
            let chain = records(base(), 1);
            let history = chain[0].0;
            let mut proofs =
                TestProofs::open(context.child("proofs"), config(), base(), None, |_| false)
                    .await
                    .unwrap();
            let proof = prove(history);
            assert!(proofs.insert_lqc(&proof, None));
            assert!(proofs.insert_record(history, View::zero(), chain[0].1.clone()));
            let entry = |lqc, height| CutEntry {
                lqc,
                boundary: vec![tip(0, height), tip(1, 1)],
            };
            let other = CertificateId::new(Sha256::hash(&[b"other"]));
            assert!(proofs.insert_cut(history, entry(proof.id(), 1)));
            for _ in 0..2 {
                assert!(!proofs.insert_cut(history, entry(other, 1)));
                flush(&mut proofs).await;
                assert_eq!(proofs.pending_cuts(), 0);
            }
            assert!(proofs.insert_cut(history, entry(other, 2)));
        });
    }

    /// A prune can drop an L-QC whose cut entry is not durable yet.
    #[test]
    fn a_cut_entry_goes_with_the_l_qc_it_belongs_to() {
        for crash in [false, true] {
            deterministic::Runner::default().start(|context| async move {
                let chain = records(base(), 2);
                let mut proofs =
                    TestProofs::open(context.child("first"), config(), base(), None, |_| false)
                        .await
                        .unwrap();
                let [early, late] = [0, 1].map(|at| prove(chain[at].0));
                for (proof, (commitment, record)) in [&early, &late].into_iter().zip(&chain) {
                    assert!(proofs.insert_lqc(proof, None));
                    assert!(proofs.insert_record(*commitment, View::zero(), record.clone()));
                }
                flush(&mut proofs).await;

                // The entry is queued, and then the prune drops its L-QC and reclaims the segment.
                let cut = CutEntry {
                    lqc: early.id(),
                    boundary: vec![tip(0, 1), tip(1, 1)],
                };
                assert!(proofs.insert_cut(chain[0].0, cut));
                let floor = Some(late.id());
                proofs.rebase(chain[1].0, floor, |_| false);
                assert!(proofs.index().lqc(&early.id()).is_none());
                let job = proofs.start_reclaim().unwrap();
                proofs.finish(job.run().await.unwrap());
                flush(&mut proofs).await;
                if crash {
                    drop(proofs);
                    proofs = TestProofs::open(
                        context.child("second"),
                        config(),
                        chain[1].0,
                        floor,
                        |_| false,
                    )
                    .await
                    .unwrap();
                    assert!(proofs.index().lqc(&early.id()).is_none());
                }
                assert!(proofs.index().newest_cut(u64::MAX, None).is_none());
            });
        }
    }

    #[test]
    fn reinserting_a_known_record_updates_its_view() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let mut proofs =
                TestProofs::open(context.child("first"), config(), base(), None, |_| false)
                    .await
                    .unwrap();
            let chain = records(base(), 2);
            let unproven = records(Sha256::hash(&[b"unproven"]), 3);

            // A floor L-QC at view 9 on chain[0].
            let floor_proof = prove(chain[0].0);
            let floor_id = floor_proof.id();
            assert!(proofs.insert_record(chain[0].0, View::new(9), chain[0].1.clone()));
            assert!(proofs.insert_lqc(&floor_proof, None));

            // 1. Durable record: stored with view 0, then updated to view 12 after flush.
            assert!(proofs.insert_record(unproven[0].0, View::zero(), unproven[0].1.clone()));
            // 2. Queued record: stored with view 0, then updated to view 13 before append starts.
            assert!(proofs.insert_record(unproven[1].0, View::zero(), unproven[1].1.clone()));
            assert!(!proofs.insert_record(unproven[1].0, View::new(13), unproven[1].1.clone()));
            flush(&mut proofs).await;
            assert!(!proofs.insert_record(unproven[0].0, View::new(12), unproven[0].1.clone()));

            // 3. Uncut record: appended with view 0, then updated to view 14 before mark_durable.
            assert!(proofs.insert_record(unproven[2].0, View::zero(), unproven[2].1.clone()));
            let append = proofs.start_append().unwrap();
            proofs.finish(append.run().await.unwrap());
            assert!(!proofs.insert_record(unproven[2].0, View::new(14), unproven[2].1.clone()));
            flush(&mut proofs).await;

            assert_eq!(
                proofs.index().record(&unproven[0].0).unwrap().view,
                View::new(12)
            );
            assert_eq!(
                proofs.index().record(&unproven[1].0).unwrap().view,
                View::new(13)
            );
            assert_eq!(
                proofs.index().record(&unproven[2].0).unwrap().view,
                View::new(14)
            );

            // Rebasing to the view-9 floor must retain all three newer records.
            proofs.rebase(chain[0].0, Some(floor_id), |_| false);
            assert!(proofs.index().record(&unproven[0].0).is_some());
            assert!(proofs.index().record(&unproven[1].0).is_some());
            assert!(proofs.index().record(&unproven[2].0).is_some());
        });
    }

    #[test]
    fn detached_lqc_never_indexes_a_cut_entry() {
        let chain = records(base(), 2);
        let mut index = Index::new(base());
        store(&mut index, &chain, 0);
        let (early, early_entry) = lqc(b"early", chain[0].0, 1, 10);
        let (late, late_entry) = lqc(b"late", chain[1].0, 2, 11);
        assert!(index.insert_lqc(early, early_entry).unwrap());
        assert!(index.insert_lqc(late, late_entry).unwrap());

        // Rebase past early while keeping it only because a payment block names it.
        index.rebase(chain[1].0, Some(View::new(2)), |id| *id == early);
        assert!(index.lqc(&early).is_some());
        assert!(index.ordinal(&chain[0].0).is_none());

        // A late cut entry for the detached L-QC must be rejected so it is not left orphaned.
        assert!(!index.insert_cut(
            1,
            CutRow {
                lqc: early,
                history: chain[0].0,
                stored: stored(20),
            },
        ));
        assert!(index.cut_of(&early).is_none());
    }

    #[test]
    fn newest_cut_orders_same_index_entries_by_ordinal_and_view() {
        let chain = records(base(), 4);
        let mut index = Index::new(base());
        store(&mut index, &chain, 0);

        let (v0, v0_entry) = lqc(b"v0", chain[0].0, 1, 10);
        let (v1, v1_entry) = lqc(b"v1", chain[1].0, 2, 11);
        let (v2, v2_entry) = lqc(b"v2", chain[2].0, 3, 12);
        let (v3, v3_entry) = lqc(b"v3", chain[3].0, 4, 13);
        let (v1_alt, v1_alt_entry) = lqc(b"v1-alt", chain[1].0, 2, 14);
        for (id, proof) in [
            (v0, v0_entry),
            (v1, v1_entry),
            (v2, v2_entry),
            (v3, v3_entry),
            (v1_alt, v1_alt_entry),
        ] {
            assert!(index.insert_lqc(id, proof).unwrap());
        }

        // Index 0 closes ordinal 1; index 1 is shared by ordinals 2, 3, and 4, followed by a
        // late alternate L-QC for ordinal 2 appended at the end of the bucket.
        assert!(index.insert_cut(
            0,
            CutRow {
                lqc: v0,
                history: chain[0].0,
                stored: stored(20),
            },
        ));
        for (pos, (id, history)) in [
            (v1, chain[1].0),
            (v2, chain[2].0),
            (v3, chain[3].0),
            (v1_alt, chain[1].0),
        ]
        .into_iter()
        .enumerate()
        {
            assert!(index.insert_cut(
                1,
                CutRow {
                    lqc: id,
                    history,
                    stored: stored(21 + pos as u64),
                },
            ));
        }

        // Without an ordinal bound, index 1 selects v3 (ordinal 4) even though v1_alt appended last.
        assert_eq!(
            index.newest_cut(1, None).map(|(at, row)| (at, row.lqc)),
            Some((1, v3))
        );
        // Bounding by ordinal selects the newest admissible cut within index 1.
        assert_eq!(
            index.newest_cut(1, Some(3)).map(|(at, row)| (at, row.lqc)),
            Some((1, v2))
        );
        assert_eq!(
            index.newest_cut(1, Some(2)).map(|(at, row)| (at, row.lqc)),
            Some((1, v1.max(v1_alt)))
        );
        // When every cut at index 1 exceeds max_ordinal, fall back to index 0.
        assert_eq!(
            index.newest_cut(1, Some(1)).map(|(at, row)| (at, row.lqc)),
            Some((0, v0))
        );
        assert!(index.newest_cut(1, Some(0)).is_none());
    }

    #[test]
    fn lqcs_are_indexed_by_their_historys_ordinal_once_it_connects() {
        let chain = records(base(), 3);
        let mut index = Index::new(base());
        // An L-QC whose history is not stored yet is unconnected.
        let (late, late_entry) = lqc(b"late", chain[2].0, 9, 9);
        index.insert_lqc(late, late_entry).unwrap();
        assert_eq!(
            index.unconnected().map(|(id, _)| id).collect::<Vec<_>>(),
            vec![late]
        );
        store(&mut index, &chain, 0);

        // Connecting its history moves it to that ordinal.
        assert_eq!(index.unconnected().count(), 0);
        assert_eq!(index.connected_at(3), &[late]);

        // An L-QC of a connected history is indexed at once, and the highest ordinal stays newest.
        let (early, early_entry) = lqc(b"early", chain[0].0, 4, 4);
        index.insert_lqc(early, early_entry).unwrap();
        assert_eq!(index.connected_at(1), &[early]);
        assert_eq!(index.newest_connected(), Some((3, &[late][..])));
    }

    #[test]
    fn reindexing_keeps_the_base_record_and_drops_what_the_floor_obsoletes() {
        let chain = records(base(), 4);

        // Records stored by a repair for a newer L-QC, not yet connected to the base.
        let repair = records(Sha256::hash(&[b"ahead"]), 2);

        // The index rebuilt at open after a floor at the second record.
        let mut index = Index::new(chain[1].0);
        store(&mut index, &chain, 0);
        store(&mut index, &repair, 4);
        assert!(
            index.record(&chain[1].0).is_some(),
            "the base record must be indexed"
        );
        let (old, old_entry) = lqc(b"old", chain[0].0, 1, 10);
        let (floor, floor_entry) = lqc(b"floor", chain[1].0, 2, 11);
        let (ahead, ahead_entry) = lqc(b"ahead", repair[1].0, 5, 12);
        let (newest, newest_entry) = lqc(b"newest", chain[3].0, 4, 13);
        for (id, entry) in [
            (old, old_entry),
            (floor, floor_entry),
            (ahead, ahead_entry),
            (newest, newest_entry),
        ] {
            index.insert_lqc(id, entry).unwrap();
        }
        assert_eq!(index.ordinal(&chain[3].0), Some(2));

        let mut dropped = index.drop_obsolete(Some(View::new(2)), |_| false);
        dropped.sort_unstable();

        // Dropped are the record below the base and the L-QC on it. The repair and its target
        // stay.
        assert_eq!(dropped, vec![0, 10]);
        assert!(index.lqc(&old).is_none());
        assert!(index.lqc(&floor).is_some());
        assert!(index.lqc(&ahead).is_some());
        assert!(index.record(&repair[0].0).is_some());
        assert!(index.record(&repair[1].0).is_some());
    }

    #[cfg(feature = "arbitrary")]
    mod conformance {
        use super::*;
        use crate::multimmit::types::arbitrary_codec_config;
        use arbitrary::{Arbitrary, Unstructured};
        use commonware_codec::{
            Decode as _, DecodeExt as _, Encode as _, conformance::generate_value,
        };
        use commonware_conformance::Conformance;
        use commonware_cryptography_fn_dsa::FnDsa1024;

        type TestPart = Part<FnDsa<FnDsa1024>, Sha256Digest>;

        impl<'a> Arbitrary<'a> for Row<Sha256Digest> {
            fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
                let kind = match u.int_in_range(0..=2u8)? {
                    0 => Kind::Lqc,
                    1 => Kind::Record,
                    _ => Kind::Cut,
                };
                Ok(Self {
                    kind,
                    key: u.arbitrary()?,
                    link: u.arbitrary()?,
                    number: u.arbitrary()?,
                    offset: u.arbitrary()?,
                    size: u.arbitrary()?,
                })
            }
        }

        impl<'a> Arbitrary<'a> for TestPart {
            fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
                Ok(match u.int_in_range(0..=2u8)? {
                    0 => Self::Lqc(Arc::new(Artifact::Lqc(u.arbitrary()?))),
                    1 => Self::Record(Arc::new(u.arbitrary()?)),
                    _ => {
                        let boundary = (0..arbitrary_codec_config().chains())
                            .map(|chain| {
                                Ok(BlockRef::new(
                                    ChainId::new(chain as u32),
                                    u.arbitrary()?,
                                    u.arbitrary()?,
                                ))
                            })
                            .collect::<arbitrary::Result<_>>()?;
                        Self::Cut(Arc::new(CutEntry {
                            lqc: u.arbitrary()?,
                            boundary,
                        }))
                    }
                })
            }
        }

        struct RowConformance;

        impl Conformance for RowConformance {
            async fn commit(seed: u64) -> Vec<u8> {
                let row = generate_value::<Row<Sha256Digest>>(seed);
                let encoded = row.encode();
                assert_eq!(Row::decode(encoded.clone()).unwrap(), row);
                encoded.to_vec()
            }
        }

        struct PartConformance;

        impl Conformance for PartConformance {
            async fn commit(seed: u64) -> Vec<u8> {
                let part = generate_value::<TestPart>(seed);
                let encoded = part.encode();
                assert_eq!(
                    TestPart::decode_cfg(encoded.clone(), &arbitrary_codec_config()).unwrap(),
                    part
                );
                encoded.to_vec()
            }
        }

        commonware_conformance::conformance_tests! {
            RowConformance => 256,
            PartConformance => 128,
        }
    }
}
