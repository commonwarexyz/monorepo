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
    /// Stored L-QCs whose leader history is not connected, by view.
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

    /// Returns the stored L-QCs whose leader history is connected at an ordinal of at least
    /// `from`, grouped by that ordinal in ascending order.
    pub(crate) fn connected_from(
        &self,
        from: u64,
    ) -> impl DoubleEndedIterator<Item = (u64, &[CertificateId<D>])> {
        self.by_ordinal
            .range(from..)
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

    /// Returns the stored cut entries closing output indices at most `at`, newest first.
    pub(crate) fn cuts_at_most(&self, at: u64) -> impl Iterator<Item = (u64, &CutRow<D>)> {
        self.cuts
            .range(..=at)
            .rev()
            .flat_map(|(index, rows)| rows.iter().map(move |row| (*index, row)))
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

    /// Indexes a record, connecting what it completes when an L-QC already proves it.
    ///
    /// Returns the commitments newly connected, oldest first, or `None` when the record is
    /// already indexed. The base's own record is indexed but connects nothing, since the base is
    /// connected by definition.
    fn insert_record(
        &mut self,
        commitment: D,
        entry: RecordEntry<D>,
    ) -> Result<Option<Vec<D>>, Fork> {
        if self.records.contains_key(&commitment) {
            return Ok(None);
        }
        self.records.insert(commitment, entry);
        let proven =
            self.by_history.contains_key(&commitment) || self.successors.contains_key(&commitment);
        if !proven || commitment == self.base {
            return Ok(Some(Vec::new()));
        }
        self.prove(commitment).map(Some)
    }

    /// Follows the proven `commitment` back through stored records and connects them once they
    /// reach the chain, returning the commitments newly connected, oldest first.
    ///
    /// The walk ends at the first link proven before, so each record is visited once.
    fn prove(&mut self, commitment: D) -> Result<Vec<D>, Fork> {
        let mut cursor = commitment;
        while !self.ordinals.contains_key(&cursor) {
            let Some(record) = self.records.get(&cursor) else {
                return Ok(Vec::new());
            };
            match self.successors.insert(record.parent, cursor) {
                Some(known) if known != cursor => return Err(Fork),
                Some(_) => return Ok(Vec::new()),
                None => cursor = record.parent,
            }
        }
        Ok(self.connect_from(cursor))
    }

    /// Connects the proven descendants of the connected `from`.
    fn connect_from(&mut self, from: D) -> Vec<D> {
        let mut connected = Vec::new();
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
            connected.push(next);
            cursor = next;
        }
        connected
    }

    /// Indexes an L-QC and connects the records it proves, returning the commitments newly
    /// connected, oldest first, or `None` when the L-QC is already indexed.
    fn insert_lqc(
        &mut self,
        id: CertificateId<D>,
        entry: LqcEntry<D>,
    ) -> Result<Option<Vec<D>>, Fork> {
        if self.lqcs.contains_key(&id) {
            return Ok(None);
        }
        self.lqcs.insert(id, entry);
        self.by_history.entry(entry.history).or_default().push(id);
        if let Some(ordinal) = self.ordinals.get(&entry.history) {
            self.by_ordinal.entry(*ordinal).or_default().push(id);
            return Ok(Some(Vec::new()));
        }
        self.unconnected.insert((entry.view, id));
        self.prove(entry.history).map(Some)
    }

    /// Rebuilds the L-QC indexes by connection after the connected chain changed wholesale.
    fn reindex_lqcs(&mut self) {
        self.by_ordinal.clear();
        self.unconnected.clear();
        for (id, entry) in &self.lqcs {
            match self.ordinals.get(&entry.history) {
                Some(ordinal) => self.by_ordinal.entry(*ordinal).or_default().push(*id),
                None => {
                    self.unconnected.insert((entry.view, *id));
                }
            }
        }
    }

    /// Indexes a cut entry, returning whether its L-QC had none yet.
    fn insert_cut(&mut self, index: u64, row: CutRow<D>) -> bool {
        if self.cut_of.contains_key(&row.lqc) {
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
    fn rebase(&mut self, base: D, floor_view: Option<View>) -> Vec<u64> {
        self.first = self.ordinal(&base).unwrap_or(self.tip() + 1);
        self.base = base;
        self.chain.clear();
        self.ordinals = HashMap::from([(base, self.first)]);
        self.connect_from(base);
        self.drop_obsolete(floor_view)
    }

    /// Drops every part the base makes obsolete, returning their log positions:
    ///
    /// - L-QCs whose leader history is not connected, unless newer than the floor's L-QC (a
    ///   repair may still connect them), and their cut entries.
    /// - records that are not connected, unless they are newer than the floor's L-QC (an L-QC may
    ///   still prove them) or a kept L-QC's history reaches them through parent links (a repair
    ///   in progress).
    fn drop_obsolete(&mut self, floor_view: Option<View>) -> Vec<u64> {
        let mut dropped = Vec::new();
        let ordinals = &self.ordinals;
        let mut gone = HashSet::new();
        self.lqcs.retain(|id, entry| {
            let keep = ordinals.contains_key(&entry.history)
                || floor_view.is_none_or(|floor| entry.view > floor);
            if !keep {
                dropped.push(entry.stored.position);
                gone.insert(*id);
            }
            keep
        });
        let mut reached = HashSet::new();
        for entry in self.lqcs.values() {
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

/// What a durable cut added to the index.
pub(crate) struct Indexed<D: Digest> {
    /// The records it connected, oldest first.
    pub(crate) connected: Vec<D>,
    /// The L-QCs it covers.
    pub(crate) lqcs: Vec<CertificateId<D>>,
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
    /// Keys of records and L-QCs queued or not yet durable.
    pending: HashSet<D>,
    /// Highest view reported for a pending record after it was queued.
    record_views: HashMap<D, View>,
    /// L-QCs whose cut entries are queued or not yet durable.
    pending_cuts: HashSet<CertificateId<D>>,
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
            if indexed.is_none() {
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
        for position in index.drop_obsolete(floor_view) {
            log.release(position);
        }
        Ok(Self {
            index,
            log,
            closing,
            queued: Vec::new(),
            uncut: VecDeque::new(),
            pending: HashSet::new(),
            record_views: HashMap::new(),
            pending_cuts: HashSet::new(),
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

    /// Returns whether the part at `stored` is durable.
    pub(crate) const fn durable(&self, stored: Stored) -> bool {
        stored.position < self.log.durable()
    }

    /// Returns the position after every part stored or queued so far.
    pub(crate) const fn end(&self) -> u64 {
        self.log.next() + self.queued.len() as u64
    }

    /// Returns whether every part below `end` is durable.
    pub(crate) const fn durable_through(&self, end: u64) -> bool {
        end <= self.log.durable()
    }

    /// Returns whether a part with `key` is stored or queued.
    pub(crate) fn known(&self, key: &D) -> bool {
        self.pending.contains(key)
            || self.index.records.contains_key(key)
            || self.index.lqcs.contains_key(&CertificateId::new(*key))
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
        if self.known(&commitment) {
            if let Some(entry) = self.index.records.get_mut(&commitment) {
                entry.view = entry.view.max(view);
            } else if view > View::zero() && self.pending.contains(&commitment) {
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
        self.enqueue(commitment, row, Part::Record(record));
        true
    }

    /// Queues the L-QC of `proof`, returning whether it was new.
    pub(crate) fn insert_lqc(&mut self, proof: &LqcProof<S, D>) -> bool {
        let id = proof.id();
        if self.known(&id.get()) {
            return false;
        }
        let leader = proof.lqc().leader();
        if leader.frozen().is_some() {
            self.closing.get_or_insert(id);
        }
        let row = Row::new(Kind::Lqc, id.get(), leader.history(), leader.view().get());
        self.enqueue(id.get(), row, Part::lqc(proof));
        true
    }

    /// Queues the cut entry of the L-QC with leader history `history`, returning whether it was
    /// new.
    pub(crate) fn insert_cut(&mut self, history: D, cut: CutEntry<D>) -> bool {
        if self.index.cut_of.contains_key(&cut.lqc) || !self.pending_cuts.insert(cut.lqc) {
            return false;
        }
        let row = Row::new(Kind::Cut, cut.lqc.get(), history, cut.index());
        self.queued.push((row, Part::Cut(Arc::new(cut))));
        true
    }

    fn enqueue(&mut self, key: D, row: Row<D>, part: Part<S, D>) {
        self.pending.insert(key);
        self.queued.push((row, part));
    }

    /// Returns whether appends no started cut covers exist.
    pub(crate) fn dirty(&self) -> bool {
        self.log.dirty()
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

    /// Indexes the parts below `end`, which a cut made durable.
    ///
    /// Nothing is indexed earlier. A record connects the ones above it, and delivery acknowledges
    /// what is connected, so a connection a crash can undo would leave an acknowledgement that the
    /// recovered index does not reach.
    pub(crate) fn mark_durable(&mut self, end: u64) -> Result<Indexed<D>, Error> {
        self.log.mark_durable(end);
        let mut indexed = Indexed {
            connected: Vec::new(),
            lqcs: Vec::new(),
        };
        let durable = self.log.durable();
        while let Some((position, mut row)) =
            self.uncut.pop_front_if(|(position, _)| *position < durable)
        {
            if row.kind == Kind::Cut {
                self.pending_cuts.remove(&CertificateId::new(row.key));
            } else {
                self.pending.remove(&row.key);
                if row.kind == Kind::Record
                    && let Some(view) = self.record_views.remove(&row.key)
                {
                    row.number = row.number.max(view.get());
                }
            }
            match index_row(&mut self.index, position, &row)
                .map_err(|_| Error::Inconsistent("finalized history forked"))?
            {
                Some(newly) => {
                    if row.kind == Kind::Lqc {
                        indexed.lqcs.push(CertificateId::new(row.key));
                    }
                    indexed.connected.extend(newly);
                }

                // A row indexed already is a duplicate.
                None => self.log.release(position),
            }
        }
        Ok(indexed)
    }

    /// Moves the base to the connected `base`, the history of the L-QC `floor`, and releases
    /// everything it drops.
    ///
    /// The caller persists the new base first, so a crash cannot resurrect what is dropped here.
    pub(crate) fn rebase(&mut self, base: D, floor: Option<CertificateId<D>>) -> Result<(), Error> {
        let floor_view = floor
            .and_then(|floor| self.index.lqc(&floor))
            .map(|entry| entry.view);
        let dropped = self.index.rebase(base, floor_view);
        for position in dropped {
            self.log.release(position);
        }
        Ok(())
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

/// Indexes one stored row, returning the records it connected, or `None` when the row duplicates
/// an indexed part.
fn index_row<D: Digest>(
    index: &mut Index<D>,
    position: u64,
    row: &Row<D>,
) -> Result<Option<Vec<D>>, Fork> {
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
        Kind::Cut => Ok(index
            .insert_cut(
                row.number,
                CutRow {
                    lqc: CertificateId::new(row.key),
                    history: row.link,
                    stored,
                },
            )
            .then(Vec::new)),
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

    /// Indexes `chain` from `position` on, returning the records it connected.
    fn store(index: &mut Index<D>, chain: &[(D, Arc<TipRecord<D>>)], position: u64) -> Vec<D> {
        (position..)
            .zip(chain)
            .flat_map(|(position, (commitment, record))| {
                index
                    .insert_record(*commitment, entry(record.parent(), position))
                    .unwrap()
                    .unwrap()
            })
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
            let mut connected = store(&mut index, &chain[..before], 0);
            assert!(connected.is_empty());
            connected.extend(index.insert_lqc(id, proof).unwrap().unwrap());
            connected.extend(store(&mut index, &chain[before..], 0));

            // The last arrival connects the whole chain, oldest first.
            assert_eq!(connected, expected);
            assert_eq!(index.tip(), 4);
            assert_eq!(index.at(0), Some(base()));
            for (ordinal, commitment) in (1..).zip(&expected) {
                assert_eq!(index.ordinal(commitment), Some(ordinal));
                assert_eq!(index.at(ordinal), Some(*commitment));
            }

            // Re-inserting indexes nothing.
            let (first, record) = &chain[3];
            assert_eq!(
                index
                    .insert_record(*first, entry(record.parent(), 9))
                    .unwrap(),
                None
            );
            assert_eq!(index.insert_lqc(id, proof).unwrap(), None);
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
            assert!(store(&mut index, early, 0).is_empty());
            let (id, entry) = lqc(b"proof", chain[1].0, 2, 2);
            let mut connected = index.insert_lqc(id, entry).unwrap().unwrap();
            connected.extend(store(&mut index, late, 3));
            assert_eq!(connected, commitments(&chain));
            assert_eq!(index.tip(), 2);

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
        let mut dropped = index.rebase(chain[1].0, Some(View::new(2)));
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
        assert_eq!(
            index.cuts_at_most(10).map(|(at, _)| at).collect::<Vec<_>>(),
            vec![5]
        );

        // Records keep connecting above the new base.
        assert_eq!(index.tip(), 4);
        let (id, entry) = lqc(b"next", next[0].0, 5, 21);
        assert_eq!(index.insert_lqc(id, entry).unwrap(), Some(vec![next[0].0]));
        assert_eq!(index.tip(), 5);

        // A base that is not connected starts a fresh range above every ordinal used so far.
        let unrelated = records(Sha256::hash(&[b"elsewhere"]), 2);
        store(&mut index, &unrelated, 30);
        let (id, entry) = lqc(b"jump", unrelated[1].0, 9, 32);
        index.insert_lqc(id, entry).unwrap();
        let mut dropped = index.rebase(unrelated[0].0, Some(View::new(8)));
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

    /// Appends every queued part and cuts it durably, returning the records connected.
    async fn flush(proofs: &mut TestProofs) -> Vec<D> {
        while let Some(job) = proofs.start_append() {
            let Finished::Appended = proofs.finish(job.run().await.unwrap()) else {
                panic!("the append must return Finished::Appended");
            };
        }
        let Some(job) = proofs.start_cut().unwrap() else {
            return Vec::new();
        };
        let Finished::Cut(durability) = proofs.finish(job.run().await.unwrap()) else {
            panic!("the cut must return Finished::Cut");
        };
        let end = durability.await.unwrap();
        proofs.mark_durable(end).unwrap().connected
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
            let mut proofs = TestProofs::open(context, config(), base(), None)
                .await
                .unwrap();
            proofs.insert_lqc(&prove(chain[2].0));
            for (commitment, record) in [&chain[0], &chain[2]] {
                proofs.insert_record(*commitment, View::zero(), record.clone());
            }
            assert!(flush(&mut proofs).await.is_empty());

            // The record that fills the gap is stored, but its cut has not started.
            proofs.insert_record(chain[1].0, View::zero(), chain[1].1.clone());
            let append = proofs.start_append().unwrap();
            proofs.finish(append.run().await.unwrap());
            assert!(proofs.known(&chain[1].0));
            assert_eq!(proofs.index().ordinal(&chain[0].0), None);
            assert_eq!(flush(&mut proofs).await, commitments(&chain));
        });
    }

    #[test]
    fn parts_survive_reopen_and_reconnect() {
        deterministic::Runner::default().start(|context| async move {
            let chain = records(base(), 3);
            let mut proofs = TestProofs::open(context.child("first"), config(), base(), None)
                .await
                .unwrap();

            // Records stored newest first connect once flushed, and duplicates are refused.
            let proof = prove(chain[2].0);
            assert!(proofs.insert_lqc(&proof));
            assert!(!proofs.insert_lqc(&proof));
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
            let connected = flush(&mut proofs).await;
            assert_eq!(connected, commitments(&chain));
            let entry = *proofs.index().record(&chain[1].0).unwrap();
            assert!(proofs.durable(entry.stored));
            assert_eq!(
                read(&mut proofs, entry.stored).await,
                Part::Record(chain[1].1.clone())
            );
            drop(proofs);

            // Reopening rebuilds the chain and the cut entry from rows alone.
            let mut proofs = TestProofs::open(context.child("second"), config(), base(), None)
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
            proofs.rebase(chain[1].0, Some(lqc)).unwrap();
            assert!(proofs.index().record(&chain[0].0).is_none());
            if let Some(job) = proofs.start_reclaim() {
                proofs.finish(job.run().await.unwrap());
            }
            drop(proofs);
            let proofs = TestProofs::open(context.child("third"), config(), chain[1].0, Some(lqc))
                .await
                .unwrap();
            assert_eq!(proofs.index().tip(), 1);
            assert_eq!(proofs.index().ordinal(&chain[2].0), Some(1));

            // The base's own record stays indexed, so a floor at the base stays servable.
            assert!(proofs.index().record(&chain[1].0).is_some());
        });
    }

    #[test]
    fn reinserting_a_known_record_updates_its_view() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let mut proofs = TestProofs::open(context.child("first"), config(), base(), None)
                .await
                .unwrap();
            let chain = records(base(), 2);
            let unproven = records(Sha256::hash(&[b"unproven"]), 3);

            // A floor L-QC at view 9 on chain[0].
            let floor_proof = prove(chain[0].0);
            let floor_id = floor_proof.id();
            assert!(proofs.insert_record(chain[0].0, View::new(9), chain[0].1.clone()));
            assert!(proofs.insert_lqc(&floor_proof));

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
            proofs.rebase(chain[0].0, Some(floor_id)).unwrap();
            assert!(proofs.index().record(&unproven[0].0).is_some());
            assert!(proofs.index().record(&unproven[1].0).is_some());
            assert!(proofs.index().record(&unproven[2].0).is_some());
        });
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

        // An L-QC of a connected history is indexed at once, and levels come in ordinal order.
        let (early, early_entry) = lqc(b"early", chain[0].0, 4, 4);
        index.insert_lqc(early, early_entry).unwrap();
        assert_eq!(
            index
                .connected_from(0)
                .map(|(ordinal, ids)| (ordinal, ids.to_vec()))
                .collect::<Vec<_>>(),
            vec![(1, vec![early]), (3, vec![late])]
        );
        assert_eq!(index.connected_from(2).count(), 1);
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

        let mut dropped = index.drop_obsolete(Some(View::new(2)));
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
