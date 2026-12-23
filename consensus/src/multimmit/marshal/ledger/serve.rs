//! Serve peer requests from data Marshal already holds.
//!
//! The owner locates the requested parts. A worker reads snapshots and encodes the reply.
//! If a segment needs to open or a write is still pending, the owner parks the request and
//! retries as storage makes progress. It drops requests for missing data without starting a fetch.

use super::{Event, Ledger, failed, storage};
use crate::{
    Reporter,
    multimmit::{
        marshal::{
            input::Request,
            store::{
                blocks::Block,
                log::{Access, Reader},
                proofs::{Part, Stored},
            },
            types::{Cause, Error, LqcVerifier, Update},
            wire::{self, Key, MAX_RECORDS, Records},
        },
        scheme::Scheme,
        types::{BlockRef, Body, CertificateId, LqcProof, TipRecord, TransactionBlock},
    },
};
use bytes::Bytes;
use commonware_codec::{EncodeSize as _, FixedSize as _};
use commonware_cryptography::{Digest, Hasher};
use commonware_cryptography_crc as crc32;
use commonware_resolver::Resolver;
use commonware_runtime::Spawner;
use commonware_storage::Context;
use commonware_utils::Array;
use futures::future::BoxFuture;
use std::{num::NonZeroU16, sync::Arc};

/// How the owner answers a request. It keeps the reply channel until it knows.
enum Plan {
    /// Drop the request unanswered.
    Drop,
    /// Park the request until its data can be read.
    Park,
    /// Reply at once with these bytes.
    Reply(Bytes),
    /// Read and encode the response on another task.
    Read(BoxFuture<'static, Result<Bytes, Error>>),
}

/// Where one served value comes from.
enum Source<E: Context, V: commonware_codec::CodecShared> {
    Held(V),
    Read(Reader<E, V>, (u64, u32)),
}

impl<E: Context, V: commonware_codec::CodecShared> Source<E, V> {
    async fn get(self) -> Result<V, Error> {
        match self {
            Self::Held(value) => Ok(value),
            Self::Read(reader, (offset, size)) => reader.get(offset, size).await.map_err(storage),
        }
    }
}

impl<E: Context, S: Scheme, D: Digest> Source<E, Part<S, D>> {
    async fn read_record(self) -> Result<Arc<TipRecord<D>>, Error> {
        let Part::Record(record) = self.get().await? else {
            return Err(failed(Cause::Safety("a stored part has the wrong kind")));
        };
        Ok(record)
    }

    async fn read_proof(self, id: CertificateId<D>) -> Result<LqcProof<S, D>, Error> {
        self.get()
            .await?
            .into_proof(id)
            .ok_or_else(|| failed(Cause::Safety("a stored L-QC part is not an L-QC")))
    }
}

/// Bytes a stored record carries beyond its wire encoding: its own part tag and checksum. A wire
/// response carries a single tag for the whole list.
const RECORD_OVERHEAD: u64 = (u8::SIZE + crc32::Digest::SIZE) as u64;

impl<E, H, S, B, P, R, V, A> Ledger<E, H, S, B, P, R, V, A>
where
    E: Context + Spawner,
    H: Hasher,
    S: Scheme,
    B: Body<H>,
    P: Array,
    R: Resolver<Key = Key<H::Digest>, Subscriber = ()>,
    V: LqcVerifier<H, S> + Clone,
    A: Reporter<Activity = Update<TransactionBlock<H, B>>>,
{
    /// Answers a peer request, or drops it. A request for data marshal holds but cannot read yet
    /// (its segment is opening, or its rows are not yet cut) is parked until storage progresses.
    pub(super) fn on_request(&mut self, request: Request<H::Digest>) {
        if request.reply.is_closed() {
            return;
        }
        if self.serving >= self.limits.max_serving.get() {
            self.metrics.serve_dropped.inc();
            return;
        }
        let Request { key, reply } = request;
        let plan = match key {
            Key::Blocks { head, len } => self.plan_blocks(head, len),
            Key::Records { before } => self.plan_records(before),
            Key::Proofs { after } => self.plan_proof(after),
            Key::Lqc { id } => self.plan_lqc(id),
        };
        let job = match plan {
            Plan::Drop => return,
            Plan::Park => return self.park(Request { key, reply }),
            Plan::Reply(bytes) => {
                let _ = reply.send(bytes);
                self.metrics.served.inc();
                return;
            }
            Plan::Read(job) => job,
        };
        self.serving += 1;
        self.spawn(
            "serve",
            async move {
                let bytes = job.await?;
                let _ = reply.send(bytes);
                Ok(())
            },
            Event::Served,
        );
    }

    fn plan_blocks(&mut self, head: BlockRef<H::Digest>, len: NonZeroU16) -> Plan {
        let budget = self.limits.max_response_bytes.get() as u64;
        let mut sources = Vec::new();
        let mut bytes = 0u64;
        let mut cursor = head;
        for _ in 0..len.get() {
            let Some(held) = self.blocks.index().get(cursor) else {
                break;
            };
            let size = held.encoded_len();
            let prefix = (sources.len() + 1).encode_size() as u64;
            if bytes + size + prefix > budget || size > self.limits.max_block_bytes.get() as u64 {
                if sources.is_empty() {
                    return Plan::Drop;
                }
                break;
            }
            let parent = held.header.parent_ref();
            let Some(source) = self.block_source(cursor) else {
                break;
            };
            bytes += size;
            sources.push(source);
            cursor = parent;
        }
        if sources.is_empty() {
            if self.blocks.index().get(head).is_some() {
                return Plan::Park;
            }
            return Plan::Drop;
        }
        Plan::Read(Box::pin(async move {
            let mut blocks: Vec<Block<H, B>> = Vec::with_capacity(sources.len());
            for source in sources {
                blocks.push(source.get().await?);
            }
            Ok(wire::encode_blocks::<H, B>(&blocks))
        }))
    }

    fn plan_records(&mut self, before: H::Digest) -> Plan {
        let budget = self.limits.max_response_bytes.get() as u64;
        let index = self.proofs.index();
        if index.record(&before).is_none() {
            // A cut that is not durable yet will index it.
            if self.proofs.known(&before) {
                return Plan::Park;
            }

            // A prune or floor install drops older history, so answer `Pruned` for a record
            // that is neither stored nor connected.
            if self.meta.durable().floor.is_some() && index.ordinal(&before).is_none() {
                let pruned = wire::encode(&Records::<H::Digest>::Pruned);
                return Plan::Reply(pruned);
            }
            return Plan::Drop;
        }
        let mut sources = Vec::new();
        let mut bytes = 0u64;
        let mut cursor = before;
        while sources.len() < MAX_RECORDS {
            let Some(entry) = self.proofs.index().record(&cursor).copied() else {
                break;
            };
            let size = u64::from(entry.stored.location.1).saturating_sub(RECORD_OVERHEAD);
            let prefix = 1 + (sources.len() + 1).encode_size() as u64;
            if bytes + size + prefix > budget {
                if sources.is_empty() {
                    return Plan::Drop;
                }
                break;
            }
            let source = match self.records.get(&cursor) {
                Some(record) => Source::Held(Part::Record(Arc::clone(record))),
                None => match self.part_source(entry.stored) {
                    Some(source) => source,
                    None => break,
                },
            };
            bytes += size;
            sources.push(source);
            cursor = entry.parent;
        }
        if sources.is_empty() {
            return Plan::Park;
        }
        Plan::Read(Box::pin(async move {
            let mut records: Vec<Arc<TipRecord<H::Digest>>> = Vec::with_capacity(sources.len());
            for source in sources {
                records.push(source.read_record().await?);
            }
            Ok(wire::encode(&Records::Records(records)))
        }))
    }

    fn plan_proof(&mut self, after: Option<H::Digest>) -> Plan {
        let Some((id, history)) = self.served_proof(after) else {
            return Plan::Drop;
        };
        let Some(lqc) = self.lqc_source(id) else {
            return Plan::Park;
        };
        let record = match self.records.get(&history) {
            Some(record) => Source::Held(Part::Record(Arc::clone(record))),
            None => {
                let Some(entry) = self.proofs.index().record(&history).copied() else {
                    return Plan::Drop;
                };
                let Some(source) = self.part_source(entry.stored) else {
                    return Plan::Park;
                };
                source
            }
        };
        Plan::Read(Box::pin(async move {
            let proof = lqc.read_proof(id).await?;
            let lqc = proof.lqc();
            let record = record.read_record().await?;
            let mut buf = Vec::with_capacity(lqc.encode_size() + record.encode_size());
            commonware_codec::Write::write(lqc, &mut buf);
            commonware_codec::Write::write(record.as_ref(), &mut buf);
            Ok(Bytes::from(buf))
        }))
    }

    fn plan_lqc(&mut self, id: CertificateId<H::Digest>) -> Plan {
        let Some(lqc) = self.lqc_source(id) else {
            if self.proofs.index().lqc(&id).is_some() {
                return Plan::Park;
            }
            return Plan::Drop;
        };
        Plan::Read(Box::pin(async move {
            Ok(wire::encode(lqc.read_proof(id).await?.lqc()))
        }))
    }

    /// Returns the L-QC a `Proofs` request is answered with, and its leader history.
    ///
    /// Without `after`, it is the newest durable L-QC at the highest connected ordinal. With
    /// `after`, it is the newest durable L-QC at the nearest later ordinal. When `after` is not
    /// connected but a floor is installed, the answer is the newest one.
    fn served_proof(
        &self,
        after: Option<H::Digest>,
    ) -> Option<(CertificateId<H::Digest>, H::Digest)> {
        let index = self.proofs.index();

        // If the peer is behind our pruning floor, a connected proof lets it start a
        // record walk and discover that it needs a floor install.
        let from = match after {
            Some(after) => match index.ordinal(&after) {
                Some(ordinal) => Some(ordinal.checked_add(1)?),
                None if self.meta.durable().floor.is_some() => None,
                None => return None,
            },
            None => None,
        };

        // The newest durable L-QC of an ordinal's history.
        let newest = |ids: &[CertificateId<H::Digest>]| {
            ids.iter()
                .filter_map(|id| index.lqc(id).map(|entry| (*id, *entry)))
                .filter(|(_, entry)| self.proofs.durable(entry.stored))
                .max_by_key(|(_, entry)| entry.view)
                .map(|(id, entry)| (id, entry.history))
        };
        let mut levels = index.connected_from(from.unwrap_or(0));
        match from {
            // The nearest proof.
            Some(_) => levels.find_map(|(_, ids)| newest(ids)),
            // The newest proof.
            None => levels.rev().find_map(|(_, ids)| newest(ids)),
        }
    }

    /// Keeps a request whose data cannot be read yet, while there is room.
    fn park(&mut self, request: Request<H::Digest>) {
        if self.parked.len() >= self.limits.max_serving.get() {
            self.parked.retain(|request| !request.reply.is_closed());
        }
        if self.parked.len() < self.limits.max_serving.get() {
            self.parked.push(request);
        } else {
            self.metrics.serve_dropped.inc();
        }
    }

    /// Retries the parked requests, after storage progressed.
    pub(super) fn retry_parked(&mut self) {
        for request in std::mem::take(&mut self.parked) {
            self.on_request(request);
        }
    }

    /// Returns where a held block can be read for serving.
    fn block_source(
        &mut self,
        block: crate::multimmit::types::BlockRef<H::Digest>,
    ) -> Option<Source<E, Block<H, B>>> {
        if let Some(body) = self.hot.get(block) {
            return Some(Source::Held(Arc::clone(body)));
        }
        let stream = self.blocks.index().get(block)?.stream;
        let (access, location) = self.blocks.access(block)?;
        match access {
            Access::Ready(reader) => Some(Source::Read(reader, location)),
            Access::Open(open) => {
                self.spawn("open_blocks", open.run(), move |opened| {
                    Event::OpenedBlocks(stream, opened)
                });
                None
            }
            Access::Opening | Access::Uncut => None,
        }
    }

    /// Returns where a stored part can be read for serving.
    fn part_source(&mut self, stored: Stored) -> Option<Source<E, Part<S, H::Digest>>> {
        match self.proofs.access(stored) {
            Access::Ready(reader) => Some(Source::Read(reader, stored.location)),
            Access::Open(open) => {
                self.spawn("open_proofs", open.run(), Event::OpenedProofs);
                None
            }
            Access::Opening | Access::Uncut => None,
        }
    }

    /// Returns where an L-QC can be read for serving.
    fn lqc_source(
        &mut self,
        id: CertificateId<H::Digest>,
    ) -> Option<Source<E, Part<S, H::Digest>>> {
        if let Some(proof) = self.lqcs.get(&id) {
            return Some(Source::Held(Part::Lqc(Arc::clone(proof.artifact()))));
        }
        let stored = self.proofs.index().lqc(&id)?.stored;
        self.part_source(stored)
    }
}
