//! Serve peer requests from data Marshal already holds.
//!
//! The owner locates the requested parts. A worker reads snapshots and encodes the reply.
//! If a segment needs to open or a write is still pending, the owner parks the request and
//! retries as storage makes progress. Only a parked request opens a segment, so the parking limit
//! bounds the opens peers cause. A reply with a first item ends at the first segment that is not
//! open. The owner drops requests for missing data without starting a fetch.

use super::{Event, Fatal, Ledger};
use crate::{
    Reporter,
    multimmit::{
        marshal::{
            input::Request,
            store::{
                blocks::{Block, Stream},
                log::Reader,
                proofs::{Part, Stored},
            },
            types::{LqcVerifier, Update},
            wire::{self, Key, Records},
        },
        scheme::Scheme,
        types::{BlockRef, Body, CertificateId, LqcProof, TipRecord, TransactionBlock},
    },
};
use bytes::Bytes;
use commonware_codec::{EncodeSize as _, FixedSize as _, Write as _};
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
    /// Park the request until the first item it needs can be read.
    Park(Awaited),
    /// Reply at once with these bytes.
    Reply(Bytes),
    /// Read and encode the response on another task.
    Read(BoxFuture<'static, Result<Bytes, Fatal>>),
}

/// Where a held item that cannot be read yet is stored.
enum Awaited {
    Block(Stream, u64),
    Part(Stored),
    /// A cut that is not durable yet will index it.
    Cut,
}

/// The durable L-QC chosen to answer a `Proofs` request.
struct ServedProof<D: Digest> {
    id: CertificateId<D>,
    history: D,
    strength: Option<u64>,
}

/// Where one served value comes from.
enum Source<E: Context, V: commonware_codec::CodecShared> {
    Held(V),
    Read(Reader<E, V>, (u64, u32)),
}

impl<E: Context, V: commonware_codec::CodecShared> Source<E, V> {
    async fn get(self) -> Result<V, Fatal> {
        match self {
            Self::Held(value) => Ok(value),
            Self::Read(reader, (offset, size)) => {
                reader.get(offset, size).await.map_err(Fatal::from)
            }
        }
    }
}

impl<E: Context, S: Scheme, D: Digest> Source<E, Part<S, D>> {
    async fn read_record(self) -> Result<Arc<TipRecord<D>>, Fatal> {
        let Part::Record(record) = self.get().await? else {
            return Err(Fatal::Safety("a stored part has the wrong kind"));
        };
        Ok(record)
    }

    async fn read_proof(self, id: CertificateId<D>) -> Result<LqcProof<S, D>, Fatal> {
        self.get()
            .await?
            .into_proof(id)
            .ok_or_else(|| Fatal::Safety("a stored L-QC part is not an L-QC"))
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
        self.serve(request);
    }

    /// Answers a request that a serving slot is free for.
    fn serve(&mut self, request: Request<H::Digest>) {
        let Request { key, reply } = request;
        let plan = match key {
            Key::Blocks { head, len } => self.plan_blocks(head, len),
            Key::Records { before, len } => self.plan_records(before, len),
            Key::Proofs { after } => self.plan_proof(after),
            Key::Lqc { id } => self.plan_lqc(id),
        };
        let job = match plan {
            Plan::Drop => return,
            Plan::Park(awaited) => return self.park(Request { key, reply }, awaited),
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
            return self.blocks.index().get(head).map_or(Plan::Drop, |held| {
                Plan::Park(Awaited::Block(held.stream, held.position))
            });
        }

        // Encode each block as it is read, so the task holds one beside the response.
        Plan::Read(Box::pin(async move {
            let count = sources.len();
            let mut buf = Vec::with_capacity(count.encode_size() + bytes as usize);
            count.write(&mut buf);
            for source in sources {
                source.get().await?.write(&mut buf);
            }
            Ok(buf.into())
        }))
    }

    fn plan_records(&mut self, before: H::Digest, len: NonZeroU16) -> Plan {
        let budget = self.limits.max_response_bytes.get() as u64;
        let index = self.proofs.index();
        let Some(newest) = index.record(&before).copied() else {
            // A cut that is not durable yet will index it.
            if self.proofs.pending_record(&before) {
                return Plan::Park(Awaited::Cut);
            }

            // A prune or floor install drops older history, so answer `Pruned` for a record
            // that is neither stored nor connected.
            if self.meta.durable().floor.is_some() && index.ordinal(&before).is_none() {
                let pruned = wire::encode(&Records::<H::Digest>::Pruned);
                return Plan::Reply(pruned);
            }
            return Plan::Drop;
        };
        let mut sources = Vec::new();
        let mut bytes = 0u64;
        let mut cursor = before;
        for _ in 0..len.get() {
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
                None => match self.stored_source(entry.stored) {
                    Some(source) => source,
                    None => break,
                },
            };
            bytes += size;
            sources.push(source);
            cursor = entry.parent;
        }
        if sources.is_empty() {
            return Plan::Park(Awaited::Part(newest.stored));
        }

        // Encode each record as it is read, so the task holds one beside the response.
        Plan::Read(Box::pin(async move {
            let count = sources.len();
            let mut buf = Vec::with_capacity(1 + count.encode_size() + bytes as usize);
            Records::<H::Digest>::write_prefix(count, &mut buf);
            for source in sources {
                source.read_record().await?.write(&mut buf);
            }
            Ok(buf.into())
        }))
    }

    fn plan_proof(&mut self, after: Option<(H::Digest, u64)>) -> Plan {
        let index = self.proofs.index();
        let served = match after {
            Some(_) => self.served_proof(),
            None => self.proofs.closing().and_then(|id| {
                Some(ServedProof {
                    id,
                    history: index.lqc(&id)?.history,
                    strength: None,
                })
            }),
        };
        let Some(ServedProof {
            id,
            history,
            strength,
        }) = served
        else {
            return Plan::Drop;
        };
        if let Some((after_history, after_end)) = after
            && after_history == history
            && strength.is_some_and(|strength| strength <= after_end)
        {
            // An empty value says that this node proves no more than the requester already has.
            return Plan::Reply(Bytes::new());
        }
        let lqc = match self.lqc_source(id) {
            Ok(lqc) => lqc,
            Err(plan) => return plan,
        };
        let record = match self.records.get(&history) {
            Some(record) => Source::Held(Part::Record(Arc::clone(record))),
            None => {
                let Some(entry) = self.proofs.index().record(&history).copied() else {
                    return Plan::Drop;
                };
                let Some(source) = self.stored_source(entry.stored) else {
                    return Plan::Park(Awaited::Part(entry.stored));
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
        let lqc = match self.lqc_source(id) {
            Ok(lqc) => lqc,
            Err(plan) => return plan,
        };
        Plan::Read(Box::pin(async move {
            Ok(wire::encode(lqc.read_proof(id).await?.lqc()))
        }))
    }

    /// Returns the L-QC that answers a `Proofs` request naming a history, and its leader history:
    /// the one the order aims at, or else the newest durable one at the highest connected ordinal.
    ///
    /// It covers everything between the history the peer names and its own, which the peer then
    /// walks. A peer behind our pruning floor learns from that walk that it needs a floor install.
    fn served_proof(&self) -> Option<ServedProof<H::Digest>> {
        if let Some(target) = &self.target
            && self.proofs.index().lqc(&target.id).is_some()
        {
            return Some(ServedProof {
                id: target.id,
                history: target.history,
                strength: Some(target.strength),
            });
        }
        let index = self.proofs.index();
        let (ordinal, ids) = index.newest_connected()?;
        let newest = ids
            .iter()
            .max_by_key(|id| index.lqc(id).map(|entry| entry.view))?;
        Some(ServedProof {
            id: *newest,
            history: index.at(ordinal)?,
            strength: None,
        })
    }

    /// Keeps a request whose data cannot be read yet, while there is room, and opens the segment
    /// it waits for.
    ///
    /// An open counts against its own limit until it completes, whoever still waits for it. A
    /// request that finds no room for its open gets one when an earlier open completes.
    fn park(&mut self, request: Request<H::Digest>, awaited: Awaited) {
        if self.parked.len() >= self.limits.max_serving.get() {
            self.parked.retain(|request| !request.reply.is_closed());
        }
        if self.parked.len() >= self.limits.max_serving.get() {
            self.metrics.serve_dropped.inc();
            return;
        }
        self.parked.push(request);
        if self.opening >= self.limits.max_serving.get() {
            return;
        }
        match awaited {
            Awaited::Block(stream, position) => {
                if let Some(open) = self.blocks.start_open(stream, position) {
                    self.opening += 1;
                    self.spawn("open_blocks", open.run(), move |opened| {
                        Event::OpenedBlocks(stream, opened)
                    });
                }
            }
            Awaited::Cut => {}
            Awaited::Part(stored) => {
                if let Some(open) = self.proofs.start_open(stored) {
                    self.opening += 1;
                    self.spawn("open_proofs", open.run(), Event::OpenedProofs);
                }
            }
        }
    }

    /// Retries the parked requests, after storage progressed or a serving slot freed. They keep
    /// their places while every slot is taken.
    pub(super) fn retry_parked(&mut self) {
        for request in std::mem::take(&mut self.parked) {
            if request.reply.is_closed() {
                continue;
            }
            if self.serving < self.limits.max_serving.get() {
                self.serve(request);
            } else {
                self.parked.push(request);
            }
        }
    }

    /// Returns where a held block can be read for serving, if it can be read now.
    fn block_source(
        &mut self,
        block: crate::multimmit::types::BlockRef<H::Digest>,
    ) -> Option<Source<E, Block<H, B>>> {
        if let Some(body) = self.hot.get(block) {
            return Some(Source::Held(Arc::clone(body)));
        }
        let held = self.blocks.index().get(block)?;
        let location = held.location();
        let reader = self.blocks.reader(held.stream, held.position)?;
        Some(Source::Read(reader, location))
    }

    /// Returns where a stored part can be read for serving, if it can be read now.
    fn stored_source(&mut self, stored: Stored) -> Option<Source<E, Part<S, H::Digest>>> {
        let reader = self.proofs.reader(stored)?;
        Some(Source::Read(reader, stored.location))
    }

    /// Returns where an L-QC can be read for serving, or what to do with a request for it when it
    /// cannot be read now.
    fn lqc_source(
        &mut self,
        id: CertificateId<H::Digest>,
    ) -> Result<Source<E, Part<S, H::Digest>>, Plan> {
        if let Some(proof) = self.lqcs.get(&id) {
            return Ok(Source::Held(Part::Lqc(Arc::clone(proof.artifact()))));
        }
        let Some(entry) = self.proofs.index().lqc(&id).copied() else {
            return Err(Plan::Drop);
        };
        self.stored_source(entry.stored)
            .ok_or(Plan::Park(Awaited::Part(entry.stored)))
    }
}
