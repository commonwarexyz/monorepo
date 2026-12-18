//! Keep one epoch's proofs in an append-only journal. Proofs arrive in any height
//! order, so an index of height to proof is rebuilt from the journal at open.

use super::{Context, Proof, Scheme};
use commonware_consensus::{aggregation::driver::Reader, types::Height};
use commonware_cryptography::sha256::Digest;
use commonware_runtime::buffer::paged::CacheRef;
use commonware_storage::journal::contiguous::{
    Contiguous as _, Many,
    variable::{Config, Journal},
};
use commonware_utils::{NZU16, NZU64, NZUsize, sequence::U64, sync::RwLock};
use futures::StreamExt as _;
use std::{collections::BTreeMap, convert::Infallible, num::NonZeroUsize, pin::pin, sync::Arc};

const BUFFER: NonZeroUsize = NZUsize!(1024);

pub(super) struct Archive {
    journal: Journal<Context, Proof>,
    pub(super) reader: ArchiveReader,
}

#[derive(Clone)]
pub(super) struct ArchiveReader {
    proofs: Arc<RwLock<BTreeMap<U64, Proof>>>,
}

impl Reader<Scheme, Digest> for ArchiveReader {
    type Error = Infallible;

    async fn get(&self, height: Height) -> Result<Option<Proof>, Self::Error> {
        Ok(self.proofs.read().get(&U64::from(height)).cloned())
    }
}

impl Archive {
    pub(super) async fn open(context: Context, node: usize) -> Self {
        let journal: Journal<Context, Proof> = Journal::init(
            context,
            Config {
                partition: format!("proofs-{node}"),
                items_per_section: NZU64!(4096),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(NZU16!(1024), NZUsize!(16)),
                write_buffer: BUFFER,
                replay_buffer: BUFFER,
            },
        )
        .await
        .unwrap();
        let mut proofs = BTreeMap::new();
        {
            let replay = journal
                .replay(journal.bounds(), BUFFER, Default::default())
                .await
                .unwrap();
            let mut replay = pin!(replay);
            while let Some(batch) = replay.next().await {
                for proof in batch.unwrap().items {
                    proofs.insert(U64::new(proof.item.height.get()), proof);
                }
            }
        }
        Self {
            journal,
            reader: ArchiveReader {
                proofs: Arc::new(RwLock::new(proofs)),
            },
        }
    }

    pub(super) async fn destroy(self) {
        self.journal.destroy().await.unwrap();
    }

    pub(super) fn get(&self, height: &U64) -> Option<Proof> {
        self.reader.proofs.read().get(height).cloned()
    }

    // Append the batch and sync once. A proof is visible only after the sync.
    // A crash before the sync can keep a prefix of the batch.
    pub(super) async fn commit(mut self, proofs: Vec<Proof>) -> Self {
        if proofs.is_empty() {
            return self;
        }
        (self.journal, _) = self.journal.append_many(Many::Flat(&proofs)).await.unwrap();
        self.journal = self.journal.sync().await.unwrap();
        self.reader.proofs.write().extend(
            proofs
                .into_iter()
                .map(|proof| (U64::from(proof.item.height), proof)),
        );
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Driver, EPOCH, EXACT, Runner, Vote, digest, network, proof, runner};
    use commonware_consensus::aggregation::{
        History, driver, scheme::bls12381_threshold, types::Item,
    };
    use commonware_cryptography::bls12381::primitives::variant::MinSig;
    use commonware_parallel::Sequential;
    use commonware_runtime::{Runner as _, Supervisor as _};
    use commonware_utils::non_empty;
    use futures::stream;

    const NAMESPACE: &[u8] = b"_COMMONWARE_CONSENSUS_AGGREGATION_ARCHIVE_TEST";
    const SYNCED: usize = 2;

    async fn open(context: &Context) -> Archive {
        Archive::open(context.child("archive"), 0).await
    }

    fn assert_holds(archive: &Archive, proofs: &[Proof]) {
        assert_eq!(archive.reader.proofs.read().len(), proofs.len());
        for proof in proofs {
            let key = U64::new(proof.item.height.get());
            let stored = archive.get(&key).unwrap();
            assert_eq!(stored.item, proof.item);
            assert_eq!(stored.certificate, proof.certificate);
        }
    }

    #[test]
    fn replay_rejects_archive_entries_for_another_position() {
        runner().start(|mut context| async move {
            let committee = bls12381_threshold::fixture::<MinSig, _>(&mut context, EXACT, 4);
            let peers = &committee.participants[..2];
            let oracle = network(&context, peers).await;
            let height = Height::new(1);
            let wrong_height = proof(&committee, 2);
            let mut wrong_epoch = proof(&committee, 1);
            wrong_epoch.item.epoch = EPOCH.next();
            for (index, entry) in [wrong_height, wrong_epoch].into_iter().enumerate() {
                let mut node = Driver::open(&context, &oracle, peers, index).await;
                node.archive
                    .reader
                    .proofs
                    .write()
                    .insert(height.into(), entry);
                let mut history = History::new(
                    EPOCH,
                    height..=height.next(),
                    NZUsize!(2),
                    &committee.schemes[index],
                );
                let result = node
                    .driver
                    .drive(
                        &mut history,
                        node.archive,
                        |h| Some(digest(h.get())),
                        stream::pending(),
                        History::complete,
                    )
                    .await;
                assert!(matches!(result, Err(driver::Error::Archive(h)) if h == height));
                assert!(history.missing().eq([height, height.next()]));
                assert!(history.own().next().is_none());
            }
        });
    }

    #[test]
    fn a_crash_keeps_every_synced_batch_and_a_prefix_of_the_next() {
        // Each seed draws its own fate for the writes that were not synced.
        for seed in 0..8 {
            let (proofs, state) =
                Runner::seeded(seed).start_and_recover(|mut context| async move {
                    let committee =
                        bls12381_threshold::fixture::<MinSig, _>(&mut context, NAMESPACE, 4);
                    // The second batch is larger than the write buffer.
                    let heights = (1..=20u64).rev();
                    let proofs = heights
                        .map(|height| {
                            let item = Item {
                                epoch: EPOCH,
                                height: Height::new(height),
                                digest: digest(height),
                            };
                            let votes = committee.schemes[..3]
                                .iter()
                                .map(|scheme| Vote::sign(scheme, item.clone()).unwrap())
                                .collect::<Vec<_>>();
                            Proof::from_acks(&committee.verifier, non_empty![@&votes], &Sequential)
                                .unwrap()
                        })
                        .collect::<Vec<_>>();
                    let archive = open(&context).await;
                    let archive = archive.commit(proofs[..SYNCED].to_vec()).await;
                    // Stop after the append of the second batch and before its sync.
                    archive
                        .journal
                        .append_many(Many::Flat(&proofs[SYNCED..]))
                        .await
                        .unwrap();
                    proofs
                });

            let (proofs, state) = Runner::from(state).start_and_recover(|context| async move {
                let archive = open(&context).await;
                let kept = archive.reader.proofs.read().len();
                assert!(kept >= SYNCED);
                assert_holds(&archive, &proofs[..kept]);
                // Stop after the sync of the remaining proofs.
                let archive = archive.commit(proofs[kept..].to_vec()).await;
                assert_holds(&archive, &proofs);
                proofs
            });

            Runner::from(state).start(|context| async move {
                assert_holds(&open(&context).await, &proofs);
            });
        }
    }
}
