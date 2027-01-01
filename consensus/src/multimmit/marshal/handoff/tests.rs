use super::*;
use crate::{
    multimmit::{
        epoch::{
            PriorParticipation,
            tests::{configure, payment_committee},
        },
        mocks::{Committee, FnDsa, keys::digest},
        types::{
            Anchor, ChainId, ChainProposal, ClosingReport, Context as BlockContext, DigestedLeader,
            Extension, LeaderBlock, Lqc, PaymentReport, Position, ReportBase, TipRecord, VoteBody,
            genesis_history, genesis_tip_commitment,
        },
    },
    types::{Round, View},
};
use commonware_codec::{Decode, Encode};
use commonware_cryptography::{Sha256, sha256::Digest as D};
use commonware_parallel::Sequential;
use commonware_runtime::{Runner as _, Storage as _, Supervisor as _, deterministic};
use commonware_utils::test_rng;
use std::collections::BTreeMap;

type S = FnDsa;
type Headers = BTreeMap<BlockRef<D>, TransactionBlockHeader<D>>;

/// Assembles an L-QC for `view` from a view quorum of `c`, attaching
/// `reports[i]` to the vote of signer `i`.
pub(in crate::multimmit::marshal) fn make_quorum(
    c: &Committee<S>,
    view: u64,
    reports: &[Bytes],
) -> Lqc<S, D> {
    let genesis = c.config.genesis();
    let pred = c.codec().successor.then_some(genesis.vqc());
    let leader = if c.codec().closing(View::new(view)) {
        LeaderBlock::closing::<Sha256>(
            Round::new(c.config.epoch(), View::new(view)),
            genesis.vqc(),
            pred,
            TipRecord::at_tips(genesis_history::<Sha256>(genesis), genesis.tips().to_vec())
                .unwrap(),
            c.codec(),
        )
        .unwrap()
    } else {
        let proposals = genesis
            .tips()
            .iter()
            .map(|&tip| ChainProposal::new(tip.chain(), Anchor::Tip(tip), vec![], 0).unwrap())
            .collect();
        LeaderBlock::with_predecessor(
            Round::new(c.config.epoch(), View::new(view)),
            genesis.vqc(),
            pred,
            genesis_tip_commitment::<Sha256>(genesis),
            proposals,
            c.codec(),
        )
        .unwrap()
    };
    let subject = DigestedLeader::new::<Sha256>(&leader);
    let chains = c.codec().chains();
    let votes = c
        .signers
        .iter()
        .take(c.codec().view_quorum())
        .enumerate()
        .map(|(i, signer)| {
            let mut body = VoteBody::for_leader(
                subject,
                vec![Position::new(0); chains],
                vec![Extension::empty(); chains],
                c.codec(),
            )
            .unwrap();
            if let Some(bytes) = reports.get(i) {
                body = body.with_reports(bytes.clone());
            }
            signer.sign_vote(body).unwrap()
        })
        .collect::<Vec<_>>();
    let proof = c
        .verifier
        .assemble_lqc::<_, Sha256, _>(&mut test_rng(), leader, &votes, &Sequential)
        .unwrap();
    Lqc::decode_cfg(proof.encode(), &c.codec()).unwrap()
}

/// Builds `count` payment headers extending the genesis tip of chain
/// `chain_idx`. Distinct salts give distinct digests.
fn payment_chain(
    c: &Committee<S>,
    chain_idx: usize,
    count: u64,
    salt: u64,
) -> Vec<TransactionBlockHeader<D>> {
    let mut parent = c.config.genesis().tips()[chain_idx];
    (1..=count)
        .map(|step| {
            let header = BlockContext::new(
                c.config.epoch(),
                parent.chain(),
                Height::new(parent.height().get() + 1),
                parent.digest(),
            )
            .unwrap()
            .payment(c.config.genesis().lqc())
            .header(digest(b"handoff-pay", salt * 100_000 + step));
            parent = header.block_ref::<Sha256>();
            header
        })
        .collect()
}

/// Builds a closing candidate that reports the last `cert_suffix` blocks of
/// each chain above a DA-certified base, and a successor witness selecting it.
/// Returns the opening protocol, the selection and every header by reference.
pub(in crate::multimmit::marshal) fn build_selected(
    old: &Committee<S>,
    per_chain: &[Vec<TransactionBlockHeader<D>>],
    cert_suffix: usize,
) -> (Protocol<D>, Selected<D>, Headers) {
    let headers = per_chain
        .iter()
        .flatten()
        .map(|h| (h.block_ref::<Sha256>(), h.clone()))
        .collect::<Headers>();
    let reports = per_chain
        .iter()
        .enumerate()
        .map(|(i, chain)| {
            let split = chain.len().saturating_sub(cert_suffix);
            let base = split.checked_sub(1).map_or_else(
                || ReportBase::Inherited(old.config.genesis().tips()[i]),
                |end| ReportBase::Certified(old.da_certificate(chain[end].clone())),
            );
            PaymentReport::new(base, chain[split..].to_vec(), 4).unwrap()
        })
        .collect();
    let report_bytes = ClosingReport::new(reports).encode();
    let closing = make_quorum(old, 5, &vec![report_bytes; old.codec().view_quorum()]);
    let candidate = Candidate::verify::<Sha256, _>(
        &old.config,
        &old.verifier,
        &closing,
        &mut test_rng(),
        &Sequential,
    )
    .unwrap()
    .resolve(|b| {
        headers
            .get(&b)
            .cloned()
            .ok_or_else(|| Error::MissingAncestor(b.encode()))
    })
    .unwrap();

    let mut next = payment_committee::<S>(old.config.epoch().get() + 1, per_chain.len());
    next.network_keys.clone_from(&old.network_keys);
    let sources: Vec<_> = (0..per_chain.len() as u32)
        .map(|i| Some(ChainId::new(i)))
        .collect();
    let opening = next
        .config
        .clone()
        .open_successor(
            &sources,
            PriorParticipation::ImmediatePredecessor,
            std::slice::from_ref(&candidate),
            |_| true,
        )
        .unwrap();
    configure(&mut next, opening.clone());
    let witness = make_quorum(&next, 1, &[]);
    let selected = Selected::verify::<Sha256, _>(
        &opening,
        &next.verifier,
        &witness,
        &mut test_rng(),
        &Sequential,
    )
    .unwrap();
    (opening, selected, headers)
}

async fn drain_payments(
    mut handoff: Handoff<deterministic::Context, D>,
    start_index: u64,
    blocks: &[BlockRef<D>],
) -> Handoff<deterministic::Context, D> {
    for (i, &block) in blocks.iter().enumerate() {
        let item = Delivery::Payment {
            index: OutputIndex::new(start_index + i as u64),
            block,
        };
        assert_eq!(handoff.pending(), Some(item));
        handoff = handoff.acknowledge(item).await.unwrap();
    }
    handoff
}

fn fetch_from<'a>(
    headers: &'a Headers,
    counter: &'a mut usize,
) -> impl FnMut(BlockRef<D>) -> std::future::Ready<Result<TransactionBlockHeader<D>, Error>> + 'a {
    move |block| {
        *counter += 1;
        std::future::ready(
            headers
                .get(&block)
                .cloned()
                .ok_or_else(|| Error::MissingAncestor(block.encode())),
        )
    }
}

#[test]
fn long_multi_chain_tail_streams_in_bounded_chunks_and_skips_rewalk_after_commit() {
    deterministic::Runner::default().start(|context| async move {
        let old = payment_committee::<S>(8, 2);
        let c0 = payment_chain(&old, 0, 600, 1);
        let c1 = payment_chain(&old, 1, 350, 2);
        let expected: Vec<_> = c0
            .iter()
            .chain(&c1)
            .map(|h| h.block_ref::<Sha256>())
            .collect();
        let (opening, selected, headers) = build_selected(&old, &[c0, c1], 2);
        assert_eq!(selected.candidate().tail_len(), 950);

        // Opening walks and persists the whole tail. The closing proof embeds three headers per
        // chain, the certified base and the two reported blocks, so those need no fetch.
        let mut fetches = 0;
        let handoff = Handoff::open::<Sha256, _, _>(
            context.child("open"),
            "long_tail",
            selected.clone(),
            OutputIndex::zero(),
            fetch_from(&headers, &mut fetches),
        )
        .await
        .unwrap();
        assert_eq!(fetches, 950 - 6);

        // Acknowledge the first 400 payments before dropping the handoff.
        let handoff = drain_payments(handoff, 1, &expected[..400]).await;
        drop(handoff);

        // A reopened committed handoff resumes without walking headers again.
        let handoff = Handoff::open::<Sha256, _, _>(
            context.child("reopen"),
            "long_tail",
            selected,
            OutputIndex::zero(),
            |_| async { panic!("committed handoff must not rewalk headers") },
        )
        .await
        .unwrap();

        // Deliver the remaining payments and the end, then activate the successor.
        let handoff = drain_payments(handoff, 401, &expected[400..]).await;
        let end = handoff.pending().unwrap();
        assert!(matches!(end, Delivery::End { through, .. } if through.get() == 950));
        let active = handoff
            .acknowledge(end)
            .await
            .unwrap()
            .activate(opening)
            .unwrap();
        assert_eq!(active.start_index(), 950);
    });
}

#[test]
fn crashes_before_commit_never_expose_partial_and_rewalk_cleanly() {
    deterministic::Runner::default().start(|context| async move {
        let old = payment_committee::<S>(8, 1);
        let chain = payment_chain(&old, 0, 520, 3);
        let expected: Vec<_> = chain.iter().map(|h| h.block_ref::<Sha256>()).collect();
        let (opening, selected, headers) = build_selected(&old, &[chain], 0);

        // Fail the first fetch, after the link is persisted but before any slot is written, and
        // the 301st fetch, after one 256-slot chunk is flushed. Neither commits progress.
        for stop_at in [0usize, 300] {
            let mut seen = 0usize;
            let res = Handoff::open::<Sha256, _, _>(
                context.child("crash"),
                "staged",
                selected.clone(),
                OutputIndex::zero(),
                |block| {
                    let n = seen;
                    seen += 1;
                    std::future::ready(if n >= stop_at {
                        Err(Error::Missing)
                    } else {
                        Ok(headers[&block].clone())
                    })
                },
            )
            .await;
            assert!(matches!(res, Err(HandoffError::Transition(Error::Missing))));
        }

        // Leave an oversized uncommitted blob before final recovery.
        {
            let (blob, _) = context.open("staged_tail_8", TAIL_BLOB_NAME).await.unwrap();
            blob.resize(slot_offset::<D>(520).unwrap() + 128)
                .await
                .unwrap();
            blob.sync().await.unwrap();
        }

        // Recovery discards the blob and walks the tail again. The closing proof embeds only the
        // certified tip, so the walk fetches the other 519 headers.
        let mut walks = 0;
        let handoff = Handoff::open::<Sha256, _, _>(
            context.child("recover"),
            "staged",
            selected,
            OutputIndex::zero(),
            fetch_from(&headers, &mut walks),
        )
        .await
        .unwrap();
        assert_eq!(walks, 519);

        let handoff = drain_payments(handoff, 1, &expected).await;
        let end = handoff.pending().unwrap();
        let active = handoff
            .acknowledge(end)
            .await
            .unwrap()
            .activate(opening)
            .unwrap();
        assert_eq!(active.start_index(), 520);
    });
}

#[test]
fn invalid_supplied_headers_reject_without_committing_and_retry_succeeds() {
    deterministic::Runner::default().start(|context| async move {
        let old = payment_committee::<S>(8, 1);
        let chain = payment_chain(&old, 0, 5, 4);
        let expected: Vec<_> = chain.iter().map(|h| h.block_ref::<Sha256>()).collect();
        let (opening, selected, headers) = build_selected(&old, &[chain], 0);
        let target = expected[3];
        let real = &headers[&target];

        let bad_headers = [
            real.context().header(digest(b"forged", 1)),
            BlockContext::new(Epoch::new(99), real.chain(), real.height(), real.parent())
                .unwrap()
                .payment(old.config.genesis().lqc())
                .header(real.body_digest()),
            BlockContext::new(real.epoch(), real.chain(), real.height(), real.parent())
                .unwrap()
                .header(real.body_digest()),
            BlockContext::new(Epoch::new(7), real.chain(), real.height(), real.parent())
                .unwrap()
                .header(real.body_digest())
                .carry(real.epoch(), real.chain())
                .unwrap(),
        ];

        // Each forged header fails the walk with a proof error: another body, another epoch, no
        // payment reference, and a carried origin.
        for bad in bad_headers {
            let res = Handoff::open::<Sha256, _, _>(
                context.child("bad"),
                "invalid_hdr",
                selected.clone(),
                OutputIndex::zero(),
                move |_| std::future::ready(Ok(bad.clone())),
            )
            .await;
            assert!(matches!(res, Err(HandoffError::Transition(Error::Proof))));
        }

        // Nothing was committed, so a retry with genuine headers succeeds.
        let mut fetches = 0;
        let handoff = Handoff::open::<Sha256, _, _>(
            context.child("retry"),
            "invalid_hdr",
            selected,
            OutputIndex::zero(),
            fetch_from(&headers, &mut fetches),
        )
        .await
        .unwrap();
        assert_eq!(fetches, 4);
        let handoff = drain_payments(handoff, 1, &expected).await;
        let end = handoff.pending().unwrap();
        let active = handoff
            .acknowledge(end)
            .await
            .unwrap()
            .activate(opening)
            .unwrap();
        assert_eq!(active.start_index(), 5);
    });
}

#[test]
fn committed_tail_blob_corruption_and_truncation_are_rejected() {
    deterministic::Runner::default().start(|context| async move {
        let old = payment_committee::<S>(8, 1);
        let chain = payment_chain(&old, 0, 5, 5);
        let (_, selected, headers) = build_selected(&old, &[chain], 0);

        // Commit a five-block tail.
        let mut fetches = 0;
        let handoff = Handoff::open::<Sha256, _, _>(
            context.child("commit"),
            "corrupt",
            selected.clone(),
            OutputIndex::zero(),
            fetch_from(&headers, &mut fetches),
        )
        .await
        .unwrap();
        assert_eq!(fetches, 4);
        drop(handoff);

        // Flip a byte in slot 2, so advancing past slot 1 fails the slot checksum.
        let slot2 = slot_offset::<D>(2).unwrap();
        let orig = {
            let (blob, _) = context
                .open("corrupt_tail_8", TAIL_BLOB_NAME)
                .await
                .unwrap();
            let b = blob
                .read_at(slot2, 1, ReadOptions::default())
                .await
                .unwrap()
                .coalesce()
                .as_ref()[0];
            blob.write_at(slot2, vec![b ^ 0x80], WriteOptions::SYNC)
                .await
                .unwrap();
            b
        };
        let handoff = Handoff::open::<Sha256, _, _>(
            context.child("read_slot"),
            "corrupt",
            selected.clone(),
            OutputIndex::zero(),
            |_| async { panic!("committed handoff must not fetch headers") },
        )
        .await
        .unwrap();
        let p0 = handoff.pending().unwrap();
        let handoff = handoff.acknowledge(p0).await.unwrap();
        let p1 = handoff.pending().unwrap();
        assert!(matches!(
            handoff.acknowledge(p1).await,
            Err(HandoffError::Storage(_))
        ));

        // Restore slot 2 and corrupt the header version, so opening fails.
        {
            let (blob, _) = context
                .open("corrupt_tail_8", TAIL_BLOB_NAME)
                .await
                .unwrap();
            blob.write_at(slot2, vec![orig], WriteOptions::SYNC)
                .await
                .unwrap();
            blob.write_at(0, vec![0xFF], WriteOptions::SYNC)
                .await
                .unwrap();
        }
        assert!(matches!(
            Handoff::open::<Sha256, _, _>(
                context.child("bad_hdr"),
                "corrupt",
                selected.clone(),
                OutputIndex::zero(),
                |_| async { panic!("committed handoff must not fetch headers") },
            )
            .await,
            Err(HandoffError::Storage(_))
        ));

        // Restore the header and truncate the committed blob, so opening fails.
        {
            let (blob, size) = context
                .open("corrupt_tail_8", TAIL_BLOB_NAME)
                .await
                .unwrap();
            let hdr = encode_header(selected.candidate().id().get(), 5);
            blob.write_at(0, hdr, WriteOptions::SYNC).await.unwrap();
            blob.resize(size - 1).await.unwrap();
            blob.sync().await.unwrap();
        }
        assert!(matches!(
            Handoff::open::<Sha256, _, _>(
                context.child("trunc"),
                "corrupt",
                selected,
                OutputIndex::zero(),
                |_| async { panic!("committed handoff must not fetch headers") },
            )
            .await,
            Err(HandoffError::Storage(_))
        ));
    });
}

#[test]
fn mismatched_decision_and_frozen_through_are_rejected() {
    deterministic::Runner::default().start(|context| async move {
        let old = payment_committee::<S>(8, 1);
        let (_, selected_a, headers_a) = build_selected(&old, &[payment_chain(&old, 0, 4, 10)], 0);
        let (_, selected_b, _) = build_selected(&old, &[payment_chain(&old, 0, 3, 20)], 0);

        // A frozen prefix that does not end where the tail starts fails before any walk.
        assert!(matches!(
            Handoff::open::<Sha256, _, _>(
                context.child("bad_through"),
                "mismatch",
                selected_a.clone(),
                OutputIndex::new(1),
                |_| async { panic!("must reject before walking") },
            )
            .await,
            Err(HandoffError::Transition(Error::Missing))
        ));

        let mut fetches = 0;
        let handoff = Handoff::open::<Sha256, _, _>(
            context.child("first"),
            "mismatch",
            selected_a,
            OutputIndex::zero(),
            fetch_from(&headers_a, &mut fetches),
        )
        .await
        .unwrap();
        assert_eq!(fetches, 3);
        drop(handoff);

        // Once one decision is committed, another under the same prefix conflicts.
        assert!(matches!(
            Handoff::open::<Sha256, _, _>(
                context.child("conflict"),
                "mismatch",
                selected_b,
                OutputIndex::zero(),
                |_| async { panic!("must reject conflicting decision") },
            )
            .await,
            Err(HandoffError::Transition(Error::Conflict))
        ));
    });
}

#[test]
fn empty_tail_yields_end_and_survives_restart() {
    deterministic::Runner::default().start(|context| async move {
        let old = payment_committee::<S>(8, 1);
        let (opening, selected, _) = build_selected(&old, &[vec![]], 0);
        let end = Delivery::End {
            epoch: old.config.epoch(),
            through: OutputIndex::zero(),
            proof: selected.candidate().id(),
        };

        // An empty tail offers only the end, before and after a restart.
        let handoff = Handoff::open::<Sha256, _, _>(
            context.child("open_1"),
            "empty_tail",
            selected.clone(),
            OutputIndex::zero(),
            |_| async { panic!("empty tail must not fetch headers") },
        )
        .await
        .unwrap();
        assert_eq!(handoff.pending(), Some(end));
        drop(handoff);

        let handoff = Handoff::open::<Sha256, _, _>(
            context.child("open_2"),
            "empty_tail",
            selected.clone(),
            OutputIndex::zero(),
            |_| async { panic!("empty tail must not fetch headers") },
        )
        .await
        .unwrap();
        assert_eq!(handoff.pending(), Some(end));
        let handoff = handoff.acknowledge(end).await.unwrap();
        assert_eq!(handoff.pending(), None);
        drop(handoff);

        // The acknowledged end stays complete after another restart.
        let handoff = Handoff::open::<Sha256, _, _>(
            context.child("open_3"),
            "empty_tail",
            selected,
            OutputIndex::zero(),
            |_| async { panic!("completed handoff must not fetch headers") },
        )
        .await
        .unwrap();
        assert_eq!(handoff.pending(), None);
        assert_eq!(handoff.activate(opening).unwrap().start_index(), 0);
    });
}

#[test]
fn tail_longer_than_a_blob_overflows() {
    // A slot offset that does not fit in a `u64` overflows.
    assert_eq!(slot_offset::<D>(u64::MAX), Err(Error::Overflow));

    // The blob decides which offsets it can hold, and its refusal is the same overflow.
    let pos = (i64::MAX as u64) / (tail_slot_size::<D>() as u64);
    assert!(slot_offset::<D>(pos).is_ok());
    deterministic::Runner::default().start(|context| async move {
        let (blob, _) = context.open("long_tail", TAIL_BLOB_NAME).await.unwrap();
        let mut chunk = ChunkBuffer::<D>::new(1);
        chunk.push_reverse(digest(b"id", 1), pos, digest(b"block", 1));
        assert!(matches!(
            chunk.flush(&blob).await,
            Err(HandoffError::Transition(Error::Overflow))
        ));
    });
}

#[test]
fn progress_acknowledges_at_most_the_end() {
    // Progress may acknowledge the end, one past the tail, but no further.
    let p = Progress {
        candidate_id: digest(b"id", 1),
        tail_len: 10,
        acknowledged: 11,
    };
    assert_eq!(Progress::<D>::read(&mut p.encode()).unwrap(), p);

    let mut bad = Vec::new();
    PROGRESS_VERSION.write(&mut bad);
    digest(b"id", 1).write(&mut bad);
    10u64.write(&mut bad);
    12u64.write(&mut bad);
    assert!(Progress::<D>::read(&mut Bytes::from(bad)).is_err());
}
