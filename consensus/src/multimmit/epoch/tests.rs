//! Epoch tests built from real signed quorums across committee and signature-suite changes.

mod authority;
mod checkpoint;
mod closing;
mod handoff;
mod ordinary;

pub(crate) use super::fixtures::{configure, payment_committee, quorum};
use super::{
    fixtures::{leader, vote_body},
    *,
};
use crate::{
    Epochable, Viewable,
    multimmit::{
        config::{Profile, Protocol, Role, Tuning},
        machine::{ChainState, VoteBodyProgress},
        marshal::{
            OutputIndex,
            epochs::Epochs,
            handoff::{Delivery, Handoff},
        },
        mocks::{
            Committee, Fixture, FnDsa, RecordingReporter,
            cluster::{Cluster, ClusterOptions, LaunchSpec, Plane},
            keys::digest,
        },
        types::{
            Activity, BlockRef, ChainId, ClosingReport, ClosingReportConfig, DaCertificate,
            DigestedLeader, Extension, LeaderBlock, Lqc, PathLimits, PaymentReport, Position,
            ReportBase, TipRecord, TransactionBlockHeader, VoteBody, genesis_history,
        },
    },
    types::{Epoch, Height, Participant, Round, View},
};
use bytes::Bytes;
use commonware_codec::{Decode, Encode};
use commonware_cryptography::{Sha256, sha256::Digest as D};
use commonware_cryptography_fn_dsa::{FnDsa512, FnDsa1024};
use commonware_parallel::Sequential;
use commonware_runtime::{
    Clock as _, Runner as _, Supervisor as _,
    buffer::paged::{self, CacheRef},
    deterministic,
};
use commonware_utils::{NZUsize, TestRng, test_rng};
use std::{collections::BTreeMap, num::NonZeroU64, sync::Arc, time::Duration};

type Old = FnDsa;
type Next = FnDsa<FnDsa1024>;
type Header = TransactionBlockHeader<D>;

fn bind_limits<S: Fixture>(
    protocol: &Protocol<D>,
    scheme: &crate::multimmit::scheme::Generic<S>,
) -> SealLimits {
    let role = scheme.me().map_or(Role::Observer, Role::Validator);
    let profile = Profile::new::<S>(protocol.clone(), role, Tuning::default()).unwrap();
    SealLimits::from_profile(&profile, scheme).unwrap()
}

fn close_empty_ordinary<S: Fixture>(c: &Committee<S>) -> Arc<Candidate<D>> {
    let proof = quorum(
        c,
        leader(c, 5),
        &vec![empty_report(c); c.codec().view_quorum()],
    );
    Candidate::verify::<Sha256, _>(&c.config, &c.verifier, &proof, &mut test_rng(), &Sequential)
        .unwrap()
        .finish()
        .unwrap()
}

fn committee<S: Fixture>(epoch: u64) -> Committee<S> {
    payment_committee(epoch, 1)
}

fn report<S: Fixture>(base: ReportBase<S, D>, suffix: &[Header]) -> Bytes {
    ClosingReport::new(vec![
        PaymentReport::new(base, suffix.to_vec(), suffix.len()).unwrap(),
    ])
    .encode()
}

fn inherited_report<S: Fixture>(tip: BlockRef<D>, suffix: &[Header]) -> Bytes {
    report::<S>(ReportBase::Inherited(tip), suffix)
}

fn certified_report<S: Fixture>(cert: &DaCertificate<S, D>, suffix: &[Header]) -> Bytes {
    report::<S>(ReportBase::Certified(cert.clone()), suffix)
}

pub(crate) fn empty_report<S: Fixture>(c: &Committee<S>) -> Bytes {
    let chains = c
        .codec()
        .chain_ids()
        .filter(|chain| c.config.payment_chain(*chain))
        .map(|chain| {
            PaymentReport::new(
                ReportBase::Inherited(c.config.genesis().tips()[chain.index()]),
                Vec::new(),
                0,
            )
            .unwrap()
        })
        .collect();
    ClosingReport::<S, D>::new(chains).encode()
}

fn child(c: &Committee<impl Fixture>, parent: BlockRef<D>, seed: u64) -> Header {
    crate::multimmit::types::Context::new(
        c.config.epoch(),
        parent.chain(),
        Height::new(parent.height().get() + 1),
        parent.digest(),
    )
    .unwrap()
    .payment(c.config.genesis().lqc())
    .header(digest(b"payment", seed))
}

/// Closes `c` with five reports on a two-block payment chain. The first `supporters` report
/// both blocks, and the rest report only the first.
pub(crate) fn close<S: Fixture>(c: &Committee<S>, supporters: usize) -> Arc<Candidate<D>> {
    let initial = c.config.genesis().tips()[0];
    let one = child(c, initial, 1);
    let two = child(c, one.block_ref::<Sha256>(), 2);
    let reports = (0..5)
        .map(|i| {
            let path = [one.clone(), two.clone()];
            inherited_report::<S>(initial, &path[..if i < supporters { 2 } else { 1 }])
        })
        .collect::<Vec<_>>();
    let q = quorum(c, leader(c, 5), &reports);
    Candidate::verify::<Sha256, _>(&c.config, &c.verifier, &q, &mut test_rng(), &Sequential)
        .unwrap()
        .finish()
        .unwrap()
}

/// A signed two-payment ending whose producer leaves before the next epoch.
pub(crate) fn departed_payments() -> Arc<Candidate<D>> {
    close(&committee::<Next>(8), 3)
}

#[cfg(feature = "arbitrary")]
mod conformance {
    use super::*;
    use commonware_codec::Write;
    use commonware_conformance::Conformance;

    /// Encodes one epoch boundary: a closing L-QC whose reports certify a payment header, the
    /// successor genesis that adopts it, a successor witness, and a carried ordinary header.
    struct EpochBoundary;

    impl Conformance for EpochBoundary {
        async fn commit(seed: u64) -> Vec<u8> {
            let c = committee::<Old>(8);
            let first = child(&c, c.config.genesis().tips()[0], seed);
            let cert = c.da_certificate(first.clone());
            let reports = vec![certified_report(&cert, &[]); 5];
            let closing = quorum(&c, leader(&c, 5), &reports);
            let ending = Candidate::verify::<Sha256, _>(
                &c.config,
                &c.verifier,
                &closing,
                &mut test_rng(),
                &Sequential,
            )
            .unwrap()
            .finish()
            .unwrap();
            let mut next = committee::<Old>(9);
            next.network_keys.clone_from(&c.network_keys);
            let opening = next
                .config
                .clone()
                .open_successor(
                    &[Some(ChainId::new(0))],
                    PriorParticipation::ImmediatePredecessor,
                    &[ending],
                    |_| true,
                )
                .unwrap();
            configure(&mut next, opening);
            let witness = quorum(&next, leader(&next, 5), &vec![empty_report(&next); 5]);
            let carried = c
                .transaction_header(ChainId::new(0), digest(b"ordinary", seed))
                .carry(next.config.epoch(), ChainId::new(1))
                .unwrap();
            let mut bytes = Vec::new();
            for header in [first, carried] {
                assert_eq!(Header::decode_cfg(header.encode(), &()).unwrap(), header);
                header.write(&mut bytes);
            }
            closing.write(&mut bytes);
            next.config.genesis().write(&mut bytes);
            witness.write(&mut bytes);
            bytes
        }
    }

    commonware_conformance::conformance_tests! {
        EpochBoundary => 4,
    }
}
