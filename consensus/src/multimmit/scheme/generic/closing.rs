//! Self-contained closing reports over native DA evidence.
//!
//! Each signer commits to one versioned transcript containing, in payment-chain order,
//! a typed [`ReportBase`](crate::multimmit::types::ReportBase) (`Inherited` or `Certified`) and a contiguous suffix of native
//! headers bounded by that chain's pipeline window. Scheme verification checks canonical
//! structure, native DA certificates, epoch/chain membership, parent links, and per-chain
//! windows independently of local candidate sets.

use super::{Generic, batch::CertificateVotes};
use crate::{
    Viewable as _,
    multimmit::{
        scheme::Scheme,
        types::{BlockRef, CLOSING_REPORT_VERSION, PaymentReport, VoteBody},
    },
};
use bytes::Bytes;
use commonware_codec::{EncodeSize, Read, ReadExt};
use commonware_cryptography::Hasher;
use commonware_parallel::Strategy;
use rand_core::CryptoRng;
use std::collections::BTreeSet;

impl<S: Scheme> Generic<S> {
    /// Check report structure and native evidence independently of the set of
    /// acquired candidates. Visit each authenticated path with its exact tip.
    pub(crate) fn visit_reports<H: Hasher>(
        &self,
        rng: &mut impl CryptoRng,
        body: &VoteBody<H::Digest>,
        strategy: &impl Strategy,
        verified: &mut BTreeSet<Bytes>,
        mut visit: impl FnMut(&PaymentReport<S, H::Digest>, BlockRef<H::Digest>),
    ) -> Option<()> {
        let config = self.codec_config();
        if !body.valid_phase(config) {
            return None;
        }
        if !config.closing(body.view()) {
            return Some(());
        }
        let mut buf = body.reports()?.clone();
        if u8::read(&mut buf).ok()? != CLOSING_REPORT_VERSION {
            return None;
        }
        for chain in config
            .chain_ids()
            .filter(|c| self.parameters.payment_chain(*c))
        {
            let window = self.parameters.chain_limits().get(chain)?.pipeline_window() as usize;
            let start = buf.clone();
            let report =
                PaymentReport::<S, H::Digest>::read_cfg(&mut buf, &(config, window)).ok()?;
            let base = report.base();
            if base.chain() != chain {
                return None;
            }
            if let Some(cert) = base.certificate() {
                // Deduplicate byte-identical evidence only. A second signature
                // over the same header must verify independently.
                let encoded = start.slice(..base.encode_size());
                if !verified.contains(&encoded) {
                    if !self.verify_da_certificate(rng, cert, strategy) {
                        return None;
                    }
                    verified.insert(encoded);
                }
            }
            let mut tip = base.block_ref::<H>();
            for header in report.suffix() {
                if header.parent_ref() != tip || self.ensure_header(header).is_err() {
                    return None;
                }
                tip = header.block_ref::<H>();
            }
            visit(&report, tip);
        }
        buf.is_empty().then_some(())
    }

    pub(super) fn check_reports<H: Hasher>(
        &self,
        rng: &mut impl CryptoRng,
        body: &VoteBody<H::Digest>,
        strategy: &impl Strategy,
        verified: &mut BTreeSet<Bytes>,
    ) -> bool {
        self.visit_reports::<H>(rng, body, strategy, verified, |_, _| {})
            .is_some()
    }

    /// Only designated votes report coverage for this leader. Conflicting
    /// votes are checked only for phase and signature.
    pub(super) fn check_tally_reports<H: Hasher>(
        &self,
        rng: &mut impl CryptoRng,
        votes: &CertificateVotes<H::Digest>,
        strategy: &impl Strategy,
    ) -> bool {
        let mut verified = BTreeSet::new();
        self.codec_config().closing_view().is_none()
            || votes
                .designated
                .iter()
                .all(|(_, body)| self.check_reports::<H>(rng, body, strategy, &mut verified))
    }
}
