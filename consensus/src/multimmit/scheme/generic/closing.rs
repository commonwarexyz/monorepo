//! Self-contained closing reports over native DA evidence.
//!
//! Each signer commits to one versioned transcript. For each payment chain in order, it holds a
//! typed [`ReportBase`](crate::multimmit::types::ReportBase) (`Inherited` or `Certified`) and a
//! contiguous suffix of native headers bounded by that chain's pipeline window. Scheme
//! verification checks canonical structure, native DA certificates, epoch and chain membership,
//! parent links, and per-chain windows, independently of local candidate sets.

use super::{Generic, batch::CertificateVotes};
use crate::{
    Viewable as _,
    multimmit::{
        scheme::Scheme,
        types::{BlockRef, ClosingReport, PaymentReport, VoteBody},
    },
};
use bytes::Bytes;
use commonware_codec::{EncodeSize, Error as CodecError};
use commonware_cryptography::Hasher;
use commonware_parallel::Strategy;
use rand_core::CryptoRng;
use std::collections::BTreeSet;

impl<S: Scheme> Generic<S> {
    /// Checks a vote body's closing reports and visits each authenticated path with its exact tip.
    ///
    /// Report structure and native evidence are checked independently of the set of acquired
    /// candidates. Returns `None` when the body has an invalid phase or any report fails.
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
        let bytes = body.reports()?;
        let mut buf = bytes.clone();
        let windows = config
            .chain_ids()
            .filter(|&chain| self.parameters.payment_chain(chain))
            .map(|chain| {
                let limits = self
                    .parameters
                    .chain_limits()
                    .get(chain)
                    .expect("every configured payment chain must have path limits");
                (chain, limits.pipeline_window() as usize)
            });
        ClosingReport::<S, H::Digest>::read_chains(
            &mut buf,
            config,
            windows,
            |chain, offset, report| {
                let base = report.base();
                if base.chain() != chain {
                    return Err(CodecError::Invalid("ClosingReport", "wrong chain"));
                }
                if let Some(cert) = base.certificate() {
                    // A different signature over the same header still needs verification.
                    let encoded = bytes.slice(offset..offset + base.encode_size());
                    if !verified.contains(&encoded) {
                        if !self.verify_da_certificate(rng, cert, strategy) {
                            return Err(CodecError::Invalid(
                                "ClosingReport",
                                "invalid certificate",
                            ));
                        }
                        verified.insert(encoded);
                    }
                }
                let mut tip = base.block_ref::<H>();
                for header in report.suffix() {
                    if header.parent_ref() != tip || self.ensure_header(header).is_err() {
                        return Err(CodecError::Invalid("ClosingReport", "invalid path"));
                    }
                    tip = header.block_ref::<H>();
                }
                visit(&report, tip);
                Ok(())
            },
        )
        .ok()?;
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

    /// Checks the closing reports of a tally's designated votes.
    ///
    /// Only designated votes report coverage for this leader. Conflicting votes are checked only
    /// for phase and signature.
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
