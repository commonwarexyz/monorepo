//! The closing transcript uses native DA evidence. Each signer commits to one
//! base and one complete contiguous suffix per payment chain, in slot order.

use super::{Generic, batch::CertificateVotes};
use crate::multimmit::{
    scheme::Scheme,
    types::{BlockRef, DaCertificate, TransactionBlockHeader, VoteBody, report_predecessor},
};
use bytes::Bytes;
use commonware_codec::{RangeCfg, Read, ReadExt};
use commonware_cryptography::Hasher;
use commonware_parallel::Strategy;
use rand_core::CryptoRng;
use std::collections::BTreeSet;

impl<S: Scheme> Generic<S> {
    /// Authenticate base certificates before treating the signed suffixes as
    /// coverage. A missing certificate denotes exactly the authorized initial tip.
    pub(crate) fn report_paths<H: Hasher>(
        &self,
        rng: &mut impl CryptoRng,
        body: &VoteBody<H::Digest>,
        strategy: &impl Strategy,
        verified: &mut BTreeSet<Bytes>,
        mut visit: impl FnMut(&TransactionBlockHeader<H::Digest>),
    ) -> Option<Vec<BlockRef<H::Digest>>> {
        let config = self.codec_config();
        let mut buf = body.reports()?.clone();
        let predecessor = report_predecessor::<H::Digest>(&mut buf, config.successor)
            .ok()?
            .map(|id| id.get());
        let mut tops = Vec::new();
        for chain in config
            .chain_ids()
            .filter(|c| self.parameters.payment_chain(*c))
        {
            let start = buf.clone();
            let certificate =
                Option::<DaCertificate<S, H::Digest>>::read_cfg(&mut buf, &config).ok()?;
            let encoded = start.slice(..start.len() - buf.len());
            let window = self.parameters.chain_limits().get(chain)?.pipeline_window() as usize;
            let count = usize::read_cfg(&mut buf, &RangeCfg::from(0..=window)).ok()?;
            // No coverage above the initial tip. Empty reports remain
            // verifiable after an unselected opening has been discarded.
            if certificate.is_none() && count == 0 {
                continue;
            }
            let initial = self
                .parameters
                .initial::<H::Digest>(chain, predecessor.as_ref().map(AsRef::as_ref))?;
            let mut tip = initial;
            if let Some(cert) = certificate {
                tip = cert.header().block_ref::<H>();
                if tip.chain() != chain || tip.height() <= initial.height() {
                    return None;
                }
                // Reuse only byte-identical native evidence within this
                // quorum. A different signature over the same tip must pass
                // verification independently.
                if !verified.contains(&encoded) {
                    if !self.verify_da_certificate(rng, &cert, strategy) {
                        return None;
                    }
                    verified.insert(encoded);
                }
                visit(cert.header());
            }
            for _ in 0..count {
                let header = TransactionBlockHeader::read(&mut buf).ok()?;
                if self.ensure_header(&header).is_err() || header.parent_ref() != tip {
                    return None;
                }
                visit(&header);
                tip = header.block_ref::<H>();
            }
            tops.push(tip);
        }
        buf.is_empty().then_some(tops)
    }

    pub(super) fn check_reports<H: Hasher>(
        &self,
        rng: &mut impl CryptoRng,
        body: &VoteBody<H::Digest>,
        strategy: &impl Strategy,
        verified: &mut BTreeSet<Bytes>,
    ) -> bool {
        body.valid_phase(self.codec_config())
            && (body.reports().is_none()
                || self
                    .report_paths::<H>(rng, body, strategy, verified, |_| {})
                    .is_some())
    }

    /// Only designated votes report coverage for this leader. A conflicting
    /// vote can name a predecessor the verifier never acquired.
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
