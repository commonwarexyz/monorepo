//! The closing transcript uses native DA evidence. Each signer commits to one
//! base and one complete contiguous suffix per payment chain, in slot order.

use super::{Generic, batch::CertificateVotes};
use crate::multimmit::{
    scheme::Scheme,
    types::{BlockRef, DaCertificate, TransactionBlockHeader, VoteBody},
};
use commonware_codec::{RangeCfg, Read, ReadExt};
use commonware_cryptography::Hasher;
use commonware_parallel::Strategy;
use rand_core::CryptoRng;

impl<S: Scheme> Generic<S> {
    /// Authenticate base certificates before treating the signed suffixes as
    /// coverage. A missing certificate denotes exactly the authorized initial tip.
    pub(crate) fn report_paths<H: Hasher>(
        &self,
        rng: &mut impl CryptoRng,
        body: &VoteBody<H::Digest>,
        strategy: &impl Strategy,
        mut visit: impl FnMut(&TransactionBlockHeader<H::Digest>),
    ) -> Option<Vec<BlockRef<H::Digest>>> {
        let config = self.codec_config();
        let mut buf = body.reports()?.clone();
        if u8::read(&mut buf).ok()? != 1 {
            return None;
        }
        let mut tops = Vec::new();
        for chain in config
            .chain_ids()
            .filter(|c| self.parameters.payment_chain(*c))
        {
            let initial = self.parameters.initial::<H::Digest>(chain)?;
            let mut tip =
                match Option::<DaCertificate<S, H::Digest>>::read_cfg(&mut buf, &config).ok()? {
                    Some(cert) => {
                        let block = cert.header().block_ref::<H>();
                        if block.chain() != chain
                            || block.height() <= initial.height()
                            || !self.verify_da_certificate(rng, &cert, strategy)
                        {
                            return None;
                        }
                        visit(cert.header());
                        block
                    }
                    None => initial,
                };
            let window = self.parameters.chain_limits().get(chain)?.pipeline_window() as usize;
            let count = usize::read_cfg(&mut buf, &RangeCfg::from(0..=window)).ok()?;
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
    ) -> bool {
        body.valid_phase(self.codec_config())
            && (body.reports().is_none()
                || self
                    .report_paths::<H>(rng, body, strategy, |_| {})
                    .is_some())
    }

    pub(super) fn check_tally_reports<H: Hasher>(
        &self,
        rng: &mut impl CryptoRng,
        votes: &CertificateVotes<H::Digest>,
        strategy: &impl Strategy,
    ) -> bool {
        self.codec_config().closing_view().is_none()
            || votes
                .designated
                .iter()
                .chain(&votes.conflicting)
                .all(|(_, body)| self.check_reports::<H>(rng, body, strategy))
    }
}
