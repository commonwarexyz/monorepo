//! Self-contained payment closing reports carried inside closing votes.

use super::{
    BlockRef, ChainId, CodecConfig, DaCertificate, Error, TransactionBlockHeader,
    bounds::{checked_sum, encoded_vec},
};
use crate::{multimmit::scheme::Scheme, types::Height};
use bytes::BufMut;
use commonware_codec::{
    Buf, EncodeSize, Error as CodecError, MaxEncodeSize as _, RangeCfg, Read, ReadExt, Write,
};
use commonware_cryptography::{Digest, Hasher};

/// Version byte prefixing every canonical [`ClosingReport`] encoding.
const CLOSING_REPORT_VERSION: u8 = 2;

/// The starting block of one payment chain's closing report.
///
/// An inherited base names a chain tip without a native DA certificate in this epoch and is
/// terminal for payment-cut traversal. A certified base carries a native DA certificate whose
/// ancestors in this epoch may be fetched when missing.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ReportBase<S: Scheme, D: Digest> {
    /// An inherited block reference with no native DA certificate in this epoch.
    Inherited(BlockRef<D>),
    /// A native DA certificate from this epoch.
    Certified(DaCertificate<S, D>),
}

impl<S: Scheme, D: Digest> ReportBase<S, D> {
    /// Returns the base's producer chain.
    pub const fn chain(&self) -> ChainId {
        match self {
            Self::Inherited(reference) => reference.chain(),
            Self::Certified(certificate) => certificate.header().chain(),
        }
    }

    /// Returns the base's chain-local height.
    pub const fn height(&self) -> Height {
        match self {
            Self::Inherited(reference) => reference.height(),
            Self::Certified(certificate) => certificate.header().height(),
        }
    }

    /// Returns the block reference named by this base.
    pub fn block_ref<H: Hasher<Digest = D>>(&self) -> BlockRef<D> {
        match self {
            Self::Inherited(reference) => *reference,
            Self::Certified(certificate) => certificate.block_ref::<H>(),
        }
    }

    /// Returns the native DA certificate when this base is certified.
    pub const fn certificate(&self) -> Option<&DaCertificate<S, D>> {
        match self {
            Self::Inherited(_) => None,
            Self::Certified(certificate) => Some(certificate),
        }
    }

    /// Returns whether this base is an inherited reference.
    pub const fn is_inherited(&self) -> bool {
        matches!(self, Self::Inherited(_))
    }

    /// Returns the largest encoding of a report base under `codec`.
    pub(super) fn max_encode_size(codec: CodecConfig) -> Option<usize> {
        checked_sum(&[
            1,
            BlockRef::<D>::MAX_ENCODE_SIZE.max(DaCertificate::<S, D>::max_encode_size(codec)?),
        ])
    }
}

impl<S: Scheme, D: Digest> Write for ReportBase<S, D> {
    fn write(&self, buf: &mut impl BufMut) {
        match self {
            Self::Inherited(reference) => {
                0u8.write(buf);
                reference.write(buf);
            }
            Self::Certified(certificate) => {
                1u8.write(buf);
                certificate.write(buf);
            }
        }
    }
}

impl<S: Scheme, D: Digest> Read for ReportBase<S, D> {
    type Cfg = CodecConfig;

    fn read_cfg(buf: &mut impl Buf, config: &Self::Cfg) -> Result<Self, CodecError> {
        match u8::read(buf)? {
            0 => Ok(Self::Inherited(BlockRef::read(buf)?)),
            1 => Ok(Self::Certified(DaCertificate::read_cfg(buf, config)?)),
            tag => Err(CodecError::InvalidEnum(tag)),
        }
    }
}

impl<S: Scheme, D: Digest> EncodeSize for ReportBase<S, D> {
    fn encode_size(&self) -> usize {
        1 + match self {
            Self::Inherited(reference) => reference.encode_size(),
            Self::Certified(certificate) => certificate.encode_size(),
        }
    }
}

/// One payment chain's closing report, a typed base plus a bounded suffix of native headers.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PaymentReport<S: Scheme, D: Digest> {
    base: ReportBase<S, D>,
    suffix: Vec<TransactionBlockHeader<D>>,
}

impl<S: Scheme, D: Digest> PaymentReport<S, D> {
    /// Creates a payment-chain report bounded by `window`.
    pub fn new(
        base: ReportBase<S, D>,
        suffix: Vec<TransactionBlockHeader<D>>,
        window: usize,
    ) -> Result<Self, Error> {
        if suffix.len() > window {
            return Err(Error::Transcript);
        }
        Ok(Self { base, suffix })
    }

    /// Returns the report's starting base.
    pub const fn base(&self) -> &ReportBase<S, D> {
        &self.base
    }

    /// Returns the reported suffix headers in ascending height order.
    pub fn suffix(&self) -> &[TransactionBlockHeader<D>] {
        &self.suffix
    }

    /// Returns the largest encoding of a payment report with suffix bound `window` under `codec`.
    pub(super) fn max_encode_size(codec: CodecConfig, window: usize) -> Option<usize> {
        checked_sum(&[
            ReportBase::<S, D>::max_encode_size(codec)?,
            encoded_vec(window, TransactionBlockHeader::<D>::max_encode_size(codec)?)?,
        ])
    }
}

impl<S: Scheme, D: Digest> Write for PaymentReport<S, D> {
    fn write(&self, buf: &mut impl BufMut) {
        self.base.write(buf);
        self.suffix.write(buf);
    }
}

impl<S: Scheme, D: Digest> Read for PaymentReport<S, D> {
    type Cfg = (CodecConfig, usize);

    fn read_cfg(buf: &mut impl Buf, (config, window): &Self::Cfg) -> Result<Self, CodecError> {
        let base = ReportBase::read_cfg(buf, config)?;
        let suffix =
            Vec::<TransactionBlockHeader<D>>::read_cfg(buf, &(RangeCfg::from(0..=*window), ()))?;
        Ok(Self { base, suffix })
    }
}

impl<S: Scheme, D: Digest> EncodeSize for PaymentReport<S, D> {
    fn encode_size(&self) -> usize {
        self.base.encode_size() + self.suffix.encode_size()
    }
}

/// Bounded decode configuration for [`ClosingReport`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClosingReportConfig {
    /// Epoch codec bounds for nested DA certificates.
    pub codec: CodecConfig,
    /// Per-payment-chain pipeline windows in ascending payment-chain order.
    pub windows: Vec<usize>,
}

/// Versioned closing report transcript covering every payment chain in ascending chain order.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ClosingReport<S: Scheme, D: Digest> {
    chains: Vec<PaymentReport<S, D>>,
}

impl<S: Scheme, D: Digest> ClosingReport<S, D> {
    /// Creates a closing report transcript from per-payment-chain reports in chain order.
    pub const fn new(chains: Vec<PaymentReport<S, D>>) -> Self {
        Self { chains }
    }

    /// Returns the per-payment-chain reports in ascending chain order.
    pub fn chains(&self) -> &[PaymentReport<S, D>] {
        &self.chains
    }

    /// Decodes one report per configured payment chain and passes each to `visit` with its byte
    /// offset from the start of the encoding.
    ///
    /// The offset lets a verifier identify repeated certificates without re-encoding them.
    pub(crate) fn read_chains<C>(
        buf: &mut impl Buf,
        codec: CodecConfig,
        windows: impl IntoIterator<Item = (C, usize)>,
        mut visit: impl FnMut(C, usize, PaymentReport<S, D>) -> Result<(), CodecError>,
    ) -> Result<(), CodecError> {
        let start = buf.remaining();
        if u8::read(buf)? != CLOSING_REPORT_VERSION {
            return Err(CodecError::Invalid("ClosingReport", "unknown version"));
        }
        for (chain, window) in windows {
            let offset = start - buf.remaining();
            let report = PaymentReport::read_cfg(buf, &(codec, window))?;
            visit(chain, offset, report)?;
        }
        Ok(())
    }
}

impl<S: Scheme, D: Digest> Write for ClosingReport<S, D> {
    fn write(&self, buf: &mut impl BufMut) {
        CLOSING_REPORT_VERSION.write(buf);
        for chain in &self.chains {
            chain.write(buf);
        }
    }
}

impl<S: Scheme, D: Digest> Read for ClosingReport<S, D> {
    type Cfg = ClosingReportConfig;

    fn read_cfg(buf: &mut impl Buf, cfg: &Self::Cfg) -> Result<Self, CodecError> {
        let mut chains = Vec::with_capacity(cfg.windows.len().min(buf.remaining()));
        Self::read_chains(
            buf,
            cfg.codec,
            cfg.windows.iter().copied().enumerate(),
            |_, _, report| {
                chains.push(report);
                Ok(())
            },
        )?;
        Ok(Self { chains })
    }
}

impl<S: Scheme, D: Digest> EncodeSize for ClosingReport<S, D> {
    fn encode_size(&self) -> usize {
        1 + self
            .chains
            .iter()
            .map(EncodeSize::encode_size)
            .sum::<usize>()
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::{
        multimmit::{epoch::tests::payment_committee, mocks::FnDsa, types::Context},
        types::Epoch,
    };
    use bytes::Bytes;
    use commonware_codec::{Decode, Encode};
    use commonware_cryptography::{Sha256, sha256::Digest as Sha256Digest};

    type S = FnDsa;

    #[test]
    fn closing_report_codec_round_trips_and_rejects_malformed_inputs() {
        // Build payment headers on both chains.
        let committee = payment_committee::<S>(8, 2);
        let codec = committee.codec();
        let tip0 = committee.config.genesis().tips()[0];
        let header0 = Context::new(
            Epoch::new(8),
            ChainId::new(0),
            Height::new(1),
            tip0.digest(),
        )
        .unwrap()
        .payment(committee.config.genesis().lqc())
        .header(Sha256::hash(&[b"h0"]));
        let tip1 = committee.config.genesis().tips()[1];
        let header1 = Context::new(
            Epoch::new(8),
            ChainId::new(1),
            Height::new(1),
            tip1.digest(),
        )
        .unwrap()
        .payment(committee.config.genesis().lqc())
        .header(Sha256::hash(&[b"h1"]));
        let cert1 = committee.da_certificate(header1.clone());
        let header1_next = Context::new(
            Epoch::new(8),
            ChainId::new(1),
            Height::new(2),
            header1.digest::<Sha256>(),
        )
        .unwrap()
        .payment(committee.config.genesis().lqc())
        .header(Sha256::hash(&[b"h1_next"]));

        // A report with an inherited and a certified base round-trips.
        let report = ClosingReport::<S, Sha256Digest>::new(vec![
            PaymentReport::new(ReportBase::Inherited(tip0), vec![header0.clone()], 1).unwrap(),
            PaymentReport::new(ReportBase::Certified(cert1), vec![header1_next.clone()], 2)
                .unwrap(),
        ]);
        let cfg = ClosingReportConfig {
            codec,
            windows: vec![1, 2],
        };
        let encoded = report.encode();
        assert_eq!(encoded.len(), report.encode_size());
        assert_eq!(
            ClosingReport::<S, Sha256Digest>::decode_cfg(encoded.clone(), &cfg).unwrap(),
            report
        );

        // An unknown version is rejected.
        let mut wrong_version = encoded.to_vec();
        wrong_version[0] = 1;
        assert!(
            ClosingReport::<S, Sha256Digest>::decode_cfg(Bytes::from(wrong_version), &cfg).is_err()
        );

        // An unknown base tag is rejected.
        let mut bad_tag = encoded.to_vec();
        bad_tag[1] = 2;
        assert!(ClosingReport::<S, Sha256Digest>::decode_cfg(Bytes::from(bad_tag), &cfg).is_err());

        // A tighter per-chain window rejects a suffix above its bound.
        let tighter = ClosingReportConfig {
            codec,
            windows: vec![0, 2],
        };
        assert!(ClosingReport::<S, Sha256Digest>::decode_cfg(encoded.clone(), &tighter).is_err());

        // Trailing bytes are rejected.
        let mut trailing = encoded.to_vec();
        trailing.push(0);
        assert!(ClosingReport::<S, Sha256Digest>::decode_cfg(Bytes::from(trailing), &cfg).is_err());

        // Truncated input is rejected.
        assert!(
            ClosingReport::<S, Sha256Digest>::decode_cfg(encoded.slice(..encoded.len() - 1), &cfg)
                .is_err()
        );

        // A report with no payment chains encodes as the version byte alone.
        let empty = ClosingReport::<S, Sha256Digest>::new(Vec::new());
        let empty_cfg = ClosingReportConfig {
            codec,
            windows: Vec::new(),
        };
        let empty_bytes = empty.encode();
        assert_eq!(empty_bytes.as_ref(), &[CLOSING_REPORT_VERSION]);
        assert_eq!(
            ClosingReport::<S, Sha256Digest>::decode_cfg(empty_bytes, &empty_cfg).unwrap(),
            empty
        );

        // Construction enforces the window bound.
        assert_eq!(
            PaymentReport::<S, Sha256Digest>::new(
                ReportBase::Inherited(tip0),
                vec![header0, header1_next],
                1,
            ),
            Err(Error::Transcript)
        );
    }
}
