//! ML-DSA-65 certificate scheme for Simplex votes carrying MAC reports under `N5f1`.
//!
//! ```text
//! Vote        { report, signature }                variable size (up to Report::MAX_ENCODE_SIZE + 3309)
//! signed msg  subject.message() || encode(report)  under subject's Simplex namespace
//! notarize    carries report recorded in Reports for (round, payload)
//! nullify     must carry Report::empty()
//! finalize    must carry Report::empty()
//! Certificate { signers, votes }                   at least n - f verified votes, in signer order
//! ```

use crate::report::Report;
use bytes::BufMut;
use commonware_codec::{
    Buf, EncodeSize, Error, FixedSize, MaxEncodeSize, Read, ReadExt, ReadRangeExt, Write,
    types::lazy::Lazy, util::max_items_size,
};
use commonware_consensus::{simplex::types::Subject, types::Round};
use commonware_cryptography::{
    Digest, PublicKey,
    certificate::{
        AssemblyError, Attestation, AttestationSignature, Membership, Scheme as CertificateScheme,
        Signers, Verification, Verifier, verify_then_assemble,
    },
    ml_dsa::{self, MlDsa65},
};
use commonware_parallel::Strategy;
use commonware_utils::{
    N5f1, Participant, Widen,
    bitmap::BitMap,
    iter::NonEmpty,
    ordered::{BiMap, Quorum as _, Set},
    sync::Mutex,
};
use rand_core::CryptoRng;
use std::{collections::BTreeMap, sync::Arc};

/// ML-DSA-65 private signing key used by validators.
pub type MlDsaPrivateKey = ml_dsa::PrivateKey<MlDsa65>;

/// ML-DSA-65 public signing key used by validators.
pub type MlDsaPublicKey = ml_dsa::PublicKey<MlDsa65>;

/// ML-DSA-65 signature bytes carried inside a [`Vote`].
pub type MlDsaSignature = ml_dsa::Signature<MlDsa65>;

/// Maximum number of recent rounds retained in [`Reports`].
const RETAINED_ROUNDS: usize = 256;

/// Private ML-DSA-65 certificate scheme over `(Subject, Report)`, reusing the stack's ML-DSA
/// certificate implementation for keys, deterministic signing, and single-vote verification.
mod inner {
    use crate::report::Report;
    use bytes::Bytes;
    use commonware_codec::{EncodeSize, Write};
    use commonware_consensus::simplex::{scheme::Namespace, types::Subject};
    use commonware_cryptography::{
        Digest, certificate::Subject as CertificateSubject, impl_certificate_ml_dsa,
    };
    use commonware_utils::N5f1;

    /// Simplex subject paired with the voter's report.
    #[derive(Clone, Debug)]
    pub struct Reported<'a, D: Digest> {
        pub subject: Subject<'a, D>,
        pub report: &'a Report,
    }

    impl<D: Digest> CertificateSubject for Reported<'_, D> {
        type Namespace = Namespace;

        fn namespace<'b>(&self, derived: &'b Self::Namespace) -> &'b [u8] {
            self.subject.namespace(derived)
        }

        fn message(&self) -> Bytes {
            let base = self.subject.message();
            let mut out = Vec::with_capacity(base.len() + self.report.encode_size());
            out.extend_from_slice(&base);
            self.report.write(&mut out);
            out.into()
        }
    }

    impl_certificate_ml_dsa!(Reported<'a, D>, Namespace, N5f1);
}

/// Attestation signature for one validator's vote: a report and its ML-DSA-65 signature.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Vote {
    /// Validator's per-transaction verdict report (`Report::empty()` for nullify/finalize).
    pub report: Report,
    /// Deterministic ML-DSA-65 signature over `subject.message() || encode(report)`.
    pub signature: MlDsaSignature,
}

impl Write for Vote {
    fn write(&self, buf: &mut impl BufMut) {
        self.report.write(buf);
        self.signature.write(buf);
    }
}

impl EncodeSize for Vote {
    fn encode_size(&self) -> usize {
        self.report.encode_size() + self.signature.encode_size()
    }
}

impl MaxEncodeSize for Vote {
    const MAX_ENCODE_SIZE: usize = Report::MAX_ENCODE_SIZE + MlDsaSignature::SIZE;
}

impl Read for Vote {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, Error> {
        Ok(Self {
            report: Report::read(buf)?,
            signature: MlDsaSignature::read(buf)?,
        })
    }
}

impl AttestationSignature for Vote {
    // A vote's length is known only once its report is decoded, so it is decoded on receipt.
    fn read_lazy(buf: &mut impl Buf) -> Result<Lazy<Self>, Error> {
        Self::read(buf).map(Lazy::new)
    }
}

/// Quorum certificate containing the signer bitmap and one [`Vote`] per signer in signer order.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Certificate {
    /// Bitmap of participants whose votes appear in [`Self::votes`].
    pub signers: Signers,
    /// Individual votes ordered by signer index.
    pub votes: Vec<Vote>,
}

impl Certificate {
    /// Iterates over the reports carried by this certificate in signer order.
    pub fn reports(&self) -> impl ExactSizeIterator<Item = &Report> {
        self.votes.iter().map(|vote| &vote.report)
    }
}

impl Write for Certificate {
    fn write(&self, buf: &mut impl BufMut) {
        self.signers.write(buf);
        self.votes.write(buf);
    }
}

impl EncodeSize for Certificate {
    fn encode_size(&self) -> usize {
        self.signers.encode_size() + self.votes.encode_size()
    }
}

impl Read for Certificate {
    /// Upper bound on the participant count.
    type Cfg = usize;

    fn read_cfg(buf: &mut impl Buf, participants: &Self::Cfg) -> Result<Self, Error> {
        let signers = Signers::read_cfg(buf, participants)?;
        if signers.count() == 0 {
            return Err(Error::Invalid(
                "Certificate",
                "certificate contains no signers",
            ));
        }
        let votes = Vec::<Vote>::read_range(buf, ..=*participants)?;
        if signers.count() != votes.len() {
            return Err(Error::Invalid(
                "Certificate",
                "signers and votes counts differ",
            ));
        }
        Ok(Self { signers, votes })
    }
}

type ReportMap = BTreeMap<Round, BTreeMap<Vec<u8>, Report>>;

/// Shared registry of reports that a validator attaches to its notarize votes.
///
/// Keyed by `(round, payload)`. The first report recorded for a key stands so re-signing
/// produces identical bytes. Retains at most the latest 256 rounds.
#[derive(Clone, Debug, Default)]
pub struct Reports(Arc<Mutex<ReportMap>>);

impl Reports {
    /// Records `report` for `(round, payload)` if no report is already recorded for that key
    /// and `round` is not older than the retained window. Returns `true` if inserted.
    pub fn insert(&self, round: Round, payload: &[u8], report: Report) -> bool {
        let mut rounds = self.0.lock();
        if !rounds.contains_key(&round)
            && rounds.len() >= RETAINED_ROUNDS
            && rounds
                .first_key_value()
                .is_some_and(|(oldest, _)| round < *oldest)
        {
            return false;
        }
        let by_payload = rounds.entry(round).or_default();
        if by_payload.contains_key(payload) {
            return false;
        }
        by_payload.insert(payload.to_vec(), report);
        while rounds.len() > RETAINED_ROUNDS {
            rounds.pop_first();
        }
        true
    }

    /// Returns the report recorded for `(round, payload)`, if any.
    pub fn get(&self, round: Round, payload: &[u8]) -> Option<Report> {
        self.0.lock().get(&round)?.get(payload).cloned()
    }
}

/// Simplex certificate scheme whose attestations carry per-block MAC reports signed with ML-DSA-65.
#[derive(Clone, Debug)]
pub struct Scheme<P: PublicKey> {
    inner: inner::Scheme<P, MlDsa65>,
    reports: Reports,
}

impl<P: PublicKey> Scheme<P> {
    /// Creates a signing scheme for a participant whose ML-DSA-65 key is in `participants`.
    ///
    /// Returns `None` if `private_key` does not match any participant's signing key.
    pub fn signer(
        namespace: &[u8],
        participants: BiMap<P, MlDsaPublicKey>,
        private_key: MlDsaPrivateKey,
        reports: Reports,
    ) -> Option<Self> {
        let inner = inner::Scheme::signer(namespace, participants, private_key)?;
        Some(Self { inner, reports })
    }

    /// Creates a verifier-only scheme that authenticates votes and certificates without signing.
    pub fn verifier(namespace: &[u8], participants: BiMap<P, MlDsaPublicKey>) -> Self {
        Self {
            inner: inner::Scheme::verifier(namespace, participants),
            reports: Reports::default(),
        }
    }

    /// Returns the shared [`Reports`] registry used when signing notarize votes.
    pub const fn reports(&self) -> &Reports {
        &self.reports
    }

    /// Only notarize votes may carry a non-empty report.
    const fn accepts<D: Digest>(subject: &Subject<'_, D>, report: &Report) -> bool {
        matches!(subject, Subject::Notarize { .. }) || report.is_empty()
    }
}

impl<P: PublicKey> Verifier for Scheme<P> {
    type Subject<'a, D: Digest> = Subject<'a, D>;
    type Faults = N5f1;
    type PublicKey = P;
    type Certificate = Certificate;

    fn verify_certificate<R, D>(
        &self,
        rng: &mut R,
        subject: Self::Subject<'_, D>,
        certificate: &Self::Certificate,
        strategy: &impl Strategy,
    ) -> bool
    where
        R: CryptoRng,
        D: Digest,
    {
        let participants = self.inner.participants();
        if certificate.signers.len() != participants.len()
            || certificate.signers.count() != certificate.votes.len()
            || certificate.signers.count() < Widen::widen(participants.quorum::<N5f1>())
        {
            return false;
        }
        for (signer, vote) in certificate.signers.iter().zip(&certificate.votes) {
            if !Self::accepts(&subject, &vote.report) {
                return false;
            }
            let inner = Attestation::<inner::Scheme<P, MlDsa65>> {
                signer,
                signature: vote.signature.clone().into(),
            };
            if !self.inner.verify_attestation(
                rng,
                inner::Reported {
                    subject,
                    report: &vote.report,
                },
                &inner,
                strategy,
            ) {
                return false;
            }
        }
        true
    }

    fn is_batchable() -> bool {
        false
    }

    fn max_certificate_size(participants: u32) -> usize {
        BitMap::<1>::max_encode_size(u64::from(participants))
            + max_items_size(Widen::widen(participants), Vote::MAX_ENCODE_SIZE)
    }

    fn certificate_codec_config(&self) -> <Self::Certificate as Read>::Cfg {
        self.inner.participants().len()
    }

    fn certificate_codec_config_unbounded() -> <Self::Certificate as Read>::Cfg {
        u32::MAX as usize
    }
}

impl<P: PublicKey> CertificateScheme for Scheme<P> {
    type Signature = Vote;

    fn me(&self) -> Option<Membership> {
        self.inner.me()
    }

    fn participants(&self) -> &Set<Self::PublicKey> {
        self.inner.participants()
    }

    fn sign<D: Digest>(&self, subject: Self::Subject<'_, D>) -> Option<Attestation<Self>> {
        let report = match &subject {
            Subject::Notarize { proposal } => self
                .reports
                .get(proposal.round, proposal.payload.as_ref())?,
            Subject::Nullify { .. } | Subject::Finalize { .. } => Report::empty(),
        };
        let inner = self.inner.sign(inner::Reported {
            subject,
            report: &report,
        })?;
        let signature = inner.signature.get()?.clone();
        Some(Attestation {
            signer: inner.signer,
            signature: Vote { report, signature }.into(),
        })
    }

    fn verify_attestation<R, D>(
        &self,
        rng: &mut R,
        subject: Self::Subject<'_, D>,
        attestation: &Attestation<Self>,
        strategy: &impl Strategy,
    ) -> bool
    where
        R: CryptoRng,
        D: Digest,
    {
        let Some(vote) = attestation.signature.get() else {
            return false;
        };
        if !Self::accepts(&subject, &vote.report) {
            return false;
        }
        let inner = Attestation::<inner::Scheme<P, MlDsa65>> {
            signer: attestation.signer,
            signature: vote.signature.clone().into(),
        };
        self.inner.verify_attestation(
            rng,
            inner::Reported {
                subject,
                report: &vote.report,
            },
            &inner,
            strategy,
        )
    }

    fn optimistic_assemble<'a, R, D, I, J>(
        &self,
        rng: &mut R,
        subject: Self::Subject<'_, D>,
        pending: I,
        verified: J,
        strategy: &impl Strategy,
    ) -> Result<Self::Certificate, Verification<Self>>
    where
        R: CryptoRng,
        D: Digest,
        I: IntoIterator<Item = Attestation<Self>>,
        I::IntoIter: ExactSizeIterator + Send,
        J: IntoIterator<Item = &'a Attestation<Self>>,
        J::IntoIter: Send,
    {
        // Verify every vote before assembly because certificates are embedded in blocks.
        verify_then_assemble::<Self, _, D, _, _>(self, rng, subject, pending, verified, strategy)
    }

    fn assemble<I>(
        &self,
        attestations: NonEmpty<I>,
        _strategy: &impl Strategy,
    ) -> Result<Self::Certificate, AssemblyError>
    where
        I: Iterator<Item = Attestation<Self>> + Send,
    {
        let participants = self.inner.participants();
        let mut entries = Vec::new();
        for Attestation { signer, signature } in attestations {
            if participants.key(signer).is_none() {
                return Err(AssemblyError::UnknownSigner(signer));
            }
            let vote = signature
                .get()
                .cloned()
                .ok_or(AssemblyError::MalformedSignature(signer))?;
            entries.push((signer, vote));
        }

        entries.sort_by_key(|(signer, _)| *signer);
        let (signers, votes): (Vec<Participant>, Vec<Vote>) = entries.into_iter().unzip();
        let signers = Signers::try_from((participants, signers))?;
        let required = participants.quorum::<N5f1>();
        let found = u32::try_from(signers.count()).expect("signer count fits u32");
        if found < required {
            return Err(AssemblyError::InsufficientAttestations(required, found));
        }

        Ok(Certificate { signers, votes })
    }

    fn is_attributable() -> bool {
        true
    }
}

/// Test fixture of validators whose ML-DSA-65 signing key is also their network identity.
#[cfg(test)]
pub struct Fixture {
    /// Sorted validator ML-DSA-65 public keys.
    pub participants: Vec<MlDsaPublicKey>,
    /// Per-validator ML-DSA-65 private keys, in participant order.
    pub private_keys: Vec<MlDsaPrivateKey>,
    /// Per-validator signing schemes, in participant order.
    pub schemes: Vec<Scheme<MlDsaPublicKey>>,
    /// Verifier-only scheme for the committee.
    pub verifier: Scheme<MlDsaPublicKey>,
}

/// Builds a test fixture of `n` validators whose ML-DSA-65 signing key is also their identity.
#[cfg(test)]
pub fn fixture<R: CryptoRng>(rng: &mut R, namespace: &[u8], n: u32) -> Fixture {
    use commonware_cryptography::Signer as _;
    use commonware_math::algebra::Random as _;
    use commonware_utils::TryFromIterator as _;

    let mut keys: Vec<(MlDsaPublicKey, MlDsaPrivateKey)> = (0..n)
        .map(|_| {
            let sk = MlDsaPrivateKey::random(&mut *rng);
            (sk.public_key(), sk)
        })
        .collect();
    keys.sort_by(|a, b| a.0.cmp(&b.0));
    let participants: Vec<MlDsaPublicKey> = keys.iter().map(|(pk, _)| pk.clone()).collect();
    let private_keys: Vec<MlDsaPrivateKey> = keys.into_iter().map(|(_, sk)| sk).collect();
    let map = BiMap::try_from_iter(participants.iter().cloned().map(|pk| (pk.clone(), pk)))
        .expect("unique ML-DSA-65 keys");
    let schemes = private_keys
        .iter()
        .cloned()
        .map(|sk| {
            Scheme::signer(namespace, map.clone(), sk, Reports::default())
                .expect("signing key is in participant map")
        })
        .collect();
    let verifier = Scheme::verifier(namespace, map);
    Fixture {
        participants,
        private_keys,
        schemes,
        verifier,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_codec::{Copying, Decode, DecodeExt, Encode};
    use commonware_consensus::{
        Automaton, CertifiableAutomaton, Handoff, Monitor as _, Relay,
        simplex::{
            self, Engine,
            config::{self, ForwardPolicy, SkipBudget, SkipPolicy},
            elector::RoundRobin,
            max_payload_size, mocks,
            types::{
                Certificate as SimplexCertificate, Finalization, Finalize, Notarization, Notarize,
                Nullification, Nullify, Proposal, Vote as SimplexVote,
            },
        },
        types::{Epoch, View, ViewDelta},
    };
    use commonware_cryptography::{Hasher as _, Sha256, sha256::Digest as Sha256Digest};
    use commonware_math::algebra::Random as _;
    use commonware_parallel::Sequential;
    use commonware_utils::{Faults, NZDuration, NZU16, NZU32, NZUsize, non_empty, test_rng};

    const NAMESPACE: &[u8] = b"_COMMONWARE_MAC_SCHEME_TEST";

    fn sample_proposal(view: u64, tag: &[u8]) -> Proposal<Sha256Digest> {
        Proposal::new(
            Round::new(Epoch::new(1), View::new(view)),
            View::new(view.saturating_sub(1)),
            Sha256::hash(&[tag]),
        )
    }

    #[test]
    fn reports_first_write_wins_and_retention_bounded() {
        let reports = Reports::default();
        let round = Round::new(Epoch::new(1), View::new(5));
        let payload = Sha256::hash(&[b"block-5"]);
        let first = Report::new(&[true, false]);
        let second = Report::new(&[false, true]);

        assert!(reports.insert(round, payload.as_ref(), first.clone()));
        assert!(!reports.insert(round, payload.as_ref(), second));
        assert_eq!(reports.get(round, payload.as_ref()), Some(first));

        // Different payload in same round has its own entry.
        let other = Sha256::hash(&[b"block-5b"]);
        assert!(reports.insert(round, other.as_ref(), Report::empty()));
        assert_eq!(reports.get(round, other.as_ref()), Some(Report::empty()));

        // Retention keeps at most RETAINED_ROUNDS latest rounds and ignores older inserts.
        let bounded = Reports::default();
        for view in 1..=(RETAINED_ROUNDS as u64 + 20) {
            let r = Round::new(Epoch::new(1), View::new(view));
            assert!(bounded.insert(r, payload.as_ref(), Report::empty()));
        }
        assert!(
            bounded
                .get(Round::new(Epoch::new(1), View::new(1)), payload.as_ref())
                .is_none()
        );
        assert!(
            bounded
                .get(Round::new(Epoch::new(1), View::new(20)), payload.as_ref())
                .is_none()
        );
        assert!(
            bounded
                .get(Round::new(Epoch::new(1), View::new(21)), payload.as_ref())
                .is_some()
        );
        assert!(!bounded.insert(
            Round::new(Epoch::new(1), View::new(1)),
            payload.as_ref(),
            Report::empty(),
        ));
    }

    #[test]
    fn sign_verify_tamper_quorum_and_determinism() {
        let mut rng = test_rng();
        let fix = fixture(&mut rng, NAMESPACE, 6);
        let proposal = sample_proposal(7, b"proposal-7");
        let other_proposal = sample_proposal(7, b"proposal-7-other");
        let notarize = Subject::Notarize {
            proposal: &proposal,
        };

        // Notarize without a recorded report signs nothing.
        assert!(fix.schemes[0].sign(notarize).is_none());

        // First recorded report stands, and signing twice yields identical wire bytes.
        let report_a = Report::new(&[true, false, true, true]);
        let report_b = Report::new(&[false, false, false, false]);
        assert!(fix.schemes[0].reports().insert(
            proposal.round,
            proposal.payload.as_ref(),
            report_a.clone()
        ));
        assert!(!fix.schemes[0].reports().insert(
            proposal.round,
            proposal.payload.as_ref(),
            report_b.clone()
        ));

        let att1 = fix.schemes[0].sign(notarize).unwrap();
        let att2 = fix.schemes[0].sign(notarize).unwrap();
        assert_eq!(att1.encode(), att2.encode());
        assert_eq!(att1.signature.get().unwrap().report, report_a);
        assert!(
            fix.verifier
                .verify_attestation(&mut rng, notarize, &att1, &Sequential)
        );

        // Tampering with the report or moving it to another subject or signer fails.
        let mut tampered_vote = att1.signature.get().unwrap().clone();
        tampered_vote.report = report_b.clone();
        let tampered = Attestation {
            signer: att1.signer,
            signature: tampered_vote.into(),
        };
        assert!(
            !fix.verifier
                .verify_attestation(&mut rng, notarize, &tampered, &Sequential)
        );
        assert!(!fix.verifier.verify_attestation(
            &mut rng,
            Subject::Notarize {
                proposal: &other_proposal,
            },
            &att1,
            &Sequential,
        ));
        let wrong_signer = Attestation {
            signer: Participant::new(1),
            signature: att1.signature.clone(),
        };
        assert!(
            !fix.verifier
                .verify_attestation(&mut rng, notarize, &wrong_signer, &Sequential,)
        );

        // Cross-kind domain separation: Notarize with empty report is not valid for Finalize,
        // and Finalize is not valid for Notarize on the same proposal.
        let sep_proposal = sample_proposal(9, b"sep");
        assert!(fix.schemes[0].reports().insert(
            sep_proposal.round,
            sep_proposal.payload.as_ref(),
            Report::empty()
        ));
        let sep_notarize = Subject::Notarize {
            proposal: &sep_proposal,
        };
        let sep_finalize = Subject::Finalize {
            proposal: &sep_proposal,
        };
        let notarize_empty = fix.schemes[0].sign(sep_notarize).unwrap();
        let finalize_att = fix.schemes[0].sign(sep_finalize).unwrap();
        assert!(!fix.verifier.verify_attestation(
            &mut rng,
            sep_finalize,
            &notarize_empty,
            &Sequential,
        ));
        assert!(!fix.verifier.verify_attestation(
            &mut rng,
            sep_notarize,
            &finalize_att,
            &Sequential,
        ));

        // Nullify and Finalize sign with empty report, and non-empty reports are rejected.
        for subj in [
            Subject::Nullify {
                round: proposal.round,
            },
            Subject::Finalize {
                proposal: &proposal,
            },
        ] {
            let att = fix.schemes[0].sign(subj).unwrap();
            assert!(att.signature.get().unwrap().report.is_empty());
            assert!(
                fix.verifier
                    .verify_attestation(&mut rng, subj, &att, &Sequential)
            );
            let mut bad_vote = att.signature.get().unwrap().clone();
            bad_vote.report = report_a.clone();
            let bad_att = Attestation {
                signer: att.signer,
                signature: bad_vote.into(),
            };
            assert!(
                !fix.verifier
                    .verify_attestation(&mut rng, subj, &bad_att, &Sequential)
            );

            // A certificate carrying a non-empty report for nullify/finalize also fails.
            let mut valid_atts: Vec<_> = fix.schemes[..5]
                .iter()
                .map(|s| s.sign(subj).unwrap())
                .collect();
            let valid_cert = fix
                .verifier
                .assemble(non_empty![@valid_atts.drain(..)], &Sequential)
                .unwrap();
            assert!(
                fix.verifier
                    .verify_certificate(&mut rng, subj, &valid_cert, &Sequential,)
            );
            let mut bad_cert = valid_cert;
            bad_cert.votes[0].report = report_a.clone();
            assert!(
                !fix.verifier
                    .verify_certificate(&mut rng, subj, &bad_cert, &Sequential)
            );
        }

        // Record distinct reports on all 6 validators and check quorum = n - f = 5.
        let mut attestations = Vec::new();
        for (i, scheme) in fix.schemes.iter().enumerate() {
            let r = if i % 2 == 0 {
                report_a.clone()
            } else {
                report_b.clone()
            };
            scheme
                .reports()
                .insert(proposal.round, proposal.payload.as_ref(), r);
            attestations.push(scheme.sign(notarize).unwrap());
        }

        // Below quorum (4 < 5) fails to assemble and fails to verify even if constructed directly.
        assert!(matches!(
            fix.verifier
                .assemble(non_empty![@attestations[..4].iter().cloned()], &Sequential),
            Err(AssemblyError::InsufficientAttestations(5, 4))
        ));
        let subquorum = Certificate {
            signers: Signers::new(6, (0..4).map(Participant::new)).unwrap(),
            votes: attestations[..4]
                .iter()
                .map(|a| a.signature.get().unwrap().clone())
                .collect(),
        };
        assert!(
            !fix.verifier
                .verify_certificate(&mut rng, notarize, &subquorum, &Sequential)
        );

        // Quorum of 5 assembles and verifies.
        let cert = fix
            .verifier
            .assemble(non_empty![@attestations[..5].iter().cloned()], &Sequential)
            .unwrap();
        assert_eq!(cert.signers.count(), 5);
        assert!(
            fix.verifier
                .verify_certificate(&mut rng, notarize, &cert, &Sequential)
        );

        // Certificate with wrong bitmap length (5 bits instead of 6) fails verify_certificate.
        let short_bitmap = Certificate {
            signers: Signers::new(5, (0..5).map(Participant::new)).unwrap(),
            votes: cert.votes.clone(),
        };
        assert!(
            !fix.verifier
                .verify_certificate(&mut rng, notarize, &short_bitmap, &Sequential)
        );

        // At n = 7, N5f1 quorum is 6 whereas N3f1 quorum would be 5: 5 votes must fail, 6 succeed.
        let fix7 = fixture(&mut rng, NAMESPACE, 7);
        let prop7 = sample_proposal(11, b"n7");
        let subj7 = Subject::Notarize { proposal: &prop7 };
        let mut atts7 = Vec::new();
        for scheme in &fix7.schemes {
            scheme
                .reports()
                .insert(prop7.round, prop7.payload.as_ref(), report_a.clone());
            atts7.push(scheme.sign(subj7).unwrap());
        }
        assert!(matches!(
            fix7.verifier
                .assemble(non_empty![@atts7[..5].iter().cloned()], &Sequential),
            Err(AssemblyError::InsufficientAttestations(6, 5))
        ));
        let subquorum7 = Certificate {
            signers: Signers::new(7, (0..5).map(Participant::new)).unwrap(),
            votes: atts7[..5]
                .iter()
                .map(|a| a.signature.get().unwrap().clone())
                .collect(),
        };
        assert!(
            !fix7
                .verifier
                .verify_certificate(&mut rng, subj7, &subquorum7, &Sequential)
        );
        let cert7 = fix7
            .verifier
            .assemble(non_empty![@atts7[..6].iter().cloned()], &Sequential)
            .unwrap();
        assert!(
            fix7.verifier
                .verify_certificate(&mut rng, subj7, &cert7, &Sequential)
        );

        // Certificate with one bad vote fails verify_certificate, and optimistic_assemble rejects it.
        let mut bad_cert = cert.clone();
        bad_cert.votes[2].report = Report::empty();
        assert!(
            !fix.verifier
                .verify_certificate(&mut rng, notarize, &bad_cert, &Sequential)
        );

        let mut bad_pending = attestations[..5].to_vec();
        bad_pending[0] = tampered;
        let err = fix
            .verifier
            .optimistic_assemble(
                &mut rng,
                notarize,
                bad_pending,
                std::iter::empty(),
                &Sequential,
            )
            .unwrap_err();
        assert_eq!(err.invalid, vec![Participant::new(0)]);
    }

    #[test]
    fn codec_roundtrip_and_malformed_encodings() {
        let mut rng = test_rng();
        let fix = fixture(&mut rng, NAMESPACE, 6);
        let proposal = sample_proposal(3, b"codec");
        let subject = Subject::Notarize {
            proposal: &proposal,
        };
        let report = Report::new(&[true, false, true, false, false]);
        let mut atts = Vec::new();
        for scheme in &fix.schemes[..5] {
            scheme
                .reports()
                .insert(proposal.round, proposal.payload.as_ref(), report.clone());
            atts.push(scheme.sign(subject).unwrap());
        }

        // Vote round trip and truncation rejection.
        let vote = atts[0].signature.get().unwrap().clone();
        let vote_bytes = vote.encode();
        assert_eq!(vote_bytes.len(), vote.encode_size());
        assert!(vote_bytes.len() <= Vote::MAX_ENCODE_SIZE);
        assert_eq!(Vote::decode(vote_bytes.clone()).unwrap(), vote);
        for cut in [0, 1, vote_bytes.len() - 1] {
            assert!(Vote::decode(Copying(&vote_bytes[..cut])).is_err());
        }

        // Certificate round trip and malformed rejections.
        let cert = fix
            .verifier
            .assemble(non_empty![@atts], &Sequential)
            .unwrap();
        let cert_bytes = cert.encode();
        assert_eq!(cert_bytes.len(), cert.encode_size());
        let cfg = fix.verifier.certificate_codec_config();
        assert_eq!(
            Certificate::decode_cfg(cert_bytes.clone(), &cfg).unwrap(),
            cert
        );
        assert!(
            Certificate::decode_cfg(Copying(&cert_bytes[..cert_bytes.len() - 1]), &cfg).is_err()
        );
        assert!(Certificate::decode_cfg(cert_bytes, &4).is_err());

        // Zero signers rejected.
        let mut empty_signers = Vec::new();
        Signers::new(6, std::iter::empty())
            .unwrap()
            .write(&mut empty_signers);
        Vec::<Vote>::new().write(&mut empty_signers);
        assert!(Certificate::decode_cfg(Copying(&empty_signers), &6).is_err());

        // Signers count != votes count rejected.
        let mut mismatch = Vec::new();
        cert.signers.write(&mut mismatch);
        cert.votes[..4].to_vec().write(&mut mismatch);
        assert!(Certificate::decode_cfg(Copying(&mismatch), &6).is_err());
    }

    #[test]
    fn max_sizes_hold_at_n6_and_n128() {
        let mut rng = test_rng();
        let worst_report = Report::new(&[false; Report::MAX_ENTRIES]);
        assert_eq!(worst_report.encode().len(), Report::MAX_ENCODE_SIZE);

        for n in [6u32, 128] {
            let fix = fixture(&mut rng, NAMESPACE, n);
            let round = Round::new(Epoch::new(u64::MAX), View::new(u64::MAX));
            let proposal = Proposal::new(
                round,
                View::new(u64::MAX - 1),
                Sha256Digest::random(&mut rng),
            );
            let subject = Subject::Notarize {
                proposal: &proposal,
            };

            let mut notarizes = Vec::with_capacity(n as usize);
            let mut nullifies = Vec::with_capacity(n as usize);
            let mut finalizes = Vec::with_capacity(n as usize);
            for scheme in &fix.schemes {
                scheme.reports().insert(
                    proposal.round,
                    proposal.payload.as_ref(),
                    worst_report.clone(),
                );
                notarizes.push(Notarize::sign(scheme, proposal.clone()).unwrap());
                nullifies.push(Nullify::sign::<Sha256Digest>(scheme, round).unwrap());
                finalizes.push(Finalize::sign(scheme, proposal.clone()).unwrap());
            }

            // Widest vote with worst-case report and widest participant varint.
            let widest_att = Attestation::<Scheme<MlDsaPublicKey>> {
                signer: Participant::new(u32::MAX),
                signature: notarizes[0].attestation.signature.clone(),
            };
            let vote_size = widest_att.signature.get().unwrap().encode().len();
            assert_eq!(vote_size, Vote::MAX_ENCODE_SIZE);
            let simplex_vote = SimplexVote::Notarize(Notarize {
                proposal: proposal.clone(),
                attestation: widest_att,
            });
            assert_eq!(
                simplex_vote.encode().len(),
                SimplexVote::<Scheme<MlDsaPublicKey>, Sha256Digest>::MAX_ENCODE_SIZE
            );

            // Widest certificate with all n signers carrying worst-case reports.
            let notarization =
                Notarization::from_notarizes(&fix.schemes[0], non_empty![@&notarizes], &Sequential)
                    .unwrap();
            assert!(fix.verifier.verify_certificate(
                &mut rng,
                subject,
                &notarization.certificate,
                &Sequential,
            ));
            let cert_len = notarization.certificate.encode().len();
            assert!(cert_len <= Scheme::<MlDsaPublicKey>::max_certificate_size(n));

            let nullification = Nullification::from_nullifies(
                &fix.schemes[0],
                non_empty![@&nullifies],
                &Sequential,
            )
            .unwrap();
            let finalization =
                Finalization::from_finalizes(&fix.schemes[0], non_empty![@&finalizes], &Sequential)
                    .unwrap();

            let bound = max_payload_size::<Scheme<MlDsaPublicKey>, Sha256Digest>(n);
            assert!(simplex_vote.encode().len() <= bound);
            for cert in [
                SimplexCertificate::Notarization(notarization),
                SimplexCertificate::Nullification(nullification),
                SimplexCertificate::Finalization(finalization),
            ] {
                assert!(
                    cert.encode().len()
                        <= SimplexCertificate::<Scheme<MlDsaPublicKey>, Sha256Digest>::max_encode_size(n)
                );
                assert!(cert.encode().len() <= bound);
            }
        }
    }

    /// Wraps the mock Simplex application to record `Report::empty()` before voting.
    #[derive(Clone)]
    struct ReportingApp {
        inner: mocks::application::Mailbox<Sha256Digest, MlDsaPublicKey>,
        reports: Reports,
    }

    impl Automaton for ReportingApp {
        type Digest = Sha256Digest;
        type Context = simplex::types::Context<Sha256Digest, MlDsaPublicKey>;

        async fn propose(
            &mut self,
            context: Self::Context,
        ) -> commonware_utils::channel::oneshot::Receiver<Self::Digest> {
            let rx = self.inner.propose(context.clone()).await;
            let (tx, out) = commonware_utils::channel::oneshot::channel();
            if let Ok(digest) = rx.await {
                self.reports
                    .insert(context.round, digest.as_ref(), Report::empty());
                let _ = tx.send(digest);
            }
            out
        }

        async fn verify(
            &mut self,
            context: Self::Context,
            payload: Self::Digest,
        ) -> commonware_utils::channel::oneshot::Receiver<bool> {
            self.reports
                .insert(context.round, payload.as_ref(), Report::empty());
            self.inner.verify(context, payload).await
        }
    }

    impl CertifiableAutomaton for ReportingApp {
        async fn prepare(
            &mut self,
            context: Self::Context,
        ) -> commonware_utils::channel::oneshot::Receiver<Handoff<Self::Digest>> {
            self.inner.prepare(context).await
        }

        async fn certify(
            &mut self,
            round: Round,
            payload: Self::Digest,
        ) -> commonware_utils::channel::oneshot::Receiver<bool> {
            self.inner.certify(round, payload).await
        }
    }

    impl Relay for ReportingApp {
        type Digest = Sha256Digest;
        type PublicKey = MlDsaPublicKey;
        type Plan = simplex::Plan<MlDsaPublicKey>;

        fn broadcast(
            &mut self,
            payload: Self::Digest,
            plan: Self::Plan,
        ) -> commonware_actor::Feedback {
            self.inner.broadcast(payload, plan)
        }
    }

    #[test]
    fn simplex_end_to_end_sanity_n6() {
        use commonware_p2p::{
            max_message_size,
            simulated::{Config as NetConfig, Link, Network},
        };
        use commonware_runtime::{
            Quota, Runner as _, Spawner as _, Supervisor as _, buffer::paged::CacheRef,
            deterministic,
        };
        use commonware_utils::probability;
        use futures::future::join_all;
        use std::time::Duration;

        let n = 6u32;
        let quorum = N5f1::quorum(n) as usize;
        let target = View::new(10);
        let executor = deterministic::Runner::timed(Duration::from_secs(120));
        executor.start(|mut context| async move {
            let fix = fixture(&mut context, NAMESPACE, n);
            let (network, oracle) = Network::new_with_peers(
                context.child("network"),
                NetConfig {
                    max_size: max_message_size([max_payload_size::<
                        Scheme<MlDsaPublicKey>,
                        Sha256Digest,
                    >(n)]),
                    max_peers_per_set: NZUsize!(n as usize),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(1),
                },
                fix.participants.clone(),
            )
            .await;
            network.start();

            let quota = Quota::per_second(NZU32!(1024));
            let link = Link {
                latency: Duration::from_millis(10),
                jitter: Duration::from_millis(1),
                success_rate: probability!(1.0),
            };
            for (i, v1) in fix.participants.iter().enumerate() {
                for (j, v2) in fix.participants.iter().enumerate() {
                    if i != j {
                        oracle
                            .add_link(v1.clone(), v2.clone(), link.clone())
                            .await
                            .unwrap();
                    }
                }
            }

            let relay = Arc::new(mocks::relay::Relay::<Sha256Digest, _>::new());
            let elector = RoundRobin::<Sha256>::default();
            let mut reporters = Vec::new();
            let mut handles = Vec::new();
            for (idx, validator) in fix.participants.iter().enumerate() {
                let vctx = context
                    .child("validator")
                    .with_attribute("public_key", validator);
                let control = oracle.control(validator.clone());
                let pending = control.register(0, quota).await.unwrap();
                let recovered = control.register(1, quota).await.unwrap();
                let resolver = control.register(2, quota).await.unwrap();

                let reporter = mocks::reporter::Reporter::new(
                    vctx.child("reporter"),
                    mocks::reporter::Config {
                        participants: fix.participants.clone().try_into().unwrap(),
                        scheme: fix.schemes[idx].clone(),
                        elector: elector.clone(),
                    },
                );
                reporters.push(reporter.clone());

                let (app_actor, app_mailbox) = mocks::application::Application::new(
                    vctx.child("application"),
                    mocks::application::Config::<Sha256, _> {
                        relay: relay.clone(),
                        me: validator.clone(),
                        propose_latency: (10.0, 5.0),
                        verify_latency: (10.0, 5.0),
                        certify_latency: (10.0, 5.0),
                        should_certify: mocks::application::Certifier::Always,
                    },
                );
                app_actor.start();
                let gated = ReportingApp {
                    inner: app_mailbox,
                    reports: fix.schemes[idx].reports().clone(),
                };

                let engine = Engine::new(
                    vctx.child("engine"),
                    config::Config {
                        scheme: fix.schemes[idx].clone(),
                        elector: elector.clone(),
                        blocker: control,
                        automaton: gated.clone(),
                        relay: gated,
                        reporter,
                        strategy: Sequential,
                        partition: validator.to_string(),
                        mailbox_size: NZUsize!(1024),
                        epoch: Epoch::new(1),
                        floor: config::Floor::Genesis(mocks::application::genesis::<Sha256>(
                            Epoch::new(1),
                        )),
                        leader_timeout: Duration::from_secs(2),
                        certification_timeout: Duration::from_secs(3),
                        timeout_retry: Duration::from_secs(10),
                        fetch_timeout: NZDuration!(Duration::from_secs(1)),
                        fetch_retry_delay: Duration::from_millis(100),
                        view_retention: ViewDelta::new(5),
                        skip: SkipPolicy::Enabled {
                            timeout: Duration::from_secs(12),
                            budget: SkipBudget::Participants,
                        },
                        replay_buffer: NZUsize!(1024 * 1024),
                        write_buffer: NZUsize!(1024 * 1024),
                        page_cache: CacheRef::new(NZU16!(1024), NZUsize!(10)),
                        forward: ForwardPolicy::Disabled,
                        track_historical_votes: false,
                    },
                );
                handles.push(engine.start(pending, recovered, resolver));
            }

            let mut waiters = Vec::new();
            for reporter in &mut reporters {
                let (mut latest, mut monitor) = reporter.subscribe().await;
                waiters.push(context.child("waiter").spawn(move |_| async move {
                    while latest < target {
                        latest = monitor.recv().await.expect("monitor closed");
                    }
                }));
            }
            join_all(waiters).await;

            for reporter in &reporters {
                reporter.assert_no_faults();
                reporter.assert_no_invalid();
                let notarizations = reporter.notarizations.lock();
                assert!(!notarizations.is_empty());
                for notarization in notarizations.values() {
                    assert!(notarization.certificate.signers.count() >= quorum);
                }
                let finalizations = reporter.finalizations.lock();
                assert!(!finalizations.is_empty());
                for (finalization, _) in finalizations.values() {
                    assert!(finalization.certificate.signers.count() >= quorum);
                }
            }
            assert!(oracle.blocked().await.unwrap().is_empty());
        });
    }
}
