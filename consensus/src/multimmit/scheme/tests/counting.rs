//! Structural checks run before any signature check.
//!
//! [`Counting`] is the FN-DSA suite with every role wrapped to count the signatures,
//! bundles, and certificates it is asked to verify, so these tests observe exactly which
//! artifacts reach the role schemes.

use super::*;
use commonware_cryptography::{
    Digest as DigestTrait,
    certificate::{AssemblyError, Membership, Term, Verification},
};
use commonware_parallel::Strategy;
use commonware_utils::{Participant, iter::NonEmpty, ordered::Set};
use rand_core::CryptoRng;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

/// A role scheme that counts every verification it performs.
#[derive(Clone, Debug)]
pub(super) struct Counted<R> {
    inner: R,
    checks: Arc<AtomicUsize>,
}

impl<R> Counted<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            checks: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn record(&self, checks: usize) {
        self.checks.fetch_add(checks, Ordering::SeqCst);
    }

    /// Returns how many signatures, bundles, and certificates this role has verified.
    pub(super) fn checks(&self) -> usize {
        self.checks.load(Ordering::SeqCst)
    }
}

fn unwrap<R>(attestation: &certificate::Attestation<Counted<R>>) -> certificate::Attestation<R>
where
    R: certificate::Attester,
{
    certificate::Attestation {
        signer: attestation.signer,
        signature: attestation.signature.clone(),
    }
}

fn unwrap_owned<R>(attestation: certificate::Attestation<Counted<R>>) -> certificate::Attestation<R>
where
    R: certificate::Attester,
{
    certificate::Attestation {
        signer: attestation.signer,
        signature: attestation.signature,
    }
}

fn wrap<R>(attestation: certificate::Attestation<R>) -> certificate::Attestation<Counted<R>>
where
    R: certificate::Attester,
{
    certificate::Attestation {
        signer: attestation.signer,
        signature: attestation.signature,
    }
}

fn wrap_verification<R>(verification: Verification<R>) -> Verification<Counted<R>>
where
    R: certificate::Attester,
{
    Verification::new(
        verification.verified.into_iter().map(wrap).collect(),
        verification.invalid,
    )
}

impl<R> Verifier for Counted<R>
where
    R: certificate::Attester,
{
    type Subject<'a, D: DigestTrait> = R::Subject<'a, D>;
    type Faults = R::Faults;
    type Certificate = R::Certificate;

    fn verify_certificate<G, D>(
        &self,
        rng: &mut G,
        subject: Self::Subject<'_, D>,
        certificate: &Self::Certificate,
        strategy: &impl Strategy,
    ) -> bool
    where
        G: CryptoRng,
        D: DigestTrait,
    {
        self.record(1);
        self.inner
            .verify_certificate::<_, D>(rng, subject, certificate, strategy)
    }

    fn verify_certificates<'a, G, D>(
        &self,
        rng: &mut G,
        certificates: &[(Self::Subject<'a, D>, &'a Self::Certificate)],
        strategy: &impl Strategy,
    ) -> Vec<bool>
    where
        G: CryptoRng,
        D: DigestTrait,
    {
        self.record(certificates.len());
        self.inner
            .verify_certificates::<_, D>(rng, certificates, strategy)
    }

    fn max_certificate_size(participants: u32) -> usize {
        R::max_certificate_size(participants)
    }

    fn certificate_codec_config(&self) -> <Self::Certificate as Read>::Cfg {
        self.inner.certificate_codec_config()
    }
}

impl<R: certificate::Attester> certificate::Roster for Counted<R> {
    type Name = R::Name;

    fn me(&self) -> Option<Membership> {
        self.inner.me()
    }

    fn participants(&self) -> &Set<Self::Name> {
        self.inner.participants()
    }
}

impl<R: certificate::Attester> certificate::Attester for Counted<R> {
    type Signature = R::Signature;

    fn is_batchable() -> bool {
        R::is_batchable()
    }

    fn verify_attestation<G, D>(
        &self,
        rng: &mut G,
        subject: Self::Subject<'_, D>,
        attestation: &certificate::Attestation<Self>,
        strategy: &impl Strategy,
    ) -> bool
    where
        G: CryptoRng,
        D: DigestTrait,
    {
        self.record(1);
        self.inner
            .verify_attestation::<_, D>(rng, subject, &unwrap(attestation), strategy)
    }

    fn verify_attestations<G, D, I>(
        &self,
        rng: &mut G,
        subject: Self::Subject<'_, D>,
        attestations: I,
        strategy: &impl Strategy,
    ) -> Verification<Self>
    where
        G: CryptoRng,
        D: DigestTrait,
        I: IntoIterator<Item = certificate::Attestation<Self>>,
    {
        let attestations = attestations
            .into_iter()
            .map(|attestation| unwrap(&attestation))
            .collect::<Vec<_>>();
        self.record(attestations.len());
        wrap_verification(self.inner.verify_attestations::<_, D, _>(
            rng,
            subject,
            attestations,
            strategy,
        ))
    }

    fn optimistic_assemble<'a, G, D, I, J>(
        &self,
        rng: &mut G,
        subject: Self::Subject<'_, D>,
        pending: I,
        verified: J,
        strategy: &impl Strategy,
    ) -> Result<Self::Certificate, Verification<Self>>
    where
        G: CryptoRng,
        D: DigestTrait,
        I: IntoIterator<Item = certificate::Attestation<Self>>,
        I::IntoIter: ExactSizeIterator,
        J: IntoIterator<Item = &'a certificate::Attestation<Self>>,
    {
        let pending = pending
            .into_iter()
            .map(|attestation| unwrap(&attestation))
            .collect::<Vec<_>>();
        let verified = verified.into_iter().map(unwrap).collect::<Vec<_>>();
        self.record(pending.len() + 1);
        self.inner
            .optimistic_assemble::<_, D, _, _>(rng, subject, pending, verified.iter(), strategy)
            .map_err(wrap_verification)
    }

    fn assemble<I>(
        &self,
        attestations: NonEmpty<I>,
        strategy: &impl Strategy,
    ) -> Result<Self::Certificate, AssemblyError>
    where
        I: Iterator<Item = certificate::Attestation<Self>>,
    {
        let attestations = attestations
            .into_iter()
            .map(|attestation| unwrap(&attestation))
            .collect::<Vec<_>>();
        self.inner.assemble(
            NonEmpty::try_new(attestations.into_iter())
                .expect("unwrapping must keep the input non-empty"),
            strategy,
        )
    }

    fn requires_external_evidence() -> bool {
        R::requires_external_evidence()
    }

    fn is_attributable() -> bool {
        R::is_attributable()
    }

    fn is_shrinkable<D: DigestTrait>(
        &self,
        subject: Self::Subject<'_, D>,
        certificate: &Self::Certificate,
    ) -> bool {
        self.inner.is_shrinkable(subject, certificate)
    }

    fn shrink<'a, G, D, I, J>(
        &self,
        rng: &mut G,
        subject: Self::Subject<'_, D>,
        certificate: Self::Certificate,
        pending: I,
        verified: J,
        strategy: &impl Strategy,
    ) -> (Self::Certificate, Vec<Participant>)
    where
        G: CryptoRng,
        D: DigestTrait,
        I: IntoIterator<Item = certificate::Attestation<Self>>,
        J: IntoIterator<Item = &'a certificate::Attestation<Self>>,
    {
        // Skip accounting when no signature can improve the certificate.
        if !self.inner.is_shrinkable(subject.clone(), &certificate) {
            return (certificate, Vec::new());
        }

        // Record the pending batch size before delegating with unwrapped attestations.
        let pending: Vec<_> = pending.into_iter().map(unwrap_owned).collect();
        let verified: Vec<_> = verified.into_iter().map(unwrap).collect();
        self.record(pending.len());
        self.inner.shrink(
            rng,
            subject,
            certificate,
            pending,
            verified.iter(),
            strategy,
        )
    }
}

impl<R: certificate::Signer> certificate::Signer for Counted<R> {
    fn sign<D: DigestTrait>(
        &self,
        subject: Self::Subject<'_, D>,
    ) -> Option<certificate::Attestation<Self>> {
        self.inner.sign::<D>(subject).map(wrap)
    }
}

type OrdinaryRole = fn_dsa::ordinary::Scheme<Ed25519PublicKey, FnDsa512>;

impl Bundler for Counted<OrdinaryRole> {
    type Bundle = <OrdinaryRole as Bundler>::Bundle;

    fn bundle<'a, I>(&self, attestations: NonEmpty<I>) -> Result<Self::Bundle, AssemblyError>
    where
        I: Iterator<Item = &'a certificate::Attestation<Self>>,
    {
        let attestations = attestations.into_iter().map(unwrap).collect::<Vec<_>>();
        self.inner.bundle(
            NonEmpty::try_new(attestations.iter())
                .expect("unwrapping must keep the input non-empty"),
        )
    }

    fn verify_bundle<G, D>(
        &self,
        rng: &mut G,
        terms: &[Term<'_, Self, D>],
        bundle: &Self::Bundle,
        strategy: &impl Strategy,
    ) -> bool
    where
        G: CryptoRng,
        D: DigestTrait,
    {
        self.record(1);

        // The inner terms borrow the unwrapped attestations for this call.
        let known: Vec<_> = terms.iter().map(|term| term.known.map(unwrap)).collect();
        let terms: Vec<_> = terms
            .iter()
            .zip(&known)
            .map(|(term, known)| Term::<'_, OrdinaryRole, D> {
                signer: term.signer,
                subject: term.subject.clone(),
                known: known.as_ref(),
            })
            .collect();
        self.inner.verify_bundle(rng, &terms, bundle, strategy)
    }

    fn max_bundle_size(terms: u32) -> usize {
        OrdinaryRole::max_bundle_size(terms)
    }

    fn bundle_codec_config(terms: u32) -> <Self::Bundle as Read>::Cfg {
        OrdinaryRole::bundle_codec_config(terms)
    }
}

/// The FN-DSA suite with counting roles.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub(super) struct Counting;

impl Scheme for Counting {
    type Name = Ed25519PublicKey;
    type Ordinary = Counted<OrdinaryRole>;
    type Da = Counted<fn_dsa::da::Scheme<Ed25519PublicKey, FnDsa512>>;
    type Nullify = Counted<fn_dsa::nullify::Scheme<Ed25519PublicKey, FnDsa512>>;

    fn da_certificate_config(participants: usize) -> usize {
        participants
    }

    fn nullification_config(participants: usize) -> usize {
        participants
    }

    fn da_signers(_: &Self::Da, certificate: &DaCertificateOf<Self>) -> Option<usize> {
        Some(certificate.signers().count())
    }

    fn write_suite_id(hasher: &mut commonware_cryptography::Sha256) {
        use commonware_cryptography::Hasher as _;
        hasher.update(b"counting_fn_dsa");
    }
}

impl Suite for Counting {
    fn committee(
        rng: &mut TestRng,
        parameters: &Arc<Parameters>,
        network_keys: &[Ed25519PrivateKey],
    ) -> (Vec<Generic<Self>>, Generic<Self>) {
        let namespace = parameters.namespace();
        let (keys, participants) =
            keys::signing_keys::<FnDsaPrivateKey<FnDsa512>>(rng, network_keys);
        let signers = keys
            .iter()
            .map(|key| {
                Generic::from_identities(
                    parameters,
                    Counted::new(
                        fn_dsa::ordinary::Scheme::signer(
                            namespace,
                            participants.clone(),
                            key.clone(),
                        )
                        .unwrap(),
                    ),
                    Counted::new(
                        fn_dsa::da::Scheme::signer(namespace, participants.clone(), key.clone())
                            .unwrap(),
                    ),
                    Counted::new(
                        fn_dsa::nullify::Scheme::signer(
                            namespace,
                            participants.clone(),
                            key.clone(),
                        )
                        .unwrap(),
                    ),
                )
                .unwrap()
            })
            .collect();
        let verifier = Generic::from_identities(
            parameters,
            Counted::new(fn_dsa::ordinary::Scheme::verifier(
                namespace,
                participants.clone(),
            )),
            Counted::new(fn_dsa::da::Scheme::verifier(
                namespace,
                participants.clone(),
            )),
            Counted::new(fn_dsa::nullify::Scheme::verifier(namespace, participants)),
        )
        .unwrap();
        (signers, verifier)
    }
}

/// Returns how many checks `scheme`'s roles have performed.
fn checks(scheme: &Generic<Counting>) -> usize {
    scheme.ordinary().checks() + scheme.da().checks() + scheme.nullify().checks()
}

/// Every artifact kind, built for an epoch other than the fixture's with the same keys.
fn other_epoch_artifacts() -> Vec<Artifact<Counting, Digest>> {
    let committee = Committee::<Counting>::builder(SEED, PARTICIPANTS)
        .namespace(NAMESPACE)
        .limits(PathLimits::new(2, 2))
        .build();
    let config = keys::test_config(
        SEED + 1,
        NAMESPACE,
        PARTICIPANTS,
        committee.config.producers().to_vec(),
        PathLimits::new(2, 2),
    );
    let (signers, verifier) = Counting::committee(
        &mut TestRng::new(SEED),
        config.parameters(),
        &committee.network_keys,
    );
    let other = Fixture {
        codec: config.codec_config(),
        round: Round::new(config.epoch(), View::new(7)),
        tips: config.genesis().tips().to_vec(),
        config,
        signers,
        verifier,
    };
    super::batch::signed_message_cohort(&other)
        .artifacts
        .into_iter()
        .chain(super::batch::certificate_cohort(&other).artifacts)
        .collect()
}

/// Structurally invalid artifacts within the fixture's epoch, each carrying signatures that would
/// verify for some message.
fn malformed_artifacts(fixture: &Fixture<Counting>) -> Vec<Artifact<Counting, Digest>> {
    let outsider = Participant::new(PARTICIPANTS);
    let unconfigured = fixture.header(PARTICIPANTS, 1);
    let mut artifacts = Vec::new();

    // Chain 1's producer signature, moved to a block on chain 0 and to an unconfigured chain.
    let foreign = fixture.signers[1]
        .sign_transaction_block(fixture.header(1, 2))
        .unwrap();
    artifacts.push(Artifact::TransactionBlock(SignedTransactionBlock::new(
        fixture.header(0, 2),
        foreign.attestation().clone(),
    )));
    artifacts.push(Artifact::TransactionBlock(SignedTransactionBlock::new(
        unconfigured.clone(),
        foreign.attestation().clone(),
    )));

    // DA votes by a non-member and for an unconfigured chain.
    let vote = fixture.signers[0]
        .sign_da_vote(fixture.header(0, 3))
        .unwrap();
    artifacts.push(Artifact::DaVote(DaVote::new(
        fixture.header(0, 3),
        certificate::Attestation {
            signer: outsider,
            signature: vote.attestation().signature.clone(),
        },
    )));
    artifacts.push(Artifact::DaVote(DaVote::new(
        unconfigured.clone(),
        vote.attestation().clone(),
    )));

    // A DA certificate for an unconfigured chain.
    let certificate = fixture.da_certificate(&fixture.header(0, 4));
    let unconfigured_certificate =
        DaCertificate::new(unconfigured, certificate.certificate().clone());
    artifacts.push(Artifact::DaCertificate(unconfigured_certificate));

    // A leader block signed by a participant other than the scheduled leader.
    let leader = fixture.leader(5);
    let scheduled = fixture.scheduled(leader.view());
    let impostor = (scheduled + 1) % PARTICIPANTS as usize;
    let impostor_signature = fixture.signers[impostor]
        .sign_vote(fixture.standard_body(&leader))
        .unwrap()
        .attestation()
        .clone();
    artifacts.push(Artifact::LeaderBlock(SignedLeaderBlock::new(
        leader.clone(),
        impostor_signature,
    )));

    // A leader block and a vote exceeding the epoch's path limits, signed under wider limits.
    let wide = Committee::<Counting>::builder(SEED, PARTICIPANTS)
        .namespace(NAMESPACE)
        .limits(PathLimits::new(3, 3))
        .build();
    let deep_proposals = fixture
        .tips
        .iter()
        .enumerate()
        .map(|(index, tip)| {
            ChainProposal::new(
                ChainId::new(index as u32),
                Anchor::Tip(*tip),
                (0..3).map(|offset| digest(b"deep", offset)).collect(),
                3,
            )
            .unwrap()
        })
        .collect();
    let deep = LeaderBlock::new(
        fixture.round,
        CertificateId::new(digest(b"parent vqc", 6)),
        digest(b"history", 6),
        deep_proposals,
        wide.codec(),
    )
    .unwrap();
    artifacts.push(Artifact::LeaderBlock(
        wide.signers[scheduled].sign_leader_block(deep).unwrap(),
    ));
    let mut extensions = vec![Extension::empty(); PARTICIPANTS as usize];
    extensions[0] =
        Extension::new((0..3).map(|offset| digest(b"wide", offset)).collect(), 3).unwrap();
    let wide_body = VoteBody::for_leader(
        DigestedLeader::new::<Sha256>(&leader),
        vec![Position::new(0); PARTICIPANTS as usize],
        extensions,
        wide.codec(),
    )
    .unwrap();
    artifacts.push(Artifact::Vote(
        wide.signers[0].sign_vote(wide_body).unwrap(),
    ));

    // A nullify share by a non-member.
    let share = fixture.signers[0].sign_nullify(fixture.round).unwrap();
    artifacts.push(Artifact::Nullify(
        Nullify::new(
            fixture.round,
            certificate::Attestation {
                signer: outsider,
                signature: share.attestation().signature.clone(),
            },
        )
        .unwrap(),
    ));
    artifacts
}

#[test]
fn structurally_invalid_artifacts_never_reach_the_schemes() {
    let fixture = Fixture::<Counting>::new();
    let verifier = &fixture.verifier;
    let mut invalid = other_epoch_artifacts();
    invalid.extend(malformed_artifacts(&fixture));
    assert!(invalid.len() > 30);

    // Alone and together, the invalid artifacts fail without any role check.
    let before = checks(verifier);
    for artifact in &invalid {
        assert_eq!(
            verifier.verify_artifacts::<_, Sha256, Digest>(
                &mut test_rng(),
                &[artifact],
                &[],
                &Sequential
            ),
            [false],
            "a structurally invalid {:?} must fail",
            artifact.kind()
        );
    }
    let invalid_refs = invalid.iter().collect::<Vec<_>>();
    assert_eq!(
        verifier.verify_artifacts::<_, Sha256, Digest>(
            &mut test_rng(),
            &invalid_refs,
            &[],
            &Sequential
        ),
        vec![false; invalid.len()]
    );
    assert_eq!(
        checks(verifier),
        before,
        "structurally invalid artifacts must never reach a role scheme"
    );

    // Mixed with valid artifacts, the invalid ones add no checks to the batch.
    let mut cohort = super::batch::signed_message_cohort(&fixture);
    let certificates = super::batch::certificate_cohort(&fixture);
    cohort.artifacts.extend(certificates.artifacts);
    let valid = cohort.artifacts.iter().collect::<Vec<_>>();
    let before = checks(verifier);
    let verdicts =
        verifier.verify_artifacts::<_, Sha256, Digest>(&mut test_rng(), &valid, &[], &Sequential);
    let alone = checks(verifier) - before;
    assert!(alone > 0);
    let mut mixed = valid.clone();
    let mut expected = verdicts;
    for (index, artifact) in invalid.iter().enumerate() {
        let position = (index * 7) % (mixed.len() + 1);
        mixed.insert(position, artifact);
        expected.insert(position, false);
    }
    let before = checks(verifier);
    assert_eq!(
        verifier.verify_artifacts::<_, Sha256, Digest>(&mut test_rng(), &mixed, &[], &Sequential),
        expected
    );
    assert_eq!(checks(verifier) - before, alone);
}

#[test]
fn counting_suite_matches_fn_dsa_verdicts() {
    let fixture = Fixture::<Counting>::new();

    // The counting wrappers leave every individual and batched verdict unchanged.
    let mut cohort = super::batch::signed_message_cohort(&fixture);
    let certificates = super::batch::certificate_cohort(&fixture);
    assert_eq!(cohort.individual, cohort.expected);
    assert_eq!(certificates.individual, certificates.expected);
    cohort.artifacts.extend(certificates.artifacts);
    cohort.expected.extend(certificates.expected);
    let artifacts = cohort.artifacts.iter().collect::<Vec<_>>();
    assert_eq!(
        fixture.verifier.verify_artifacts::<_, Sha256, Digest>(
            &mut test_rng(),
            &artifacts,
            &[],
            &Sequential
        ),
        cohort.expected
    );
}
