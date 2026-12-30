//! The mock signature ledger of a captured run, carried as fixture facts so a
//! restart in another process verifies what the captured storage holds.
//!
//! The mock scheme verifies a signature or a certificate only when its own
//! process issued the id, and ids count up from zero across a run, so a fresh
//! process knows none of the captured ones. [`Ledger::record`] reads the
//! signatures and certificates of the captured voter journals, and
//! [`Ledger::complete`] checks against the capture's ledger that they are
//! every one it issued. [`Ledger::reseed`] issues them again in id order from
//! the restart's schemes before any engine starts: it signs each recorded
//! subject as its signer, assembles each recorded certificate from its
//! signers, and spends a missing id on a nullify of an epoch no run reaches.

use crate::stateful::{Digest, Scheme};
use commonware_codec::{DecodeExt as _, Encode as _};
use commonware_consensus::{
    simplex::types::{Artifact, Proposal, Subject},
    types::{Epoch, Round, View},
};
use commonware_consensus_fuzz_core::storage_fixture::{from_hex, hex};
use commonware_cryptography::certificate::{Attestation, Attester as _, Signer as _};
use commonware_parallel::Sequential;
use commonware_utils::{Participant, iter::NonEmpty, sequence::U64};
use std::collections::BTreeMap;

/// The epoch of the nullify that spends a missing signature id.
const SIGNATURE_GAP: Epoch = Epoch::new(u64::MAX);

/// The epoch of the nullify whose certificate spends a missing certificate id.
const CERTIFICATE_GAP: Epoch = Epoch::new(u64::MAX - 1);

/// The fact naming how many signatures the run issued.
const SIGNATURES: &str = "ledger.signatures";

/// The fact naming how many certificates the run issued.
const CERTIFICATES: &str = "ledger.certificates";

/// The prefix of the fact of one signature, followed by its id.
const SIGNATURE: &str = "ledger.signature.";

/// The prefix of the fact of one certificate, followed by its id.
const CERTIFICATE: &str = "ledger.certificate.";

/// The most signatures, and the most certificates, a ledger's facts may name
/// as issued: [`Ledger::reseed`] issues every one of them again, without
/// yielding, before any engine starts.
pub(super) const MAX_ISSUED: u64 = 1 << 12;

/// What a signature or a certificate signs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Signed {
    Notarize(Proposal<Digest>),
    Nullify(Round),
    Finalize(Proposal<Digest>),
}

impl Signed {
    fn subject(&self) -> Subject<'_, Digest> {
        match self {
            Self::Notarize(proposal) => Subject::Notarize { proposal },
            Self::Nullify(round) => Subject::Nullify { round: *round },
            Self::Finalize(proposal) => Subject::Finalize { proposal },
        }
    }

    fn text(&self) -> String {
        match self {
            Self::Notarize(proposal) => format!("notarize:{}", hex(&proposal.encode())),
            Self::Nullify(round) => format!("nullify:{}", hex(&round.encode())),
            Self::Finalize(proposal) => format!("finalize:{}", hex(&proposal.encode())),
        }
    }

    fn parse(text: &str) -> Option<Self> {
        let (kind, bytes) = text.split_once(':')?;
        let bytes = from_hex(bytes)?;
        match kind {
            "notarize" => Proposal::decode(bytes).ok().map(Self::Notarize),
            "nullify" => Round::decode(bytes).ok().map(Self::Nullify),
            "finalize" => Proposal::decode(bytes).ok().map(Self::Finalize),
            _ => None,
        }
    }
}

/// The signatures and certificates of a run, by id.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Ledger {
    /// Each signature's signer and what it signs.
    pub(super) signatures: BTreeMap<u64, (u32, Signed)>,
    /// Each certificate's signers, in participant order, and what it
    /// certifies.
    pub(super) certificates: BTreeMap<u64, (Vec<u32>, Signed)>,
    /// How many signatures the run issued.
    pub(super) issued_signatures: u64,
    /// How many certificates the run issued.
    pub(super) issued_certificates: u64,
}

/// The id of a mock signature or certificate.
fn id(value: &U64) -> u64 {
    u64::from(value)
}

impl Ledger {
    /// Records the signature or the certificate of `artifact`. `scheme`
    /// shares the ledger that issued it and names a certificate's signers.
    /// Fails when the artifact names an id already recorded for another
    /// entry, or a certificate the ledger does not know.
    pub(super) fn record(
        &mut self,
        scheme: &Scheme,
        artifact: &Artifact<Scheme, Digest>,
    ) -> Result<(), String> {
        let (attestation, certificate, signed) = match artifact {
            Artifact::Notarize(vote) => (
                Some(&vote.attestation),
                None,
                Signed::Notarize(vote.proposal.clone()),
            ),
            Artifact::Nullify(vote) => (Some(&vote.attestation), None, Signed::Nullify(vote.round)),
            Artifact::Finalize(vote) => (
                Some(&vote.attestation),
                None,
                Signed::Finalize(vote.proposal.clone()),
            ),
            Artifact::Notarization(certificate) => (
                None,
                Some(&certificate.certificate),
                Signed::Notarize(certificate.proposal.clone()),
            ),
            Artifact::Nullification(certificate) => (
                None,
                Some(&certificate.certificate),
                Signed::Nullify(certificate.round),
            ),
            Artifact::Finalization(certificate) => (
                None,
                Some(&certificate.certificate),
                Signed::Finalize(certificate.proposal.clone()),
            ),
            Artifact::Certification(..) => return Ok(()),
        };
        if let Some(attestation) = attestation {
            let signature = attestation
                .signature
                .get()
                .ok_or_else(|| format!("a malformed signature over {signed:?}"))?;
            let entry = (attestation.signer.get(), signed.clone());
            insert(&mut self.signatures, id(signature), entry, "signature")?;
        }
        if let Some(certificate) = certificate {
            let signers = scheme
                .certificate_signers(certificate)
                .ok_or_else(|| format!("certificate {} unknown to the ledger", id(certificate)))?;
            let entry = (signers.iter().map(Participant::get).collect(), signed);
            insert(
                &mut self.certificates,
                id(certificate),
                entry,
                "certificate",
            )?;
        }
        Ok(())
    }

    /// Sets the counts of issued signatures and certificates from the
    /// ledger `schemes` share, and checks that the recorded entries are
    /// every one it issued. Issues one signature and one certificate of its
    /// own, so the counts stop at what `schemes` issued before the call.
    pub(super) fn complete(&mut self, schemes: &[Scheme]) -> Result<(), String> {
        let gap = Round::new(SIGNATURE_GAP, View::zero());
        self.issued_signatures = id(&sign(&schemes[0], &Signed::Nullify(gap))?);
        self.issued_certificates = assemble(schemes, &[0, 1, 2], &Signed::Nullify(gap))?;
        let signatures = self
            .signatures
            .keys()
            .copied()
            .eq(0..self.issued_signatures);
        let certificates = self
            .certificates
            .keys()
            .copied()
            .eq(0..self.issued_certificates);
        if !signatures || !certificates {
            return Err(format!(
                "the journals hold {} of {} signatures and {} of {} certificates",
                self.signatures.len(),
                self.issued_signatures,
                self.certificates.len(),
                self.issued_certificates
            ));
        }
        Ok(())
    }

    /// This ledger as fixture facts.
    pub(super) fn facts(&self) -> Vec<(String, String)> {
        let mut facts = vec![
            (SIGNATURES.to_string(), self.issued_signatures.to_string()),
            (
                CERTIFICATES.to_string(),
                self.issued_certificates.to_string(),
            ),
        ];
        for (id, (signer, signed)) in &self.signatures {
            facts.push((
                format!("{SIGNATURE}{id}"),
                format!("{signer} {}", signed.text()),
            ));
        }
        for (id, (signers, signed)) in &self.certificates {
            let signers: Vec<String> = signers.iter().map(ToString::to_string).collect();
            facts.push((
                format!("{CERTIFICATE}{id}"),
                format!("{} {}", signers.join(","), signed.text()),
            ));
        }
        facts
    }

    /// The ledger [`Self::facts`] gave as `facts`, among other facts. Fails
    /// with the first missing or malformed fact: every count, id and signer
    /// is a canonical decimal, every count is at most [`MAX_ISSUED`], and a
    /// certificate's signers are in strictly ascending order.
    pub(super) fn from_facts(facts: &BTreeMap<String, String>) -> Result<Self, String> {
        let count = |key: &str| -> Result<u64, String> {
            facts
                .get(key)
                .and_then(|value| decimal(value))
                .filter(|count| *count <= MAX_ISSUED)
                .ok_or_else(|| format!("fact {key}"))
        };
        let mut ledger = Self {
            issued_signatures: count(SIGNATURES)?,
            issued_certificates: count(CERTIFICATES)?,
            ..Self::default()
        };
        for (key, value) in facts {
            let malformed = || format!("fact {key}={value}");
            if let Some(id) = key.strip_prefix(SIGNATURE) {
                let id = decimal(id).ok_or_else(malformed)?;
                let (signer, signed) = value.split_once(' ').ok_or_else(malformed)?;
                let entry = (
                    decimal(signer).ok_or_else(malformed)?,
                    Signed::parse(signed).ok_or_else(malformed)?,
                );
                if ledger.signatures.insert(id, entry).is_some() {
                    return Err(malformed());
                }
            } else if let Some(id) = key.strip_prefix(CERTIFICATE) {
                let id = decimal(id).ok_or_else(malformed)?;
                let (signers, signed) = value.split_once(' ').ok_or_else(malformed)?;
                let signers = signers
                    .split(',')
                    .map(decimal)
                    .collect::<Option<Vec<u32>>>()
                    .filter(|signers| signers.windows(2).all(|pair| pair[0] < pair[1]))
                    .ok_or_else(malformed)?;
                let entry = (signers, Signed::parse(signed).ok_or_else(malformed)?);
                if ledger.certificates.insert(id, entry).is_some() {
                    return Err(malformed());
                }
            }
        }
        let beyond = |last: Option<&u64>, issued: u64| last.is_some_and(|last| *last >= issued);
        if beyond(
            ledger.signatures.keys().next_back(),
            ledger.issued_signatures,
        ) || beyond(
            ledger.certificates.keys().next_back(),
            ledger.issued_certificates,
        ) {
            return Err("an id at or above the issued count".to_string());
        }
        Ok(ledger)
    }

    /// Issues every signature and certificate of this ledger again, under
    /// its id, from `schemes`, which share a ledger that has issued nothing.
    /// Fails when an id comes back other than recorded, or a recorded signer
    /// is not a participant.
    pub(super) fn reseed(&self, schemes: &[Scheme]) -> Result<(), String> {
        for expected in 0..self.issued_signatures {
            let issued = match self.signatures.get(&expected) {
                Some((signer, signed)) => {
                    let scheme = usize::try_from(*signer)
                        .ok()
                        .and_then(|signer| schemes.get(signer))
                        .ok_or_else(|| format!("signer {signer} of signature {expected}"))?;
                    sign(scheme, signed)?
                }
                None => sign(
                    &schemes[0],
                    &Signed::Nullify(Round::new(SIGNATURE_GAP, View::new(expected))),
                )?,
            };
            if id(&issued) != expected {
                return Err(format!(
                    "signature {expected} issued again as {}",
                    id(&issued)
                ));
            }
        }
        for expected in 0..self.issued_certificates {
            let issued = match self.certificates.get(&expected) {
                Some((signers, signed)) => assemble(schemes, signers, signed)?,
                None => assemble(
                    schemes,
                    &[0, 1, 2],
                    &Signed::Nullify(Round::new(CERTIFICATE_GAP, View::new(expected))),
                )?,
            };
            if issued != expected {
                return Err(format!("certificate {expected} issued again as {issued}"));
            }
        }
        Ok(())
    }
}

/// `text` as a number, when it is the number's canonical decimal spelling.
fn decimal<T: std::str::FromStr + ToString>(text: &str) -> Option<T> {
    text.parse()
        .ok()
        .filter(|value: &T| value.to_string() == text)
}

/// Inserts `entry` under `id`, unless `id` holds another entry.
fn insert<T: PartialEq + std::fmt::Debug>(
    entries: &mut BTreeMap<u64, T>,
    id: u64,
    entry: T,
    kind: &str,
) -> Result<(), String> {
    match entries.get(&id) {
        Some(existing) if *existing != entry => Err(format!(
            "{kind} {id} recorded for {existing:?} and for {entry:?}"
        )),
        Some(_) => Ok(()),
        None => {
            entries.insert(id, entry);
            Ok(())
        }
    }
}

/// The signature of `signed` by `scheme`.
fn sign(scheme: &Scheme, signed: &Signed) -> Result<U64, String> {
    let attestation: Attestation<Scheme> = scheme
        .sign::<Digest>(signed.subject())
        .ok_or_else(|| format!("no signature over {signed:?}"))?;
    attestation
        .signature
        .get()
        .cloned()
        .ok_or_else(|| format!("a malformed signature over {signed:?}"))
}

/// The id of the certificate over `signed` that `signers` assemble.
fn assemble(schemes: &[Scheme], signers: &[u32], signed: &Signed) -> Result<u64, String> {
    let mut attestations = Vec::with_capacity(signers.len());
    for signer in signers {
        let scheme = usize::try_from(*signer)
            .ok()
            .and_then(|signer| schemes.get(signer))
            .ok_or_else(|| format!("signer {signer} of a certificate over {signed:?}"))?;
        attestations.push(
            scheme
                .sign::<Digest>(signed.subject())
                .ok_or_else(|| format!("no signature over {signed:?}"))?,
        );
    }
    let attestations = NonEmpty::try_new(attestations.into_iter())
        .ok_or_else(|| format!("a certificate over {signed:?} without signers"))?;
    schemes[0]
        .assemble(attestations, &Sequential)
        .map(|certificate| id(&certificate))
        .map_err(|error| format!("a certificate over {signed:?}: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stateful::NAMESPACE;
    use commonware_cryptography::{Hasher as _, Sha256, certificate::mocks::Shared};
    use commonware_utils::{TestRng, ordered::Set};

    /// The four schemes of one fresh ledger.
    fn schemes() -> Vec<Scheme> {
        let fixture = commonware_consensus::simplex::mocks::scheme::fixture_with::<
            false,
            true,
            true,
            _,
        >(&mut TestRng::new(7), NAMESPACE, 4);
        let participants = Set::try_from(fixture.participants).expect("distinct keys");
        let shared = Shared::default();
        (0..4)
            .map(|index| {
                Scheme::signer(
                    NAMESPACE,
                    participants.clone(),
                    Participant::new(index),
                    shared.clone(),
                )
                .expect("a participant")
            })
            .collect()
    }

    fn proposal(view: u64) -> Proposal<Digest> {
        Proposal {
            round: Round::new(Epoch::zero(), View::new(view)),
            parent: View::new(view - 1),
            payload: Sha256::hash(&[&view.to_be_bytes()]),
        }
    }

    /// A ledger with a missing signature id and a missing certificate id
    /// issues every id again on a fresh ledger, and the recorded entries
    /// verify there.
    #[test]
    fn a_reseed_issues_every_id_again() {
        let ledger = Ledger {
            signatures: BTreeMap::from([
                (0, (1, Signed::Notarize(proposal(1)))),
                (2, (3, Signed::Finalize(proposal(1)))),
                (
                    3,
                    (0, Signed::Nullify(Round::new(Epoch::zero(), View::new(2)))),
                ),
            ]),
            certificates: BTreeMap::from([(1, (vec![0, 1, 3], Signed::Notarize(proposal(1))))]),
            issued_signatures: 4,
            issued_certificates: 2,
        };
        let restarted = schemes();
        ledger.reseed(&restarted).expect("the reseed");
        for (expected, (signer, signed)) in &ledger.signatures {
            let issued = sign(&restarted[*signer as usize], signed).expect("a signature");
            assert_eq!(id(&issued), *expected);
        }
        let again = assemble(&restarted, &[0, 1, 3], &Signed::Notarize(proposal(1)));
        assert_eq!(again, Ok(1));
        let fresh = sign(&restarted[2], &Signed::Notarize(proposal(9))).expect("a signature");
        assert!(id(&fresh) >= ledger.issued_signatures);
    }

    /// A reseed on a ledger that already issued an id fails.
    #[test]
    fn a_reseed_on_a_used_ledger_fails() {
        let ledger = Ledger {
            signatures: BTreeMap::from([(0, (1, Signed::Notarize(proposal(1))))]),
            issued_signatures: 1,
            ..Ledger::default()
        };
        let restarted = schemes();
        sign(&restarted[0], &Signed::Notarize(proposal(5))).expect("a signature");
        assert!(ledger.reseed(&restarted).is_err());
    }

    /// The entries of a run's journals are complete when they hold every
    /// id the ledger issued, and incomplete when one is missing.
    #[test]
    fn completeness_counts_every_issued_id() {
        let captured = schemes();
        let notarize = sign(&captured[0], &Signed::Notarize(proposal(1))).expect("a signature");
        sign(&captured[1], &Signed::Notarize(proposal(1))).expect("a signature");
        let mut incomplete = Ledger::default();
        incomplete
            .signatures
            .insert(id(&notarize), (0, Signed::Notarize(proposal(1))));
        assert!(incomplete.complete(&captured).is_err());
        let mut complete = Ledger::default();
        complete
            .signatures
            .insert(0, (0, Signed::Notarize(proposal(1))));
        complete
            .signatures
            .insert(1, (1, Signed::Notarize(proposal(1))));
        let fresh = schemes();
        sign(&fresh[0], &Signed::Notarize(proposal(1))).expect("a signature");
        sign(&fresh[1], &Signed::Notarize(proposal(1))).expect("a signature");
        complete.complete(&fresh).expect("complete");
        assert_eq!(
            (complete.issued_signatures, complete.issued_certificates),
            (2, 0)
        );
    }

    /// A ledger's facts give it back, and a malformed fact names itself.
    #[test]
    fn facts_round_trip() {
        let ledger = Ledger {
            signatures: BTreeMap::from([
                (
                    0,
                    (2, Signed::Nullify(Round::new(Epoch::zero(), View::new(3)))),
                ),
                (1, (0, Signed::Finalize(proposal(4)))),
            ]),
            certificates: BTreeMap::from([(0, (vec![0, 2, 3], Signed::Finalize(proposal(4))))]),
            issued_signatures: 2,
            issued_certificates: 1,
        };
        let facts: BTreeMap<String, String> = ledger.facts().into_iter().collect();
        assert_eq!(Ledger::from_facts(&facts), Ok(ledger));
        let mut malformed = facts.clone();
        malformed.insert("ledger.signature.1".to_string(), "0 vote:00".to_string());
        let error = Ledger::from_facts(&malformed).expect_err("a malformed fact");
        assert!(error.contains("ledger.signature.1"), "{error}");
        let mut beyond = facts;
        beyond.insert("ledger.signatures".to_string(), "1".to_string());
        assert!(Ledger::from_facts(&beyond).is_err());
    }

    /// Counts above the bound, non-canonical decimals, two spellings of one
    /// id and signers out of order are malformed facts.
    #[test]
    fn malformed_counts_ids_and_signers_are_refused() {
        let ledger = Ledger {
            signatures: BTreeMap::from([(0, (1, Signed::Finalize(proposal(2))))]),
            certificates: BTreeMap::from([(0, (vec![0, 1, 2], Signed::Finalize(proposal(2))))]),
            issued_signatures: 1,
            issued_certificates: 1,
        };
        let facts: BTreeMap<String, String> = ledger.facts().into_iter().collect();
        assert_eq!(Ledger::from_facts(&facts), Ok(ledger));
        let signature = facts["ledger.signature.0"].clone();
        let certificate = facts["ledger.certificate.0"].clone();
        let (_, signed) = certificate.split_once(' ').expect("signers and subject");
        let changed: [(&str, String); 8] = [
            ("ledger.signatures", u64::MAX.to_string()),
            ("ledger.signatures", (MAX_ISSUED + 1).to_string()),
            ("ledger.certificates", "01".to_string()),
            ("ledger.signatures", "+1".to_string()),
            ("ledger.signature.00", signature.clone()),
            ("ledger.signature.0", format!("01{}", &signature[1..])),
            ("ledger.certificate.0", format!("0,2,1 {signed}")),
            ("ledger.certificate.0", format!("0,0,1 {signed}")),
        ];
        for (key, value) in changed {
            let mut malformed = facts.clone();
            malformed.insert(key.to_string(), value.clone());
            assert!(
                Ledger::from_facts(&malformed).is_err(),
                "{key}={value} is accepted"
            );
        }
    }
}
