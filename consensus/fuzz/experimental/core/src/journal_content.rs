//! The durable content of a Simplex voter journal, as a release fixture
//! records it and a restart checks it.
//!
//! [`try_journaled_artifacts`] returns every record a voter journal replays,
//! decoded, in replay order. [`JournalContent::of`] counts them and digests
//! their decoded content: each record's kind, round, proposal and
//! attestation, certificate or certification result, with signatures and
//! certificates in their scheme's encoding. The digest does not read a
//! record's own encoding, section or offset, so a journal whose record format
//! migrates keeps its content, and one that loses, adds or changes a record
//! does not. [`CHECK_JOURNAL_CONTENT`] is the one switch over both: when it is
//! off, a capture records no content and a restart checks none.

use crate::{JournaledVotes, storage_fixture::hex, try_open_voter_journal};
use commonware_codec::Encode as _;
use commonware_consensus::{
    simplex::types::{Artifact, Proposal},
    types::{Epoch, Round},
};
use commonware_cryptography::{
    Digest, Hasher as _, Sha256,
    certificate::{Attestation, Attester as CertificateScheme, ScopeCfg},
    sha256::Digest as Sha256Digest,
};
use commonware_runtime::{Supervisor as _, deterministic};
use commonware_storage::journal::Error as JournalError;

/// Whether release captures record, and their restarts check, the
/// [`JournalContent`] of every voter journal.
pub const CHECK_JOURNAL_CONTENT: bool = true;

/// How many records a voter journal replays, and a digest of their decoded
/// content in replay order ([`Self::of`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JournalContent {
    /// Records the journal replays, duplicates included.
    pub records: u64,
    /// SHA-256 over one line of decoded content per record, in replay order.
    pub digest: Sha256Digest,
}

impl JournalContent {
    /// The content of `artifacts`, the records of one journal in replay
    /// order. Fails on a signature that does not decode.
    pub fn of<'a, S, D>(
        artifacts: impl IntoIterator<Item = &'a Artifact<S, D>>,
    ) -> Result<Self, String>
    where
        S: CertificateScheme + 'a,
        D: Digest + 'a,
    {
        let mut text = String::new();
        let mut records = 0u64;
        for artifact in artifacts {
            text.push_str(&line(artifact)?);
            text.push('\n');
            records += 1;
        }
        Ok(Self {
            records,
            digest: Sha256::hash(&[text.as_bytes()]),
        })
    }
}

impl<D: Digest> JournaledVotes<D> {
    /// The votes and certificates of `artifacts`, the records of one journal.
    pub fn of<S: CertificateScheme>(artifacts: impl IntoIterator<Item = Artifact<S, D>>) -> Self {
        let mut votes = Self::default();
        for artifact in artifacts {
            votes.record(artifact);
        }
        votes
    }
}

/// Every record the voter journal in `partition` replays, decoded, in replay
/// order, or the error that stopped the open or the replay. The journal is
/// opened as [`crate::try_journaled_votes_with_digest`] opens it, on a child
/// of `context` with the attribute `read = read`.
///
/// # Panics
///
/// Panics when a blob of the journal is still open after
/// [`crate::JOURNAL_RELEASE_PASSES`] executor passes.
pub async fn try_journaled_artifacts<S, D>(
    context: deterministic::Context,
    scheme: &S,
    partition: &str,
    read: u64,
) -> Result<Vec<Artifact<S, D>>, JournalError>
where
    S: CertificateScheme<Certificate: commonware_codec::Read<Cfg: ScopeCfg<Epoch>>>,
    D: Digest,
{
    let context = context.with_attribute("read", read);
    let mut replay = try_open_voter_journal::<S, D>(&context, scheme, partition).await?;
    let mut artifacts = Vec::new();
    while let Some(item) = replay.next().await {
        let (_, _, _, artifact) = item?;
        artifacts.push(artifact);
    }
    drop(replay);
    Ok(artifacts)
}

/// The decoded content of one record.
fn line<S: CertificateScheme, D: Digest>(artifact: &Artifact<S, D>) -> Result<String, String> {
    Ok(match artifact {
        Artifact::Notarize(vote) => format!(
            "notarize {} {}",
            proposal(&vote.proposal),
            attestation(&vote.attestation)?
        ),
        Artifact::Notarization(certificate) => format!(
            "notarization {} {}",
            proposal(&certificate.proposal),
            hex(&certificate.certificate.encode())
        ),
        Artifact::Certification(at, success) => format!("certification {} {success}", round(at)),
        Artifact::Nullify(vote) => format!(
            "nullify {} {}",
            round(&vote.round),
            attestation(&vote.attestation)?
        ),
        Artifact::Nullification(certificate) => format!(
            "nullification {} {}",
            round(&certificate.round),
            hex(&certificate.certificate.encode())
        ),
        Artifact::Finalize(vote) => format!(
            "finalize {} {}",
            proposal(&vote.proposal),
            attestation(&vote.attestation)?
        ),
        Artifact::Finalization(certificate) => format!(
            "finalization {} {}",
            proposal(&certificate.proposal),
            hex(&certificate.certificate.encode())
        ),
    })
}

/// A round as `<epoch>:<view>`.
fn round(round: &Round) -> String {
    format!("{}:{}", round.epoch().get(), round.view().get())
}

/// A proposal as its round, parent view and payload.
fn proposal<D: Digest>(proposal: &Proposal<D>) -> String {
    format!(
        "{} {} {}",
        round(&proposal.round),
        proposal.parent.get(),
        hex(proposal.payload.as_ref())
    )
}

/// An attestation as its signer and signature.
fn attestation<S: CertificateScheme>(attestation: &Attestation<S>) -> Result<String, String> {
    let signature = attestation
        .signature
        .get()
        .ok_or_else(|| format!("a malformed signature of signer {}", attestation.signer))?;
    Ok(format!(
        "{} {}",
        attestation.signer.get(),
        hex(&signature.encode())
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::simplex_certificate_mock as cert_mock;
    use commonware_consensus::{simplex::types::Nullify, types::View};
    use commonware_cryptography::ed25519::PublicKey;
    use commonware_utils::test_rng;

    type MockScheme = cert_mock::Scheme<PublicKey>;

    /// The nullify of `view` by the first of four mock signers.
    fn nullify(view: u64) -> Artifact<MockScheme, Sha256Digest> {
        let schemes = cert_mock::fixture(&mut test_rng(), b"journal-content", 4).schemes;
        let round = Round::new(Epoch::zero(), View::new(view));
        Artifact::Nullify(Nullify::sign::<Sha256Digest>(&schemes[0], round).expect("a signature"))
    }

    #[test]
    fn content_counts_every_record_and_follows_their_order() {
        let (a, b) = (nullify(1), nullify(2));
        let empty = JournalContent::of::<MockScheme, Sha256Digest>([]).unwrap();
        assert_eq!(empty.records, 0);
        let ab = JournalContent::of([&a, &b]).unwrap();
        let ba = JournalContent::of([&b, &a]).unwrap();
        let aab = JournalContent::of([&a, &a, &b]).unwrap();
        assert_eq!(ab.records, 2);
        assert_eq!(aab.records, 3);
        assert_ne!(ab.digest, ba.digest);
        assert_ne!(ab.digest, aab.digest);
        assert_ne!(ab.digest, empty.digest);
        assert_eq!(ab, JournalContent::of([&a, &b]).unwrap());
    }
}
