//! Ordered signatures for protocols that reconstruct each signer's subject.
//!
//! The wire format is a length-prefixed vector of signatures. The protocol supplies
//! the signer at each position, bounds the vector on decode, and checks quorum.
//!
//! ```text
//! transcript     (2, vote A)   (0, vote B)
//!                     |             |
//! signatures     [signature 2,  signature 0]
//! ```

use crate::{
    Digest,
    certificate::{AssemblyError, Attestation, Scheme, Signers, max_signature_list_size},
};
#[cfg(not(feature = "std"))]
use alloc::vec::Vec;
use commonware_codec::{FixedSize as _, types::lazy::Lazy};
use commonware_parallel::Strategy;
use commonware_utils::{Participant, iter::NonEmpty};
use rand_core::CryptoRng;

/// The signer and subject expected at one position in a signature list.
#[derive(Clone, Debug)]
pub struct Term<'a, S: Scheme, D: Digest> {
    /// Index in the scheme's participant set.
    pub signer: Participant,
    /// Subject signed at this position.
    pub subject: S::Subject<'a, D>,
    /// An attestation already verified for this signer and subject under the same
    /// namespace and participant keys. See [`verify`] for the trust requirement.
    pub known: Option<&'a Attestation<S>>,
}

/// Upper bound on the encoded size of a list of at most `terms` signatures.
/// Saturates at [`usize::MAX`] when the bound does not fit.
pub fn max_size<S: Scheme>(terms: u32) -> usize {
    max_signature_list_size(terms, S::Signature::SIZE)
}

/// Lists signatures in input order, rejecting unknown or repeated signers and
/// undecodable signatures. This does not authenticate the attestations or check quorum.
pub fn assemble<'a, S, I>(
    scheme: &S,
    attestations: NonEmpty<I>,
) -> Result<Vec<Lazy<S::Signature>>, AssemblyError>
where
    S: Scheme,
    I: Iterator<Item = &'a Attestation<S>>,
{
    let participants = scheme.participants();
    let mut signers = Signers::try_from((participants, core::iter::empty()))?;
    let attestations = attestations.into_iter();
    let mut signatures = Vec::with_capacity(attestations.size_hint().0.min(participants.len()));

    // Keep decoded signatures so the list can release the input buffers.
    for attestation in attestations {
        let signer = attestation.signer;
        signers.insert(signer)?;
        let signature = attestation
            .signature
            .get()
            .ok_or(AssemblyError::MalformedSignature(signer))?;
        signatures.push(Lazy::from(signature.clone()));
    }
    Ok(signatures)
}

/// Verifies one signature per term, in order. Signers must be distinct members of
/// the roster. An empty list fails. The caller checks quorum.
///
/// # Security
///
/// A matching [`Term::known`] skips verification. Supply one only after verifying it
/// for the exact signer, subject, namespace, and keys, and only for schemes where
/// equal decoded signatures verify identically. A different signature in the list
/// still needs verification. A known attestation with a different signer or an
/// undecodable signature fails the list.
pub fn verify<S: Scheme, R: CryptoRng, D: Digest>(
    scheme: &S,
    rng: &mut R,
    terms: &[Term<'_, S, D>],
    signatures: &[Lazy<S::Signature>],
    strategy: &impl Strategy,
) -> bool {
    // Validate all signer indices before checking any signatures.
    if terms.is_empty()
        || terms.len() != signatures.len()
        || Signers::try_from((scheme.participants(), terms.iter().map(|term| term.signer))).is_err()
    {
        return false;
    }

    // Equal deferred bytes can represent the same malformed signature.
    for (term, listed) in terms.iter().zip(signatures) {
        let Some(signature) = listed.get() else {
            return false;
        };
        if let Some(known) = term.known {
            if known.signer != term.signer {
                return false;
            }
            let Some(verified) = known.signature.get() else {
                return false;
            };
            if signature == verified {
                continue;
            }
        }

        // Verify the listed signature against the subject at this position.
        let attestation = Attestation {
            signer: term.signer,
            signature: Lazy::from(signature.clone()),
        };
        if !scheme.verify_attestation::<_, D>(rng, term.subject.clone(), &attestation, strategy) {
            return false;
        }
    }
    true
}
