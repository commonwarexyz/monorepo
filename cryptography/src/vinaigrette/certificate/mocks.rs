//! Test fixtures for Vinaigrette threshold certificate schemes over UOV.

use crate::{
    certificate::{Scheme, mocks::Fixture},
    ed25519,
    vinaigrette::{CommitteeSession, MacTagConfig, Params, SecurityMode, VerifierMacKey, deal},
};
use commonware_utils::{
    Participant,
    ordered::{Quorum, Set},
};
use rand_core::CryptoRng;

/// Full Vinaigrette test fixture including the committee preprocessing session.
pub struct VinaigretteFixture<S: Scheme, P: Params> {
    /// Standard Commonware certificate fixture (participants, private_keys, schemes, verifier).
    pub fixture: Fixture<S>,
    /// Compact UOV public key (P::CPK_BYTES bytes).
    pub cpk: Vec<u8>,
    /// Committee preprocessing session for generating all-n Shamir presignatures.
    pub session: CommitteeSession<P>,
}

/// Builds Ed25519 identities, matching Vinaigrette threshold schemes, and a
/// [CommitteeSession] for generating single-use Shamir presignatures.
#[allow(clippy::too_many_arguments)]
pub fn fixture<S, P, R>(
    rng: &mut R,
    namespace: &[u8],
    n: u32,
    mode: SecurityMode,
    tag_config: MacTagConfig,
    signer: impl Fn(
        &[u8],
        Set<ed25519::PublicKey>,
        &[u8],
        Participant,
        VerifierMacKey<P>,
        MacTagConfig,
    ) -> Option<S>,
    verifier: impl Fn(&[u8], &[u8]) -> Option<S>,
) -> VinaigretteFixture<S, P>
where
    P: Params,
    R: CryptoRng,
    S: Scheme<PublicKey = ed25519::PublicKey>,
{
    assert!(n > 0 && n <= 255);

    let associated = ed25519::certificate::mocks::participants(rng, n);
    let participants = associated.keys().clone();
    let participants_vec: Vec<_> = participants.clone().into();
    let private_keys: Vec<_> = participants_vec
        .iter()
        .map(|pk| {
            associated
                .get_value(pk)
                .expect("participant key must have an associated private key")
                .clone()
        })
        .collect();

    let t = participants.quorum::<S::Faults>() as usize;
    let (cpk, key_shares) =
        deal::<P, _>(rng, n as usize, t, mode).expect("vinaigrette deal should succeed");
    let mac_keys: Vec<_> = (0..n as usize)
        .map(|_| VerifierMacKey::<P>::random(rng))
        .collect();

    let session = CommitteeSession::<P>::new_with_mac_size(
        &cpk,
        &key_shares[..t],
        mac_keys.clone(),
        tag_config.key_size(),
    )
    .expect("committee session init should succeed");

    let schemes = mac_keys
        .into_iter()
        .enumerate()
        .map(|(idx, mac_key)| {
            signer(
                namespace,
                participants.clone(),
                &cpk,
                Participant::new(idx as u32),
                mac_key,
                tag_config,
            )
            .expect("scheme signer must be valid")
        })
        .collect();
    let verifier = verifier(namespace, &cpk).expect("certificate verifier must be valid");

    VinaigretteFixture {
        fixture: Fixture {
            participants: participants_vec,
            private_keys,
            schemes,
            verifier,
        },
        cpk,
        session,
    }
}
