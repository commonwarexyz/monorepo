//! Stateless signature verification for authenticated submission channels.
//!
//! ```text
//! wallet    signed bytes + public keys --> relay
//! relay     decode and verify ---------> signed bytes + binding
//! validator prepare with live keys ----> compare binding --> admit
//! ```
//!
//! A match saves only the admission signature check. Every validator checks
//! the original signed bytes against the block's execution state.

use super::{Check, Input, WIDTH};
use crate::{KeyType, NATIVE_AA, aa::tx::MAX_AA_SIGNERS};
use alloy_primitives::{B256, Bytes, keccak256};
use commonware_cryptography::Hasher as _;
use commonware_cryptography_keccak::Keccak256;
use commonware_parallel::Strategy;

/// A wallet's claim about one signing slot. For WOTS+C, supply the 16-byte
/// label followed by the 16-byte public key for this signing position.
#[derive(Clone, Debug)]
pub struct RelayKey {
    /// Algorithm used to check this signature.
    pub kind: KeyType,
    /// Public verification bytes supplied by the caller.
    pub public: Bytes,
}

/// A native transaction and its untrusted verification inputs.
#[derive(Clone, Debug)]
pub struct RelayRequest {
    /// Exact signed EIP-2718 bytes.
    pub raw: Bytes,
    /// One key per registered witness in signer order. Openings carry their own keys.
    pub keys: Vec<RelayKey>,
}

/// A trusted relay's verdict on the exact signed bytes and ordered signing keys.
/// This digest is public. Accept it only from an authenticated relay, never
/// from a wallet or a public request header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifiedByRelay(pub B256);

impl VerifiedByRelay {
    /// Decode and check native wallet signatures without reading chain state.
    /// Results follow request order. The validator decides whether each key
    /// is authorized and whether the transaction can spend its nonce and funds.
    pub fn verify_batch(
        chain_id: u64,
        genesis: B256,
        requests: &[RelayRequest],
        strategy: &impl Strategy,
    ) -> Vec<Result<Self, String>> {
        strategy
            .map_collect_vec(requests.chunks(WIDTH), |chunk| {
                // Collect a complete set of checks or discard this request.
                let mut checks = Vec::with_capacity(chunk.len());
                let pending = chunk
                    .iter()
                    .map(|request| {
                        let (tx, _) = NATIVE_AA.decode_custom(&request.raw, chain_id)?;
                        let tx = tx.as_aa_envelope().expect("native account decoder");
                        let start = checks.len();
                        checks.extend(tx.relay_checks(&request.keys)?);
                        Ok((keccak256(&request.raw), start..checks.len()))
                    })
                    .collect::<Vec<Result<_, String>>>();

                // One failing signer rejects its own transaction, including
                // when other wallets share the signature batch.
                let passed = Check::verdicts(&checks);
                pending
                    .into_iter()
                    .map(|entry| {
                        let (hash, range) = entry?;
                        if !passed[range.clone()].iter().all(|ok| *ok) {
                            return Err("invalid wallet signature".into());
                        }
                        Check::relay_binding(genesis, hash, &checks[range])
                            .map(Self)
                            .ok_or_else(|| "missing native wallet checks".into())
                    })
                    .collect::<Vec<_>>()
            })
            .into_iter()
            .flatten()
            .collect()
    }
}

impl Check {
    /// Compute the value to compare with an authenticated relay's verdict.
    /// The signed transaction hash binds the chain ID, sender, signer slots and
    /// signatures. The native decoder fixes how those bytes become messages.
    ///
    /// ```text
    /// domain | native revision | genesis | tx hash | count:u8 | key ...
    /// key    = kind:u8 | length:u32 | public bytes
    /// WOTS+C = kind:u8 | length:u32 | label | position:u64 | current public key
    /// ```
    pub fn relay_binding(genesis: B256, hash: B256, checks: &[Self]) -> Option<B256> {
        if !(1..=MAX_AA_SIGNERS).contains(&checks.len()) {
            return None;
        }
        let mut state = Keccak256::default();
        state.update(b"_COMMONWARE_EVM_RELAY_V1");
        state.update(NATIVE_AA.id.as_slice());
        state.update(genesis.as_slice());
        state.update(hash.as_slice());
        state.update(&[checks.len() as u8]);

        // A key can rotate without changing its slot or session nonce.
        for check in checks {
            match &check.0 {
                Input::Payment(payment) => {
                    let item = payment.item();
                    let public = item.public_key.as_ref();
                    state.update(&[KeyType::WotsC as u8]);
                    state.update(&((item.label.len() + 8 + public.len()) as u32).to_be_bytes());
                    state.update(&item.label);
                    state.update(&item.counter.to_be_bytes());
                    state.update(public);
                }
                Input::Stateless { kind, public, .. } => {
                    state.update(&[*kind as u8]);
                    state.update(&u32::try_from(public.len()).ok()?.to_be_bytes());
                    state.update(public);
                }
                Input::Custom(_) => return None,
            }
        }
        let (_, digest) = state.finalize();
        Some(B256::from(digest.0))
    }
}
