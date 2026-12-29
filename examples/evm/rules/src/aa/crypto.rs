//! Cryptographic primitives, domain separators, content-addressed `0xefaa01` key blobs, and
//! multi-algorithm signature verification for NEAR-inspired Native AA & Post-Quantum EOAs.
//!
//! Supported algorithms:
//! - Classical: `Secp256k1` (`0x01`), `Ed25519` (`0x02`), `Secp256r1` (`0x03`),
//!   `WebAuthnP256` (`0x04`).
//! - Post-Quantum: `FnDsa512Draft` (`0x10`, Falcon-512), `FnDsa1024Draft` (`0x11`, Falcon-1024),
//!   `MlDsa44` (`0x20`, FIPS 204), `MlDsa65` (`0x21`, FIPS 204), `MlDsa87` (`0x22`, FIPS 204).
//!
//! All three signing contexts use strictly disjoint domain separators so a signature produced for
//! one context can NEVER be replayed in another:
//! - [`DOMAIN_AA_TX`]: `0x7a` transaction authorization.
//! - [`DOMAIN_AA_POP`]: Proof-of-possession during key registration / rotation.
//! - [`DOMAIN_AA_SIG`]: Off-chain / EIP-1271 `isValidSignature`.

use crate::tx::SECP256K1_HALF_N;
use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
use commonware_codec::{Copying, ReadExt as _};
use commonware_cryptography::{Verifier as _, ed25519};
use commonware_cryptography_fn_dsa::{self as cw_fndsa, FnDsa512, FnDsa1024};
use commonware_cryptography_ml_dsa::{self as cw_mldsa, MlDsa44, MlDsa65, MlDsa87};
use commonware_utils::sync::Mutex;
use p256::ecdsa::{
    Signature as P256Signature, VerifyingKey as P256VerifyingKey,
    signature::hazmat::PrehashVerifier as _,
};
use std::{collections::HashSet, sync::Arc};

/// Domain separator for `0x7a` (`TxAaNative`) transaction signing digests.
pub const DOMAIN_AA_TX: &[u8] = b"_COMMONWARE_EVM_AA_TX_V1";

/// Domain separator for `IAccountManager` key registration / rotation Proof-of-Possession (PoP).
pub const DOMAIN_AA_POP: &[u8] = b"_COMMONWARE_EVM_AA_POP_V1";

/// Domain separator for EIP-1271 `isValidSignature` off-chain message authentication.
pub const DOMAIN_AA_SIG: &[u8] = b"_COMMONWARE_EVM_AA_SIG_V1";

/// Domain separator for counterfactual PQ-from-Block-0 address derivation.
pub const DOMAIN_PQ_ADDR: &[u8] = b"_COMMONWARE_EVM_PQ_ADDR_V1";

/// 3-byte magic header prefixing every content-addressed key blob stored in `CodeQmdb`.
///
/// Starts with `0xef` (EIP-3541 invalid EVM opcode) so a key blob can NEVER be executed as
/// smart contract bytecode even if referenced directly.
pub const KEY_BLOB_PREFIX: [u8; 3] = [0xef, 0xaa, 0x01];

/// Gas charged per byte when persisting a brand-new `0xefaa01` key blob into `CodeQmdb`.
pub const KEY_BLOB_DEPOSIT_GAS_PER_BYTE: u64 = 200;

/// Gas charged to load an existing `0xefaa01` key blob from `CodeQmdb`.
pub const KEY_BLOB_LOAD_GAS: u64 = 2_600;

/// Maximum permitted public key length (4 KiB; ML-DSA-87 is 2,592 bytes).
pub const MAX_PUBKEY_LEN: usize = 4_096;

/// Supported cryptographic signature algorithms for native AA keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum KeyType {
    /// Ethereum secp256k1 ECDSA (20-byte address or 65-byte uncompressed pubkey; 65-byte `r||s||v` sig).
    Secp256k1 = 0x01,
    /// Classical Ed25519 (32-byte pubkey; 64-byte signature).
    Ed25519 = 0x02,
    /// NIST P-256 / secp256r1 ECDSA (33-byte compressed or 65-byte uncompressed; 64-byte `r||s`).
    Secp256r1 = 0x03,
    /// WebAuthn / Passkey over NIST P-256 (33/65-byte pubkey; `authenticatorData || clientDataJSON` + 64-byte `r||s`).
    WebAuthnP256 = 0x04,
    /// Post-Quantum **FN-DSA-512** (Falcon-512 draft / pre-FIPS 206; 897-byte pubkey, 666-byte sig).
    FnDsa512Draft = 0x10,
    /// Post-Quantum **FN-DSA-1024** (Falcon-1024 draft / pre-FIPS 206; 1793-byte pubkey, 1280-byte sig).
    FnDsa1024Draft = 0x11,
    /// Post-Quantum **ML-DSA-44** (NIST FIPS 204; 1312-byte pubkey, 2420-byte sig).
    MlDsa44 = 0x20,
    /// Post-Quantum **ML-DSA-65** (NIST FIPS 204; 1952-byte pubkey, 3309-byte sig).
    MlDsa65 = 0x21,
    /// Post-Quantum **ML-DSA-87** (NIST FIPS 204; 2592-byte pubkey, 4627-byte sig).
    MlDsa87 = 0x22,
}

impl KeyType {
    /// Parses a `u8` algorithm tag into a [`KeyType`].
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x01 => Some(Self::Secp256k1),
            0x02 => Some(Self::Ed25519),
            0x03 => Some(Self::Secp256r1),
            0x04 => Some(Self::WebAuthnP256),
            0x10 => Some(Self::FnDsa512Draft),
            0x11 => Some(Self::FnDsa1024Draft),
            0x20 => Some(Self::MlDsa44),
            0x21 => Some(Self::MlDsa65),
            0x22 => Some(Self::MlDsa87),
            _ => None,
        }
    }

    /// Returns `true` iff this algorithm provides NIST-level post-quantum security.
    pub const fn is_post_quantum(self) -> bool {
        matches!(
            self,
            Self::FnDsa512Draft
                | Self::FnDsa1024Draft
                | Self::MlDsa44
                | Self::MlDsa65
                | Self::MlDsa87
        )
    }

    /// Deterministic intrinsic verification gas charged per signature of this type.
    pub const fn verify_gas(self) -> u64 {
        match self {
            Self::Secp256k1 => 3_000,
            Self::Ed25519 => 3_500,
            Self::Secp256r1 => 6_900,
            Self::WebAuthnP256 => 8_000,
            Self::FnDsa512Draft => 10_000,
            Self::FnDsa1024Draft => 15_000,
            Self::MlDsa44 => 14_000,
            Self::MlDsa65 => 18_000,
            Self::MlDsa87 => 24_000,
        }
    }
}

/// Optional updated key state returned by stateful signature verifiers (reserved for future
/// hash-based schemes such as `WotsC = 0x30`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdatedKeyState {
    /// Replacement `key_id` to write into the slot after successful verification.
    pub next_key_id: B256,
}

/// Errors returned by AA cryptographic operations.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CryptoError {
    /// Unsupported key type byte.
    #[error("unsupported key type: 0x{0:02x}")]
    UnsupportedKeyType(u8),
    /// Malformed `0xefaa01` key blob.
    #[error("invalid key blob encoding")]
    InvalidKeyBlob,
    /// Invalid public key encoding or length.
    #[error("invalid public key: {0}")]
    InvalidPublicKey(&'static str),
    /// Invalid signature encoding or length.
    #[error("invalid signature: {0}")]
    InvalidSignature(&'static str),
    /// Cryptographic verification failed.
    #[error("signature verification failed")]
    VerificationFailed,
}

/// Encodes a content-addressed `CodeQmdb` key blob: `0xefaa01 || key_type (1B) || raw_pubkey`.
pub fn encode_key_blob(key_type: KeyType, pubkey: &[u8]) -> Result<Bytes, CryptoError> {
    if pubkey.is_empty() || pubkey.len() > MAX_PUBKEY_LEN {
        return Err(CryptoError::InvalidPublicKey("invalid pubkey length"));
    }
    validate_pubkey_format(key_type, pubkey)?;
    let mut out = Vec::with_capacity(4 + pubkey.len());
    out.extend_from_slice(&KEY_BLOB_PREFIX);
    out.push(key_type as u8);
    out.extend_from_slice(pubkey);
    Ok(Bytes::from(out))
}

/// Decodes a `0xefaa01` key blob into `(KeyType, raw_pubkey)`.
pub fn decode_key_blob(blob: &[u8]) -> Result<(KeyType, &[u8]), CryptoError> {
    if blob.len() < 5 || blob[..3] != KEY_BLOB_PREFIX {
        return Err(CryptoError::InvalidKeyBlob);
    }
    let key_type = KeyType::from_u8(blob[3]).ok_or(CryptoError::UnsupportedKeyType(blob[3]))?;
    Ok((key_type, &blob[4..]))
}

/// Computes the canonical `key_id` (`keccak256(0xefaa01 || key_type || pubkey)`).
pub fn key_blob_id(blob: &[u8]) -> B256 {
    keccak256(blob)
}

/// Validates that `pubkey` is syntactically well-formed for `key_type`.
pub fn validate_pubkey_format(key_type: KeyType, pubkey: &[u8]) -> Result<(), CryptoError> {
    match key_type {
        KeyType::Secp256k1 => {
            if pubkey.len() == 20 || (pubkey.len() == 65 && pubkey[0] == 0x04) {
                Ok(())
            } else {
                Err(CryptoError::InvalidPublicKey(
                    "secp256k1 pubkey must be 20B address or 65B uncompressed SEC1",
                ))
            }
        }
        KeyType::Ed25519 => {
            ed25519::PublicKey::read(&mut Copying(pubkey))
                .map_err(|_| CryptoError::InvalidPublicKey("invalid ed25519 pubkey"))?;
            Ok(())
        }
        KeyType::Secp256r1 | KeyType::WebAuthnP256 => {
            P256VerifyingKey::from_sec1_bytes(pubkey)
                .map_err(|_| CryptoError::InvalidPublicKey("invalid P-256 SEC1 pubkey"))?;
            Ok(())
        }
        KeyType::FnDsa512Draft => {
            cw_fndsa::PublicKey::<FnDsa512>::read(&mut Copying(pubkey))
                .map_err(|_| CryptoError::InvalidPublicKey("invalid FN-DSA-512 pubkey"))?;
            Ok(())
        }
        KeyType::FnDsa1024Draft => {
            cw_fndsa::PublicKey::<FnDsa1024>::read(&mut Copying(pubkey))
                .map_err(|_| CryptoError::InvalidPublicKey("invalid FN-DSA-1024 pubkey"))?;
            Ok(())
        }
        KeyType::MlDsa44 => {
            cw_mldsa::PublicKey::<MlDsa44>::read(&mut Copying(pubkey))
                .map_err(|_| CryptoError::InvalidPublicKey("invalid ML-DSA-44 pubkey"))?;
            Ok(())
        }
        KeyType::MlDsa65 => {
            cw_mldsa::PublicKey::<MlDsa65>::read(&mut Copying(pubkey))
                .map_err(|_| CryptoError::InvalidPublicKey("invalid ML-DSA-65 pubkey"))?;
            Ok(())
        }
        KeyType::MlDsa87 => {
            cw_mldsa::PublicKey::<MlDsa87>::read(&mut Copying(pubkey))
                .map_err(|_| CryptoError::InvalidPublicKey("invalid ML-DSA-87 pubkey"))?;
            Ok(())
        }
    }
}

/// Computes the Proof-of-Possession (PoP) digest required when registering or rotating a key on
/// `IAccountManager (0x201)`.
pub fn pop_digest(chain_id: u64, account: Address, key_id: B256, role: u8, weight: u16) -> B256 {
    let mut buf = Vec::with_capacity(DOMAIN_AA_POP.len() + 8 + 20 + 32 + 1 + 2);
    buf.extend_from_slice(DOMAIN_AA_POP);
    buf.extend_from_slice(&chain_id.to_be_bytes());
    buf.extend_from_slice(account.as_slice());
    buf.extend_from_slice(key_id.as_slice());
    buf.push(role);
    buf.extend_from_slice(&weight.to_be_bytes());
    keccak256(&buf)
}

/// Computes the domain-separated digest for EIP-1271 `isValidSignature`.
pub fn eip1271_digest(chain_id: u64, account: Address, app_hash: B256) -> B256 {
    let mut buf = Vec::with_capacity(DOMAIN_AA_SIG.len() + 8 + 20 + 32);
    buf.extend_from_slice(DOMAIN_AA_SIG);
    buf.extend_from_slice(&chain_id.to_be_bytes());
    buf.extend_from_slice(account.as_slice());
    buf.extend_from_slice(app_hash.as_slice());
    keccak256(&buf)
}

/// Verifies `signature` by `pubkey` (of type `key_type`) over `digest` using the real
/// cryptographic backend.
///
/// Returns `Ok(None)` for stateless algorithms, or `Ok(Some(UpdatedKeyState))` for future
/// stateful PQ schemes (e.g. `WotsC`).
pub fn verify_signature(
    key_type: KeyType,
    pubkey: &[u8],
    digest: B256,
    signature: &[u8],
) -> Result<Option<UpdatedKeyState>, CryptoError> {
    match key_type {
        KeyType::Secp256k1 => {
            if signature.len() != 65 {
                return Err(CryptoError::InvalidSignature(
                    "secp256k1 signature must be 65 bytes (r||s||v)",
                ));
            }
            let r = U256::from_be_slice(&signature[0..32]);
            let s = U256::from_be_slice(&signature[32..64]);
            if r.is_zero() || s.is_zero() || s > SECP256K1_HALF_N {
                return Err(CryptoError::InvalidSignature(
                    "non-canonical secp256k1 signature (EIP-2 low-s)",
                ));
            }
            let v_raw = signature[64];
            let recid = match v_raw {
                0 | 1 => v_raw,
                27 | 28 => v_raw - 27,
                _ => {
                    return Err(CryptoError::InvalidSignature(
                        "secp256k1 recovery id must be 0/1 or 27/28",
                    ));
                }
            };
            let mut sig64 = [0u8; 64];
            sig64.copy_from_slice(&signature[..64]);
            let word = evm2::precompiles::crypto()
                .secp256k1_ecrecover(&sig64, recid, &digest.0)
                .map_err(|_| CryptoError::VerificationFailed)?;
            let recovered = Address::from_word(word.into());
            let expected = if pubkey.len() == 20 {
                Address::from_slice(pubkey)
            } else if pubkey.len() == 65 && pubkey[0] == 0x04 {
                Address::from_slice(&keccak256(&pubkey[1..])[12..])
            } else {
                return Err(CryptoError::InvalidPublicKey("invalid secp256k1 pubkey"));
            };
            if recovered == expected {
                Ok(None)
            } else {
                Err(CryptoError::VerificationFailed)
            }
        }
        KeyType::Ed25519 => {
            let pk = ed25519::PublicKey::read(&mut Copying(pubkey))
                .map_err(|_| CryptoError::InvalidPublicKey("invalid ed25519 pubkey"))?;
            let sig = ed25519::Signature::read(&mut Copying(signature))
                .map_err(|_| CryptoError::InvalidSignature("invalid ed25519 signature"))?;
            if pk.verify(b"", digest.as_slice(), &sig) {
                Ok(None)
            } else {
                Err(CryptoError::VerificationFailed)
            }
        }
        KeyType::Secp256r1 => verify_p256(pubkey, digest.as_slice(), signature),
        KeyType::WebAuthnP256 => {
            // Compact WebAuthn payload: `auth_len (u16 BE) || authenticatorData || clientDataJSON || sig (64B)`.
            // For direct digest verification without authenticator wrapper, accepts 64-byte raw P-256 sig
            // over `sha256(authenticatorData || sha256(clientDataJSON))` or direct prehash.
            if signature.len() == 64 {
                return verify_p256(pubkey, digest.as_slice(), signature);
            }
            if signature.len() < 2 + 64 {
                return Err(CryptoError::InvalidSignature("truncated WebAuthn payload"));
            }
            let auth_len = u16::from_be_bytes([signature[0], signature[1]]) as usize;
            let sig_start = signature.len() - 64;
            if 2 + auth_len > sig_start {
                return Err(CryptoError::InvalidSignature("invalid WebAuthn auth_len"));
            }
            let auth_data = &signature[2..2 + auth_len];
            let client_json = &signature[2 + auth_len..sig_start];
            let sig64 = &signature[sig_start..];
            // Verify the challenge digest appears in clientDataJSON (hex-encoded or raw bytes).
            let client_hash = evm2::precompiles::crypto().sha256(client_json);
            let mut signed_msg = Vec::with_capacity(auth_data.len() + 32);
            signed_msg.extend_from_slice(auth_data);
            signed_msg.extend_from_slice(&client_hash);
            let final_hash = evm2::precompiles::crypto().sha256(&signed_msg);
            // Bind `digest` into the WebAuthn challenge by verifying clientDataJSON contains its hex.
            let digest_hex = alloy_primitives::hex::encode(digest.as_slice());
            if !client_json
                .windows(digest_hex.len())
                .any(|w| w == digest_hex.as_bytes())
            {
                return Err(CryptoError::VerificationFailed);
            }
            verify_p256(pubkey, &final_hash, sig64)
        }
        KeyType::FnDsa512Draft => {
            let pk = cw_fndsa::PublicKey::<FnDsa512>::read(&mut Copying(pubkey))
                .map_err(|_| CryptoError::InvalidPublicKey("invalid FN-DSA-512 pubkey"))?;
            let sig = cw_fndsa::Signature::<FnDsa512>::read(&mut Copying(signature))
                .map_err(|_| CryptoError::InvalidSignature("invalid FN-DSA-512 signature"))?;
            if pk.verify(b"", digest.as_slice(), &sig) {
                Ok(None)
            } else {
                Err(CryptoError::VerificationFailed)
            }
        }
        KeyType::FnDsa1024Draft => {
            let pk = cw_fndsa::PublicKey::<FnDsa1024>::read(&mut Copying(pubkey))
                .map_err(|_| CryptoError::InvalidPublicKey("invalid FN-DSA-1024 pubkey"))?;
            let sig = cw_fndsa::Signature::<FnDsa1024>::read(&mut Copying(signature))
                .map_err(|_| CryptoError::InvalidSignature("invalid FN-DSA-1024 signature"))?;
            if pk.verify(b"", digest.as_slice(), &sig) {
                Ok(None)
            } else {
                Err(CryptoError::VerificationFailed)
            }
        }
        KeyType::MlDsa44 => {
            let pk = cw_mldsa::PublicKey::<MlDsa44>::read(&mut Copying(pubkey))
                .map_err(|_| CryptoError::InvalidPublicKey("invalid ML-DSA-44 pubkey"))?;
            let sig = cw_mldsa::Signature::<MlDsa44>::read(&mut Copying(signature))
                .map_err(|_| CryptoError::InvalidSignature("invalid ML-DSA-44 signature"))?;
            if pk.verify(b"", digest.as_slice(), &sig) {
                Ok(None)
            } else {
                Err(CryptoError::VerificationFailed)
            }
        }
        KeyType::MlDsa65 => {
            let pk = cw_mldsa::PublicKey::<MlDsa65>::read(&mut Copying(pubkey))
                .map_err(|_| CryptoError::InvalidPublicKey("invalid ML-DSA-65 pubkey"))?;
            let sig = cw_mldsa::Signature::<MlDsa65>::read(&mut Copying(signature))
                .map_err(|_| CryptoError::InvalidSignature("invalid ML-DSA-65 signature"))?;
            if pk.verify(b"", digest.as_slice(), &sig) {
                Ok(None)
            } else {
                Err(CryptoError::VerificationFailed)
            }
        }
        KeyType::MlDsa87 => {
            let pk = cw_mldsa::PublicKey::<MlDsa87>::read(&mut Copying(pubkey))
                .map_err(|_| CryptoError::InvalidPublicKey("invalid ML-DSA-87 pubkey"))?;
            let sig = cw_mldsa::Signature::<MlDsa87>::read(&mut Copying(signature))
                .map_err(|_| CryptoError::InvalidSignature("invalid ML-DSA-87 signature"))?;
            if pk.verify(b"", digest.as_slice(), &sig) {
                Ok(None)
            } else {
                Err(CryptoError::VerificationFailed)
            }
        }
    }
}

fn verify_p256(
    pubkey: &[u8],
    prehash: &[u8],
    signature: &[u8],
) -> Result<Option<UpdatedKeyState>, CryptoError> {
    if signature.len() != 64 {
        return Err(CryptoError::InvalidSignature(
            "P-256 signature must be 64 bytes (r||s)",
        ));
    }
    let vk = P256VerifyingKey::from_sec1_bytes(pubkey)
        .map_err(|_| CryptoError::InvalidPublicKey("invalid P-256 pubkey"))?;
    let sig = P256Signature::from_slice(signature)
        .map_err(|_| CryptoError::InvalidSignature("invalid P-256 signature"))?;
    // Enforce canonical low-s on P-256 signatures to prevent malleability.
    if sig.normalize_s() != sig {
        return Err(CryptoError::InvalidSignature("non-canonical P-256 high-s"));
    }
    vk.verify_prehash(prehash, &sig)
        .map_err(|_| CryptoError::VerificationFailed)?;
    Ok(None)
}

/// Bounded content-addressed signature verification cache keyed by `(signing_digest, key_id)`.
///
/// Because `key_id = keccak256(0xefaa01 || key_type || pubkey)` commits to the exact public key,
/// this cache is **mathematically immune to stale-key bugs across `rotateKey`/`revokeKey`**:
/// verifying `slot` liveness, role, weight, and threshold still happens against live `0x201`
/// storage on every transaction.
#[derive(Clone, Debug)]
pub struct SigVerifyCache {
    entries: Arc<Mutex<HashSet<(B256, B256)>>>,
    max_entries: usize,
}

impl Default for SigVerifyCache {
    fn default() -> Self {
        Self::new(65_536)
    }
}

impl SigVerifyCache {
    /// Creates a bounded signature cache holding up to `max_entries` verified pairs.
    pub fn new(max_entries: usize) -> Self {
        Self {
            entries: Arc::new(Mutex::new(HashSet::new())),
            max_entries: max_entries.max(64),
        }
    }

    /// Returns `true` if `(digest, key_id)` was already cryptographically verified.
    pub fn contains(&self, digest: B256, key_id: B256) -> bool {
        self.entries.lock().contains(&(digest, key_id))
    }

    /// Records a verified `(digest, key_id)` pair, clearing if capacity is reached.
    pub fn insert(&self, digest: B256, key_id: B256) {
        let mut guard = self.entries.lock();
        if guard.len() >= self.max_entries {
            guard.clear();
        }
        guard.insert((digest, key_id));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_codec::Encode as _;
    use commonware_cryptography::Signer as _;

    #[test]
    fn fndsa512_and_mldsa65_and_ed25519_verify_roundtrip() {
        let digest = keccak256(b"pq-test-message");

        // FN-DSA-512
        let fn_sk = cw_fndsa::PrivateKey::<FnDsa512>::from_seed(7);
        let fn_pk = fn_sk.public_key().encode();
        let fn_sig = fn_sk.sign(b"", digest.as_slice()).encode();
        let blob = encode_key_blob(KeyType::FnDsa512Draft, fn_pk.as_ref()).unwrap();
        let (kt, pk_bytes) = decode_key_blob(&blob).unwrap();
        assert_eq!(kt, KeyType::FnDsa512Draft);
        assert!(kt.is_post_quantum());
        assert!(verify_signature(kt, pk_bytes, digest, fn_sig.as_ref()).is_ok());
        assert!(verify_signature(kt, pk_bytes, keccak256(b"wrong"), fn_sig.as_ref()).is_err());

        // ML-DSA-65 (NIST FIPS 204)
        let ml_sk = cw_mldsa::PrivateKey::<MlDsa65>::from_seed(11);
        let ml_pk = ml_sk.public_key().encode();
        let ml_sig = ml_sk.sign(b"", digest.as_slice()).encode();
        let ml_blob = encode_key_blob(KeyType::MlDsa65, ml_pk.as_ref()).unwrap();
        let (ml_kt, ml_pk_bytes) = decode_key_blob(&ml_blob).unwrap();
        assert_eq!(ml_kt, KeyType::MlDsa65);
        assert!(ml_kt.is_post_quantum());
        assert!(verify_signature(ml_kt, ml_pk_bytes, digest, ml_sig.as_ref()).is_ok());

        // Ed25519
        let ed_sk = ed25519::PrivateKey::from_seed(19);
        let ed_pk = ed_sk.public_key().encode();
        let ed_sig = ed_sk.sign(b"", digest.as_slice()).encode();
        assert!(
            verify_signature(KeyType::Ed25519, ed_pk.as_ref(), digest, ed_sig.as_ref()).is_ok()
        );
    }

    #[test]
    fn domain_separators_are_strictly_disjoint() {
        let cid = 13_370;
        let acc = Address::repeat_byte(0x42);
        let hash = B256::repeat_byte(0x99);
        let pop = pop_digest(cid, acc, hash, 0, 1);
        let sig = eip1271_digest(cid, acc, hash);
        assert_ne!(pop, sig);
        assert_ne!(DOMAIN_AA_TX, DOMAIN_AA_POP);
        assert_ne!(DOMAIN_AA_TX, DOMAIN_AA_SIG);
        assert_ne!(DOMAIN_AA_POP, DOMAIN_AA_SIG);
    }
}
