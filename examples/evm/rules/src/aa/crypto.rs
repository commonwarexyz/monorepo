//! Cryptographic primitives, domain separators, content-addressed `0xefaa01` key blobs, and
//! canonical multi-algorithm signature verification for Native AA & Post-Quantum EOAs.
//!
//! Stateless signatures use separate digests for transactions, registration and
//! contract verification. WOTS+C also consumes a live key in [`super::wots`].

use crate::tx::SECP256K1_HALF_N;
use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
use commonware_codec::{Copying, DecodeExt as _, FixedSize as _};
use commonware_cryptography::{Verifier as _, ed25519};
use commonware_cryptography_fn_dsa::{self as cw_fndsa, FnDsa512, FnDsa1024};
use commonware_cryptography_ml_dsa::{self as cw_mldsa, MlDsa44, MlDsa65, MlDsa87};
use commonware_cryptography_slh_dsa::{self as slh, SlhDsaShake128s};
use p256::ecdsa::{
    Signature as P256Signature, VerifyingKey as P256VerifyingKey,
    signature::hazmat::PrehashVerifier as _,
};

/// Domain separator for `0x7a` (`TxAaNative`) transaction signing digests.
pub const DOMAIN_AA_TX: &[u8] = b"_COMMONWARE_EVM_AA_TX_V1";

/// Domain separator for `IAccountManager` key registration / rotation Proof-of-Possession (PoP).
pub const DOMAIN_AA_POP: &[u8] = b"_COMMONWARE_EVM_AA_POP_V1";

/// Domain separator for EIP-1271 `isValidSignature` off-chain message authentication.
pub const DOMAIN_AA_SIG: &[u8] = b"_COMMONWARE_EVM_AA_SIG_V1";

/// Domain separator for counterfactual PQ-from-Block-0 address derivation.
pub const DOMAIN_PQ_ADDR: &[u8] = b"_COMMONWARE_EVM_PQ_ADDR_V1";

/// Commonware cryptographic namespace passed when signing and verifying Ed25519, FN-DSA, and
/// ML-DSA keys in `commonware-evm-rules`.
pub const AA_CRYPTO_NAMESPACE: &[u8] = b"_COMMONWARE_EVM_AA_CRYPTO_V1";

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

/// Largest supported witness.
pub const MAX_SIGNATURE_LEN: usize = slh::Signature::<SlhDsaShake128s>::SIZE;

/// Maximum permitted WebAuthn `authenticatorData` byte length.
pub const MAX_WEBAUTHN_AUTH_DATA_LEN: usize = 512;

/// Maximum permitted WebAuthn `clientDataJSON` byte length.
pub const MAX_WEBAUTHN_CLIENT_DATA_LEN: usize = 1_024;

/// Supported cryptographic signature algorithms for native AA keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum KeyType {
    /// Ethereum secp256k1 ECDSA (20-byte address or 65-byte uncompressed pubkey; 65-byte `r||s||v` sig with `v in {0, 1}`).
    Secp256k1 = 0x01,
    /// Classical Ed25519 (32-byte pubkey; 64-byte signature).
    Ed25519 = 0x02,
    /// NIST P-256 / secp256r1 ECDSA (33-byte compressed SEC1 pubkey; 64-byte canonical low-s `r||s`).
    Secp256r1 = 0x03,
    /// WebAuthn / Passkey over NIST P-256 (33-byte compressed SEC1 pubkey; strict
    /// `auth_len (u16 BE) || auth_data || client_len (u16 BE) || client_data_json || sig (64B)`).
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
    /// Stateful WOTS+C with BLAKE3, W512 and one maintenance key.
    WotsC = 0x30,
    /// FIPS 205 SLH-DSA-SHAKE-128s.
    SlhDsaShake128s = 0x40,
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
            0x30 => Some(Self::WotsC),
            0x40 => Some(Self::SlhDsaShake128s),
            _ => None,
        }
    }

    /// Whether a frozen account accepts this key for transaction authorization.
    pub const fn is_post_quantum(self) -> bool {
        matches!(
            self,
            Self::FnDsa512Draft
                | Self::FnDsa1024Draft
                | Self::MlDsa44
                | Self::MlDsa65
                | Self::MlDsa87
                | Self::WotsC
                | Self::SlhDsaShake128s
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
            Self::WotsC => 25_000,
            Self::SlhDsaShake128s => 128_000,
        }
    }

    /// Maximum permitted signature / witness byte length for this algorithm.
    pub const fn max_signature_len(self) -> usize {
        match self {
            Self::Secp256k1 => 65,
            Self::Ed25519 | Self::Secp256r1 => 64,
            Self::WebAuthnP256 => {
                2 + MAX_WEBAUTHN_AUTH_DATA_LEN + 2 + MAX_WEBAUTHN_CLIENT_DATA_LEN + 64
            }
            Self::FnDsa512Draft => 666,
            Self::FnDsa1024Draft => 1_280,
            Self::MlDsa44 => 2_420,
            Self::MlDsa65 => 3_309,
            Self::MlDsa87 => 4_627,
            Self::WotsC => super::wots::WITNESS_LEN,
            Self::SlhDsaShake128s => slh::Signature::<SlhDsaShake128s>::SIZE,
        }
    }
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

/// Validates that `pubkey` is canonically encoded with exact byte consumption for `key_type`.
pub fn validate_pubkey_format(key_type: KeyType, pubkey: &[u8]) -> Result<(), CryptoError> {
    match key_type {
        KeyType::Secp256k1 => {
            if pubkey.len() == 20 {
                Ok(())
            } else {
                Err(CryptoError::InvalidPublicKey(
                    "secp256k1 pubkey must be canonical 20-byte Ethereum address",
                ))
            }
        }
        KeyType::Ed25519 => {
            ed25519::PublicKey::decode(Copying(pubkey))
                .map_err(|_| CryptoError::InvalidPublicKey("invalid ed25519 pubkey"))?;
            Ok(())
        }
        KeyType::Secp256r1 | KeyType::WebAuthnP256 => {
            if pubkey.len() != 33 {
                return Err(CryptoError::InvalidPublicKey(
                    "P-256 pubkey must be canonical 33-byte compressed SEC1",
                ));
            }
            P256VerifyingKey::from_sec1_bytes(pubkey)
                .map_err(|_| CryptoError::InvalidPublicKey("invalid P-256 SEC1 pubkey"))?;
            Ok(())
        }
        KeyType::FnDsa512Draft => {
            cw_fndsa::PublicKey::<FnDsa512>::decode(Copying(pubkey))
                .map_err(|_| CryptoError::InvalidPublicKey("invalid FN-DSA-512 pubkey"))?;
            Ok(())
        }
        KeyType::FnDsa1024Draft => {
            cw_fndsa::PublicKey::<FnDsa1024>::decode(Copying(pubkey))
                .map_err(|_| CryptoError::InvalidPublicKey("invalid FN-DSA-1024 pubkey"))?;
            Ok(())
        }
        KeyType::MlDsa44 => {
            cw_mldsa::PublicKey::<MlDsa44>::decode(Copying(pubkey))
                .map_err(|_| CryptoError::InvalidPublicKey("invalid ML-DSA-44 pubkey"))?;
            Ok(())
        }
        KeyType::MlDsa65 => {
            cw_mldsa::PublicKey::<MlDsa65>::decode(Copying(pubkey))
                .map_err(|_| CryptoError::InvalidPublicKey("invalid ML-DSA-65 pubkey"))?;
            Ok(())
        }
        KeyType::WotsC => super::wots::Opening::parse(pubkey).map(|_| ()),
        KeyType::SlhDsaShake128s => slh::PublicKey::<SlhDsaShake128s>::decode(Copying(pubkey))
            .map(|_| ())
            .map_err(|_| CryptoError::InvalidPublicKey("invalid SLH-DSA-SHAKE-128s public key")),
        KeyType::MlDsa87 => {
            cw_mldsa::PublicKey::<MlDsa87>::decode(Copying(pubkey))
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

/// Encodes `bytes` using RFC 4648 §5 unpadded `base64url` (the exact encoding used for WebAuthn
/// `clientDataJSON.challenge`).
pub fn encode_base64url_nopad(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3f) as usize] as char);
        }
    }
    out
}

/// Verifies a stateless signature. A read-only contract call cannot consume
/// a one-time key, so it cannot use a WOTS+C payment as a reusable authorization.
pub fn verify_signature(
    key_type: KeyType,
    pubkey: &[u8],
    digest: B256,
    signature: &[u8],
) -> Result<(), CryptoError> {
    if signature.len() > key_type.max_signature_len() {
        return Err(CryptoError::InvalidSignature(
            "signature exceeds canonical maximum length",
        ));
    }
    match key_type {
        KeyType::Secp256k1 => {
            if pubkey.len() != 20 {
                return Err(CryptoError::InvalidPublicKey(
                    "secp256k1 pubkey must be 20-byte address",
                ));
            }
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
            // Strictly accept only canonical `v in {0, 1}` (no 27/28 malleability).
            let recid = match signature[64] {
                0 | 1 => signature[64],
                _ => {
                    return Err(CryptoError::InvalidSignature(
                        "secp256k1 recovery id must be canonical 0 or 1",
                    ));
                }
            };
            let mut sig64 = [0u8; 64];
            sig64.copy_from_slice(&signature[..64]);
            let word = evm2::precompiles::crypto()
                .secp256k1_ecrecover(&sig64, recid, &digest.0)
                .map_err(|_| CryptoError::VerificationFailed)?;
            let recovered = Address::from_word(word.into());
            if recovered == Address::from_slice(pubkey) {
                Ok(())
            } else {
                Err(CryptoError::VerificationFailed)
            }
        }
        KeyType::Ed25519 => {
            let pk = ed25519::PublicKey::decode(Copying(pubkey))
                .map_err(|_| CryptoError::InvalidPublicKey("invalid ed25519 pubkey"))?;
            let sig = ed25519::Signature::decode(Copying(signature))
                .map_err(|_| CryptoError::InvalidSignature("invalid ed25519 signature"))?;
            if pk.verify(AA_CRYPTO_NAMESPACE, digest.as_slice(), &sig) {
                Ok(())
            } else {
                Err(CryptoError::VerificationFailed)
            }
        }
        KeyType::Secp256r1 => verify_p256(pubkey, digest.as_slice(), signature),
        KeyType::WebAuthnP256 => verify_webauthn_p256(pubkey, digest, signature),
        KeyType::FnDsa512Draft => {
            let pk = cw_fndsa::PublicKey::<FnDsa512>::decode(Copying(pubkey))
                .map_err(|_| CryptoError::InvalidPublicKey("invalid FN-DSA-512 pubkey"))?;
            let sig = cw_fndsa::Signature::<FnDsa512>::decode(Copying(signature))
                .map_err(|_| CryptoError::InvalidSignature("invalid FN-DSA-512 signature"))?;
            if pk.verify(AA_CRYPTO_NAMESPACE, digest.as_slice(), &sig) {
                Ok(())
            } else {
                Err(CryptoError::VerificationFailed)
            }
        }
        KeyType::FnDsa1024Draft => {
            let pk = cw_fndsa::PublicKey::<FnDsa1024>::decode(Copying(pubkey))
                .map_err(|_| CryptoError::InvalidPublicKey("invalid FN-DSA-1024 pubkey"))?;
            let sig = cw_fndsa::Signature::<FnDsa1024>::decode(Copying(signature))
                .map_err(|_| CryptoError::InvalidSignature("invalid FN-DSA-1024 signature"))?;
            if pk.verify(AA_CRYPTO_NAMESPACE, digest.as_slice(), &sig) {
                Ok(())
            } else {
                Err(CryptoError::VerificationFailed)
            }
        }
        KeyType::MlDsa44 => {
            let pk = cw_mldsa::PublicKey::<MlDsa44>::decode(Copying(pubkey))
                .map_err(|_| CryptoError::InvalidPublicKey("invalid ML-DSA-44 pubkey"))?;
            let sig = cw_mldsa::Signature::<MlDsa44>::decode(Copying(signature))
                .map_err(|_| CryptoError::InvalidSignature("invalid ML-DSA-44 signature"))?;
            if pk.verify(AA_CRYPTO_NAMESPACE, digest.as_slice(), &sig) {
                Ok(())
            } else {
                Err(CryptoError::VerificationFailed)
            }
        }
        KeyType::MlDsa65 => {
            let pk = cw_mldsa::PublicKey::<MlDsa65>::decode(Copying(pubkey))
                .map_err(|_| CryptoError::InvalidPublicKey("invalid ML-DSA-65 pubkey"))?;
            let sig = cw_mldsa::Signature::<MlDsa65>::decode(Copying(signature))
                .map_err(|_| CryptoError::InvalidSignature("invalid ML-DSA-65 signature"))?;
            if pk.verify(AA_CRYPTO_NAMESPACE, digest.as_slice(), &sig) {
                Ok(())
            } else {
                Err(CryptoError::VerificationFailed)
            }
        }
        KeyType::WotsC => Err(CryptoError::InvalidSignature(
            "WOTS+C requires a state transition",
        )),
        KeyType::SlhDsaShake128s => {
            let pk = slh::PublicKey::<SlhDsaShake128s>::decode(Copying(pubkey)).map_err(|_| {
                CryptoError::InvalidPublicKey("invalid SLH-DSA-SHAKE-128s public key")
            })?;
            let sig =
                slh::Signature::<SlhDsaShake128s>::decode(Copying(signature)).map_err(|_| {
                    CryptoError::InvalidSignature("invalid SLH-DSA-SHAKE-128s signature")
                })?;
            pk.verify(AA_CRYPTO_NAMESPACE, digest.as_slice(), &sig)
                .then_some(())
                .ok_or(CryptoError::VerificationFailed)
        }
        KeyType::MlDsa87 => {
            let pk = cw_mldsa::PublicKey::<MlDsa87>::decode(Copying(pubkey))
                .map_err(|_| CryptoError::InvalidPublicKey("invalid ML-DSA-87 pubkey"))?;
            let sig = cw_mldsa::Signature::<MlDsa87>::decode(Copying(signature))
                .map_err(|_| CryptoError::InvalidSignature("invalid ML-DSA-87 signature"))?;
            if pk.verify(AA_CRYPTO_NAMESPACE, digest.as_slice(), &sig) {
                Ok(())
            } else {
                Err(CryptoError::VerificationFailed)
            }
        }
    }
}

/// Strict WebAuthn Level 2/3 P-256 verification.
///
/// Canonical binary framing (exact consumption):
/// `auth_len (u16 BE) || authenticatorData (>= 37B) || client_len (u16 BE) || clientDataJSON || sig (64B)`
///
/// Enforces:
/// 1. `authenticatorData.len() >= 37` with User Present (`UP`, bit `0x01` of byte 32) set.
/// 2. `clientDataJSON` is valid UTF-8 JSON object containing exact `"type":"webauthn.get"` and
///    `"challenge":"<base64url_nopad(digest)>"` string fields.
/// 3. Canonical low-s P-256 signature over `sha256(authenticatorData || sha256(clientDataJSON))`.
fn verify_webauthn_p256(pubkey: &[u8], digest: B256, signature: &[u8]) -> Result<(), CryptoError> {
    if signature.len() < 2 + 37 + 2 + 2 + 64 {
        return Err(CryptoError::InvalidSignature("truncated WebAuthn payload"));
    }
    let auth_len = u16::from_be_bytes([signature[0], signature[1]]) as usize;
    if !(37..=MAX_WEBAUTHN_AUTH_DATA_LEN).contains(&auth_len) {
        return Err(CryptoError::InvalidSignature(
            "invalid WebAuthn authenticatorData length",
        ));
    }
    let client_len_off = 2 + auth_len;
    if client_len_off + 2 + 64 > signature.len() {
        return Err(CryptoError::InvalidSignature("invalid WebAuthn framing"));
    }
    let client_len =
        u16::from_be_bytes([signature[client_len_off], signature[client_len_off + 1]]) as usize;
    if client_len == 0 || client_len > MAX_WEBAUTHN_CLIENT_DATA_LEN {
        return Err(CryptoError::InvalidSignature(
            "invalid WebAuthn clientDataJSON length",
        ));
    }
    let expected_total = client_len_off + 2 + client_len + 64;
    if signature.len() != expected_total {
        return Err(CryptoError::InvalidSignature(
            "non-canonical WebAuthn payload length",
        ));
    }
    let auth_data = &signature[2..client_len_off];
    // Require User Present (UP = 0x01) flag at authenticatorData[32].
    if (auth_data[32] & 0x01) == 0 {
        return Err(CryptoError::VerificationFailed);
    }
    let client_json_bytes = &signature[client_len_off + 2..client_len_off + 2 + client_len];
    let client_json = core::str::from_utf8(client_json_bytes)
        .map_err(|_| CryptoError::InvalidSignature("clientDataJSON is not UTF-8"))?;
    let trimmed = client_json.trim();
    if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
        return Err(CryptoError::InvalidSignature(
            "clientDataJSON must be a JSON object",
        ));
    }
    let expected_challenge = encode_base64url_nopad(digest.as_slice());
    if !json_has_string_field(trimmed, "type", "webauthn.get")
        || !json_has_string_field(trimmed, "challenge", &expected_challenge)
    {
        return Err(CryptoError::VerificationFailed);
    }

    let sig64 = &signature[expected_total - 64..];
    let client_hash = evm2::precompiles::crypto().sha256(client_json_bytes);
    let mut signed_msg = Vec::with_capacity(auth_data.len() + 32);
    signed_msg.extend_from_slice(auth_data);
    signed_msg.extend_from_slice(&client_hash);
    let final_hash = evm2::precompiles::crypto().sha256(&signed_msg);
    verify_p256(pubkey, &final_hash, sig64)
}

/// Checks whether a top-level JSON object contains `"<key>": "<value>"` (handling optional
/// whitespace around `:` and ensuring the key is a real JSON property name, not inside a value).
fn json_has_string_field(json: &str, key: &str, value: &str) -> bool {
    let bytes = json.as_bytes();
    let mut i = 1; // skip leading '{'
    let end = bytes.len().saturating_sub(1); // before trailing '}'
    while i < end {
        while i < end && matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n' | b',') {
            i += 1;
        }
        if i >= end || bytes[i] != b'"' {
            return false;
        }
        let Some((k, next)) = parse_json_str(json, i) else {
            return false;
        };
        i = next;
        while i < end && matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n') {
            i += 1;
        }
        if i >= end || bytes[i] != b':' {
            return false;
        }
        i += 1;
        while i < end && matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n') {
            i += 1;
        }
        if i >= end {
            return false;
        }
        if bytes[i] == b'"' {
            let Some((v, next)) = parse_json_str(json, i) else {
                return false;
            };
            if k == key && v == value {
                return true;
            }
            i = next;
        } else {
            // Skip primitive or nested value (boolean/number/null/object/array).
            let mut depth = 0usize;
            while i < end {
                match bytes[i] {
                    b'"' => {
                        let Some((_, next)) = parse_json_str(json, i) else {
                            return false;
                        };
                        i = next;
                        continue;
                    }
                    b'{' | b'[' => depth += 1,
                    b'}' | b']' => {
                        if depth == 0 {
                            break;
                        }
                        depth -= 1;
                    }
                    b',' if depth == 0 => break,
                    _ => {}
                }
                i += 1;
            }
        }
    }
    false
}

fn parse_json_str(s: &str, start: usize) -> Option<(&str, usize)> {
    let bytes = s.as_bytes();
    if bytes.get(start) != Some(&b'"') {
        return None;
    }
    let mut i = start + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 2,
            b'"' => return Some((&s[start + 1..i], i + 1)),
            _ => i += 1,
        }
    }
    None
}

fn verify_p256(pubkey: &[u8], prehash: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
    if pubkey.len() != 33 {
        return Err(CryptoError::InvalidPublicKey(
            "P-256 pubkey must be canonical 33-byte compressed SEC1",
        ));
    }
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
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_codec::Encode as _;
    use commonware_cryptography::Signer as _;
    use p256::ecdsa::{SigningKey as P256SigningKey, signature::hazmat::PrehashSigner as _};

    #[test]
    fn slh_dsa_shake_128s_known_answer() {
        let seed: [u8; 48] = std::array::from_fn(|i| i as u8);
        let key = slh::PrivateKey::<SlhDsaShake128s>::decode(Copying(seed.as_slice())).unwrap();
        let digest = B256::repeat_byte(42);
        let public = key.public_key().encode();
        let signature = key.sign(AA_CRYPTO_NAMESPACE, digest.as_slice()).encode();

        assert_eq!(
            B256::from_slice(&public),
            alloy_primitives::b256!(
                "202122232425262728292a2b2c2d2e2f89fd81fdbb5b94129b14761bdc6bf682"
            )
        );
        assert_eq!(
            keccak256(&signature),
            alloy_primitives::b256!(
                "ac640bddfbb35ecd9a9f296a633f4c03a98b25855d1ee3a447c94907973b530f"
            )
        );
        let kind = KeyType::SlhDsaShake128s;
        verify_signature(kind, &public, digest, &signature).unwrap();
        assert!(verify_signature(kind, &public, B256::ZERO, &signature).is_err());
        assert!(
            verify_signature(kind, &public, digest, &signature[..signature.len() - 1]).is_err()
        );
    }

    #[test]
    fn fndsa512_and_mldsa65_and_ed25519_verify_roundtrip() {
        let digest = keccak256(b"pq-test-message");

        // FN-DSA-512
        let fn_sk = cw_fndsa::PrivateKey::<FnDsa512>::from_seed(7);
        let fn_pk = fn_sk.public_key().encode();
        let fn_sig = fn_sk.sign(AA_CRYPTO_NAMESPACE, digest.as_slice()).encode();
        let blob = encode_key_blob(KeyType::FnDsa512Draft, fn_pk.as_ref()).unwrap();
        let (kt, pk_bytes) = decode_key_blob(&blob).unwrap();
        assert_eq!(kt, KeyType::FnDsa512Draft);
        assert!(kt.is_post_quantum());
        assert!(verify_signature(kt, pk_bytes, digest, fn_sig.as_ref()).is_ok());
        assert!(verify_signature(kt, pk_bytes, keccak256(b"wrong"), fn_sig.as_ref()).is_err());

        // Reject trailing bytes on FN-DSA-512 signature!
        let mut padded = fn_sig.to_vec();
        padded.push(0x00);
        assert!(verify_signature(kt, pk_bytes, digest, &padded).is_err());

        // ML-DSA-65 (NIST FIPS 204)
        let ml_sk = cw_mldsa::PrivateKey::<MlDsa65>::from_seed(11);
        let ml_pk = ml_sk.public_key().encode();
        let ml_sig = ml_sk.sign(AA_CRYPTO_NAMESPACE, digest.as_slice()).encode();
        let ml_blob = encode_key_blob(KeyType::MlDsa65, ml_pk.as_ref()).unwrap();
        let (ml_kt, ml_pk_bytes) = decode_key_blob(&ml_blob).unwrap();
        assert_eq!(ml_kt, KeyType::MlDsa65);
        assert!(ml_kt.is_post_quantum());
        assert!(verify_signature(ml_kt, ml_pk_bytes, digest, ml_sig.as_ref()).is_ok());

        // Ed25519
        let ed_sk = ed25519::PrivateKey::from_seed(19);
        let ed_pk = ed_sk.public_key().encode();
        let ed_sig = ed_sk.sign(AA_CRYPTO_NAMESPACE, digest.as_slice()).encode();
        assert!(
            verify_signature(KeyType::Ed25519, ed_pk.as_ref(), digest, ed_sig.as_ref()).is_ok()
        );
    }

    #[test]
    fn webauthn_base64url_and_flags_roundtrip() {
        let sk = P256SigningKey::from_bytes(&[0x42u8; 32].into()).unwrap();
        let vk_compressed = sk.verifying_key().to_sec1_point(true);
        let digest = keccak256(b"webauthn-tx");
        let challenge = encode_base64url_nopad(digest.as_slice());

        let mut auth_data = [0u8; 37];
        auth_data[32] = 0x05; // UP | UV
        let client_json = format!(
            r#"{{"type":"webauthn.get","challenge":"{challenge}","origin":"https://example.com"}}"#
        );
        let client_hash = evm2::precompiles::crypto().sha256(client_json.as_bytes());
        let mut msg = Vec::new();
        msg.extend_from_slice(&auth_data);
        msg.extend_from_slice(&client_hash);
        let final_hash = evm2::precompiles::crypto().sha256(&msg);
        let sig: P256Signature = sk.sign_prehash(&final_hash).unwrap();
        let norm = sig.normalize_s();

        let mut payload = Vec::new();
        payload.extend_from_slice(&(auth_data.len() as u16).to_be_bytes());
        payload.extend_from_slice(&auth_data);
        payload.extend_from_slice(&(client_json.len() as u16).to_be_bytes());
        payload.extend_from_slice(client_json.as_bytes());
        payload.extend_from_slice(&norm.to_bytes());

        assert!(
            verify_signature(
                KeyType::WebAuthnP256,
                vk_compressed.as_bytes(),
                digest,
                &payload
            )
            .is_ok()
        );
        // Raw 64-byte fallback MUST be rejected!
        assert!(
            verify_signature(
                KeyType::WebAuthnP256,
                vk_compressed.as_bytes(),
                digest,
                &norm.to_bytes()
            )
            .is_err()
        );
    }

    #[test]
    fn domain_separators_are_strictly_disjoint() {
        let cid = 13_370;
        let acc = Address::repeat_byte(0x42);
        let hash = B256::repeat_byte(0x99);
        assert_ne!(
            pop_digest(cid, acc, hash, 0, 1),
            eip1271_digest(cid, acc, hash)
        );
    }
}
