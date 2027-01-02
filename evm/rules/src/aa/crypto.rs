//! Public keys, signing domains and signature checks for native accounts.
//!
//! Stateless signatures use separate digests for transactions, registration and
//! contract verification. WOTS+C also consumes a live key in [`super::wots`].

use alloy_primitives::{Address, B256, Bytes, keccak256};
use commonware_codec::{Copying, DecodeExt as _, FixedSize as _};
use commonware_cryptography::Verifier as _;
use commonware_cryptography_fn_dsa::{self as cw_fndsa, FnDsa512, FnDsa1024};
use commonware_cryptography_ml_dsa::{self as cw_mldsa, MlDsa44, MlDsa65, MlDsa87};
use commonware_cryptography_slh_dsa::{self as slh, SlhDsaShake128s};

/// Domain separator for `0x7a` (`TxAaNative`) transaction signing digests.
pub const DOMAIN_AA_TX: &[u8] = b"_COMMONWARE_EVM_AA_TX_V1";

/// Domain separator for `IAccountManager` key registration / rotation Proof-of-Possession (PoP).
pub const DOMAIN_AA_POP: &[u8] = b"_COMMONWARE_EVM_AA_POP_V1";

/// Domain separator for EIP-1271 `isValidSignature` off-chain message authentication.
pub const DOMAIN_AA_SIG: &[u8] = b"_COMMONWARE_EVM_AA_SIG_V1";

/// Domain separator for counterfactual PQ-from-Block-0 address derivation.
pub const DOMAIN_PQ_ADDR: &[u8] = b"_COMMONWARE_EVM_PQ_ADDR_V1";

/// Signature namespace for stateless account keys.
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

/// Algorithm bytes in account openings and stored keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum KeyType {
    /// Post-Quantum **FN-DSA-512** (Falcon-512 draft / pre-FIPS 206; 897-byte pubkey, 666-byte sig).
    FnDsa512Draft = 0x00,
    /// Post-Quantum **FN-DSA-1024** (Falcon-1024 draft / pre-FIPS 206; 1793-byte pubkey, 1280-byte sig).
    FnDsa1024Draft = 0x01,
    /// Post-Quantum **ML-DSA-44** (NIST FIPS 204; 1312-byte pubkey, 2420-byte sig).
    MlDsa44 = 0x02,
    /// Post-Quantum **ML-DSA-65** (NIST FIPS 204; 1952-byte pubkey, 3309-byte sig).
    MlDsa65 = 0x03,
    /// Post-Quantum **ML-DSA-87** (NIST FIPS 204; 2592-byte pubkey, 4627-byte sig).
    MlDsa87 = 0x04,
    /// Stateful WOTS+C with Keccak-256 and W512.
    WotsC = 0x05,
    /// FIPS 205 SLH-DSA-SHAKE-128s.
    SlhDsaShake128s = 0x06,
}

impl KeyType {
    /// Parses a `u8` algorithm tag into a [`KeyType`].
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x00 => Some(Self::FnDsa512Draft),
            0x01 => Some(Self::FnDsa1024Draft),
            0x02 => Some(Self::MlDsa44),
            0x03 => Some(Self::MlDsa65),
            0x04 => Some(Self::MlDsa87),
            0x05 => Some(Self::WotsC),
            0x06 => Some(Self::SlhDsaShake128s),
            _ => None,
        }
    }

    /// Deterministic intrinsic verification gas charged per signature of this type.
    pub const fn verify_gas(self) -> u64 {
        match self {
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

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_codec::Encode as _;
    use commonware_cryptography::Signer as _;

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
    fn fndsa512_and_mldsa65_verify_roundtrip() {
        let digest = keccak256(b"pq-test-message");

        // FN-DSA-512
        let fn_sk = cw_fndsa::PrivateKey::<FnDsa512>::from_seed(7);
        let fn_pk = fn_sk.public_key().encode();
        let fn_sig = fn_sk.sign(AA_CRYPTO_NAMESPACE, digest.as_slice()).encode();
        let blob = encode_key_blob(KeyType::FnDsa512Draft, fn_pk.as_ref()).unwrap();
        let (kt, pk_bytes) = decode_key_blob(&blob).unwrap();
        assert_eq!(kt, KeyType::FnDsa512Draft);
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
        assert!(verify_signature(ml_kt, ml_pk_bytes, digest, ml_sig.as_ref()).is_ok());
    }

    #[test]
    fn account_key_bytes_are_contiguous() {
        let keys = [
            KeyType::FnDsa512Draft,
            KeyType::FnDsa1024Draft,
            KeyType::MlDsa44,
            KeyType::MlDsa65,
            KeyType::MlDsa87,
            KeyType::WotsC,
            KeyType::SlhDsaShake128s,
        ];
        for byte in 0..=u8::MAX {
            let key = keys.get(usize::from(byte)).copied();
            assert_eq!(KeyType::from_u8(byte), key);
            if let Some(key) = key {
                assert_eq!(key as u8, byte);
            }
        }
    }

    #[test]
    fn short_curve_keys_are_not_valid_account_keys() {
        for (byte, size) in [(1, 20), (2, 32), (3, 33), (4, 33)] {
            let key = KeyType::from_u8(byte).unwrap();
            assert!(encode_key_blob(key, &vec![1; size]).is_err());
        }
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
