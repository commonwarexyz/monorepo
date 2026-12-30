//! Native account abstraction.
//!
//! Existing accounts can enroll keys and later disable classical signatures.
//! A new account derived from a [`BootstrapSpec`] starts with them disabled.

pub mod crypto;
pub mod eip7702;
pub mod precompile;
pub mod probe;
pub mod storage;
pub mod tx;
pub mod wots;

pub use crypto::{
    AA_CRYPTO_NAMESPACE, CryptoError, DOMAIN_AA_POP, DOMAIN_AA_SIG, DOMAIN_AA_TX, DOMAIN_PQ_ADDR,
    KEY_BLOB_DEPOSIT_GAS_PER_BYTE, KEY_BLOB_LOAD_GAS, KEY_BLOB_PREFIX, KeyType, decode_key_blob,
    eip1271_digest, encode_key_blob, key_blob_id, pop_digest, verify_signature,
};
pub use precompile::{
    ECRECOVER_ADDRESS, EIP1271_INVALID, EIP1271_MAGIC, FNDSA512_VERIFY_ADDRESS, IAccountManager,
    MLDSA65_VERIFY_ADDRESS, aa_precompiles, extract_tx_key_blob_hashes,
};
pub use storage::{
    AccountMeta, KeySlotMeta, MAX_FUNCTION_CALL_SELECTORS, is_account_frozen, pack_selectors,
    selector_allowed, slot_account_meta, slot_active_key_id, slot_key_blob_registered,
    slot_key_escrow, slot_key_id, slot_key_meta, slot_key_selectors, slot_key_target,
    slot_nonce_2d,
};
pub use tx::{AaAuthMode, AaError, AaSignerWitness, BootstrapKey, BootstrapSpec, TxAaNative};
