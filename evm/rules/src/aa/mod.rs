//! Native account abstraction.
//!
//! An account has no signing authority until its [`BootstrapSpec`] is verified.

pub mod crypto;
mod extension;
pub mod precompile;
pub mod storage;
pub mod tx;
pub mod verification;
pub mod wots;

pub use crypto::{
    AA_CRYPTO_NAMESPACE, CryptoError, DOMAIN_AA_POP, DOMAIN_AA_SIG, DOMAIN_AA_TX, DOMAIN_PQ_ADDR,
    KEY_BLOB_DEPOSIT_GAS_PER_BYTE, KEY_BLOB_LOAD_GAS, KEY_BLOB_PREFIX, KeyType, decode_key_blob,
    eip1271_digest, encode_key_blob, key_blob_id, pop_digest, verify_signature,
};
pub use extension::NATIVE_AA;
pub use precompile::{
    EIP1271_INVALID, EIP1271_MAGIC, FNDSA512_VERIFY_ADDRESS, IAccountManager,
    MLDSA65_VERIFY_ADDRESS, aa_precompiles,
};
pub use storage::{
    AccountMeta, KeySlotMeta, MAX_FUNCTION_CALL_SELECTORS, pack_selectors, selector_allowed,
    slot_account_meta, slot_active_key_id, slot_key_blob_registered, slot_key_escrow, slot_key_id,
    slot_key_meta, slot_key_selectors, slot_key_target, slot_nonce_2d,
};
pub use tx::{AaAuthMode, AaError, AaSignerWitness, BootstrapKey, BootstrapSpec, TxAaNative};
