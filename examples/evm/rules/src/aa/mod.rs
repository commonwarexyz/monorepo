//! Native Account Abstraction & Post-Quantum EOA migration rules.
//!
//! Enables a zero-friction 3-phase migration path with Day-1 classical EOA/Foundry compatibility:
//! 1. **Pre-Q Onboarding**: Existing Ethereum EOAs sign standard `0x00`/`0x01`/`0x02`/`0x04` txs.
//! 2. **Hybrid PQ Multisig**: Register FN-DSA-512 or ML-DSA-65 `FullAccess` keys (and optional
//!    scoped `FunctionCall` session keys) via `IAccountManager (0x201)`.
//! 3. **PQ-Only Freeze**: Call `freezeClassical()` signed by PQ key(s) — permanently disabling
//!    classical secp256k1 txs, EIP-7702 delegations (clearing any active delegation), and
//!    `ECRECOVER (0x01)` for that address.
//! 4. **PQ-from-Block-0**: New users derive counterfactual PQ addresses from [`BootstrapSpec`]
//!    and activate atomically on their first `0x7a` transaction with `legacy_ecdsa_disabled = true`.

pub mod crypto;
pub mod eip7702;
pub mod precompile;
pub mod storage;
pub mod tx;

pub use crypto::{
    AA_CRYPTO_NAMESPACE, CryptoError, DOMAIN_AA_POP, DOMAIN_AA_SIG, DOMAIN_AA_TX, DOMAIN_PQ_ADDR,
    KEY_BLOB_DEPOSIT_GAS_PER_BYTE, KEY_BLOB_LOAD_GAS, KEY_BLOB_PREFIX, KeyType, UpdatedKeyState,
    decode_key_blob, eip1271_digest, encode_key_blob, key_blob_id, pop_digest, verify_signature,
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
