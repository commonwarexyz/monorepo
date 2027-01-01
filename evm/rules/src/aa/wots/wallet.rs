//! Signing for a single writer with durable per-key reservations.
//!
//! A transaction can leave the device without reaching the chain. Before
//! signing, bind each position to one message across every wallet copy.
//! The signature at position 7 commits to K8, the public key for
//! position 8. The caller must reserve position 7 before that signature
//! can leave the wallet.
//!
//! ```text
//!   caller             Wallet                   journal
//!      |                  |                        |
//!      |-- payment ------>|                        |
//!      |                  |-- reserve position 7 ->|
//!      |                  |   message binds K8    |
//!      |                  |                        +-- persist and flush
//!      |                  |<-- true ---------------+
//!      |                  +-- sign at position 7   |
//!      |<-- signed tx ----|                        |
//! ```
//!
//! Retry only the same message. If the journal is missing or stale,
//! stop signing. Other owners that meet the threshold can rotate the
//! slot. The seed alone cannot tell which messages have left the device.

use super::{
    CryptoError, Head, KeyType, Opening, PAYMENT_NS, Profile, WITNESS_LEN, invalid, next_position,
    payment_message,
};
use crate::{
    AaAuthMode, AaSignerWitness, TxAaNative, TxAuthRole,
    aa::{encode_key_blob, key_blob_id, pop_digest},
};
use alloy_primitives::{Address, B256, Bytes, TxKind, keccak256};
use commonware_cryptography::{Hasher as _, Secret};
use commonware_cryptography_keccak::Keccak256;
use commonware_cryptography_wots_c::PreparedKey;

type Key = PreparedKey<Profile>;

/// The key ID and position identify a one-time key. A journal must bind
/// them to a single message across restarts and all copies of a wallet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reservation {
    /// ID of the original public opening.
    pub key_id: B256,
    /// Position in the spending chain.
    pub position: u64,
    /// Commits to the transaction or proof of possession and its successor.
    pub message: B256,
}

/// A seed bound to one chain and one native or registered credential.
pub struct Wallet {
    root: Secret<[u8; 32]>,
    chain: u64,
    account: Address,
    id: B256,
    initial: Opening,
    native: bool,
}

fn public(seed: &[u8; 32], label: Head, counter: u64) -> Head {
    Key::public_key_only(seed, label, counter)
        .as_ref()
        .try_into()
        .expect("W512 key width")
}

impl Wallet {
    /// Derives a prefundable one-key native account.
    pub fn native(seed: &Secret<[u8; 32]>, chain: u64) -> Self {
        Self::derive(seed, chain, None)
    }

    /// Derives a credential for an existing account. Use a fresh index per enrollment.
    pub fn registered(seed: &Secret<[u8; 32]>, chain: u64, account: Address, index: u64) -> Self {
        Self::derive(seed, chain, Some((account, index)))
    }

    fn derive(seed: &Secret<[u8; 32]>, chain: u64, target: Option<(Address, u64)>) -> Self {
        let (address, index) = target.unwrap_or_default();
        let root = seed.expose(|k| {
            Secret::new(
                Keccak256::hash(&[
                    b"_COMMONWARE_EVM_WOTS_C_WALLET_V3",
                    k,
                    &chain.to_be_bytes(),
                    &[u8::from(target.is_some())],
                    address.as_slice(),
                    &index.to_be_bytes(),
                ])
                .0,
            )
        });
        let initial = root.expose(|k| {
            let hash = Keccak256::hash(&[b"_COMMONWARE_EVM_WOTS_C_LABEL", k]);
            let label = *hash.first_chunk().expect("digest contains label");
            Opening {
                label,
                spending: public(k, label, 0),
            }
        });
        let account =
            target.map_or_else(|| initial.spec().compute_address(), |(address, _)| address);
        let id =
            key_blob_id(&encode_key_blob(KeyType::WotsC, &initial.bytes()).expect("fixed opening"));
        Self {
            root,
            chain,
            account,
            id,
            initial,
            native: target.is_none(),
        }
    }

    /// Stable EVM address of the owner.
    pub const fn address(&self) -> Address {
        self.account
    }

    /// The opening ID stays fixed as the spending key advances.
    pub const fn key_id(&self) -> B256 {
        self.id
    }

    /// Public key bytes for registration or a bootstrap specification.
    pub fn public_key(&self) -> Bytes {
        self.initial.bytes()
    }

    /// Public input for a stateless relay checking a registered payment.
    /// Use the signing position of this witness, which can differ from the account nonce.
    pub fn public_key_at(&self, position: u64) -> Bytes {
        let label = self.initial.label;
        let spending = self.root.expose(|key| public(key, label, position));
        Opening { label, spending }.bytes()
    }

    /// Sign a full-access call using the account nonce in `tx`.
    /// The signing cursor belongs to this key and may differ from that nonce.
    pub fn payment(
        &self,
        mut tx: TxAaNative,
        slot: u16,
        cursor: u64,
        reserve: impl FnOnce(Reservation) -> bool,
    ) -> Result<TxAaNative, CryptoError> {
        if !matches!(tx.to, TxKind::Call(_)) || (self.native && slot != 1) {
            return Err(invalid("invalid WOTS+C payment slot or destination"));
        }

        // Only the first native call includes the opening.
        tx.chain_id = self.chain;
        tx.sender = self.account;
        tx.nonce_key = 0;
        if self.native && tx.nonce == 0 {
            if cursor != 0 {
                return Err(invalid("a native opening must use the first key"));
            }
            tx.auth_mode = AaAuthMode::BootstrapPq as u8;
            tx.bootstrap_spec = self.initial.spec().to_rlp_bytes();
        } else {
            tx.auth_mode = AaAuthMode::Registered as u8;
            tx.bootstrap_spec = Bytes::new();
        }
        tx.signers = vec![AaSignerWitness {
            key_slot: slot,
            signature: Bytes::new(),
        }];
        tx.validate_signer_slots().map_err(invalid)?;
        tx.signers[0].signature = self.sign(tx.signing_digest(), cursor, reserve)?;
        Ok(tx)
    }

    /// Signs a threshold or session transaction after all witness slots have been selected.
    pub fn cosign(
        &self,
        tx: &TxAaNative,
        cursor: u64,
        reserve: impl FnOnce(Reservation) -> bool,
    ) -> Result<Bytes, CryptoError> {
        if tx.sender != self.account
            || tx.chain_id != self.chain
            || tx.auth_mode != AaAuthMode::Registered as u8
        {
            return Err(invalid("wrong registered transaction"));
        }
        tx.validate_signer_slots().map_err(invalid)?;
        self.sign(tx.signing_digest(), cursor, reserve)
    }

    /// Registration consumes position zero.
    pub fn proof(
        &self,
        role: TxAuthRole,
        weight: u16,
        reserve: impl FnOnce(Reservation) -> bool,
    ) -> Result<Bytes, CryptoError> {
        if self.native {
            return Err(invalid("native wallet uses a bootstrap opening"));
        }
        self.sign(
            pop_digest(self.chain, self.account, self.id, role as u8, weight),
            0,
            reserve,
        )
    }

    fn sign(
        &self,
        digest: B256,
        cursor: u64,
        reserve: impl FnOnce(Reservation) -> bool,
    ) -> Result<Bytes, CryptoError> {
        let next = next_position(cursor)?;
        let label = self.initial.label;

        // Commit the exact successor before asking the journal for exclusive use.
        let mut out = Vec::with_capacity(WITNESS_LEN);
        out.extend_from_slice(&cursor.to_be_bytes());
        out.extend_from_slice(&self.root.expose(|k| public(k, label, next)));
        let msg = payment_message(digest, &out);
        if !reserve(Reservation {
            key_id: self.id,
            position: cursor,
            message: keccak256(msg),
        }) {
            return Err(invalid("WOTS+C position unavailable"));
        }

        let signature = self
            .root
            .expose(|k| Key::sign_stateless(k, label, cursor, PAYMENT_NS, &msg));
        out.extend_from_slice(signature.as_ref());
        Ok(out.into())
    }
}
