//! A WOTS+C spending key signs the transaction and its successor.
//! Each registered credential advances independently.
//!
//! ```text
//!   (owner, opening ID)
//!         |
//!         +-- label   [            reserved | label ]
//!         +-- head    [ version | reserved | position | spending key ]
//!                         1 B       7 B        8 B          16 B
//!
//!   account nonce    7          8          9          10
//!   signer           slot 1     slot 2     slot 1
//!   slot 1           K3 ------> K4 ------> K4 ------> K5
//! ```
//!
//! An enrollment proof uses position zero. A separate full-access
//! quorum can rotate this slot through the account manager.

pub mod wallet;

use super::{
    AaSignerWitness, BootstrapKey, BootstrapSpec, CryptoError, KeyType,
    crypto::{encode_key_blob, key_blob_id},
    storage::put,
    verification::WitnessSource,
};
use crate::{ACCOUNT_MANAGER_ADDRESS, CwEvmTypes};
use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
use commonware_codec::{Copying, DecodeExt as _, FixedSize};
use commonware_cryptography_wots_c::{BatchItem, PublicKey, Signature, WotsCKeccakW512};
use evm2::{Evm, evm::DbResult};

const PAYMENT_NS: &[u8] = b"_COMMONWARE_EVM_WOTS_C_PAYMENT_V2";
type Profile = WotsCKeccakW512;
type Key = PublicKey<Profile>;
type Sig = Signature<Profile>;
type Head = [u8; Key::SIZE];
const OPENING_LEN: usize = 2 * Key::SIZE;
const PREFIX: usize = 8 + Key::SIZE;
/// Position, successor key and a salted W512 signature.
pub const WITNESS_LEN: usize = PREFIX + Sig::SIZE;
/// One word for the label and one for the spending key and cursor.
pub(crate) const INSTALL_GAS: u64 = 2 * 20_000;
pub(crate) const ADVANCE_GAS: u64 = 2 * 2_100 + 5_000;

const fn invalid(reason: &'static str) -> CryptoError {
    CryptoError::InvalidSignature(reason)
}

/// The fixed label and initial public key identify one spending chain.
#[derive(Clone, Copy)]
pub(crate) struct Opening {
    label: Head,
    spending: Head,
}

impl Opening {
    pub(super) fn parse(raw: &[u8]) -> Result<Self, CryptoError> {
        let raw: &[u8; OPENING_LEN] = raw
            .try_into()
            .map_err(|_| CryptoError::InvalidPublicKey("invalid WOTS+C opening length"))?;
        let (words, _) = raw.as_chunks::<16>();
        Ok(Self {
            label: words[0],
            spending: words[1],
        })
    }

    fn bytes(self) -> Bytes {
        let mut out = Vec::with_capacity(OPENING_LEN);
        out.extend_from_slice(&self.label);
        out.extend_from_slice(&self.spending);
        out.into()
    }

    pub(super) fn spec(self) -> BootstrapSpec {
        BootstrapSpec {
            salt: B256::ZERO,
            threshold: 1,
            keys: vec![BootstrapKey {
                key_type: KeyType::WotsC as u8,
                pubkey: self.bytes(),
                weight: 1,
            }],
        }
    }

    fn label_word(self) -> U256 {
        U256::from(u128::from_be_bytes(self.label))
    }
}

/// Slot containing the immutable label of a spending chain.
pub fn slot_label(owner: Address, id: B256) -> U256 {
    storage_key(owner, id, 1)
}

/// Slot containing the current signing cursor and spending public key.
pub fn slot_head(owner: Address, id: B256) -> U256 {
    storage_key(owner, id, 0)
}

fn storage_key(owner: Address, id: B256, index: u8) -> U256 {
    let mut data = [0; 60];
    data[..7].copy_from_slice(b"aa:wots");
    data[7..27].copy_from_slice(owner.as_slice());
    data[27..59].copy_from_slice(id.as_slice());
    data[59] = index;
    U256::from_be_bytes(keccak256(data).0)
}

fn get(evm: &mut Evm<'_, CwEvmTypes>, slot: U256) -> DbResult<U256> {
    Ok(evm
        .state_mut()
        .storage_slot(&ACCOUNT_MANAGER_ADDRESS, slot)?
        .current())
}

// The version byte distinguishes an installed key from an absent slot.
fn head_word(cursor: u64, key: Head) -> U256 {
    let mut out = [0; 32];
    out[0] = 1;
    out[8..16].copy_from_slice(&cursor.to_be_bytes());
    out[16..].copy_from_slice(&key);
    U256::from_be_bytes(out)
}

/// Reads the signing position from an installed spending key.
pub fn cursor(word: U256) -> Option<u64> {
    let data = word.to_be_bytes::<32>();
    (data[0] == 1).then(|| u64::from_be_bytes(data[8..16].try_into().expect("cursor width")))
}

fn next_position(position: u64) -> Result<u64, CryptoError> {
    position
        .checked_add(1)
        .ok_or_else(|| invalid("exhausted WOTS+C spending key"))
}

fn payment_message(digest: B256, prefix: &[u8]) -> [u8; 32 + PREFIX] {
    let mut out = [0; 32 + PREFIX];
    out[..32].copy_from_slice(digest.as_slice());
    out[32..].copy_from_slice(prefix);
    out
}

/// A successor spending key, subject to the block signature checks.
#[derive(Clone, Copy, Debug)]
pub struct Advance {
    word: U256,
}

impl Advance {
    pub(super) fn commit(self, evm: &mut Evm<'_, CwEvmTypes>, slot: U256) -> DbResult<()> {
        put(evm, slot, self.word)
    }
}

/// Public signing state at one position in the spending chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SigningState {
    /// Stable ID of the original opening.
    pub id: B256,
    /// Immutable label of this spending chain.
    pub label: U256,
    /// The position and public key that authorize the next payment.
    pub word: U256,
}

impl SigningState {
    /// Read the first key from an opening. The bootstrap handler authenticates
    /// the opening against the sender and verifies the first signature.
    pub fn initial(public: &[u8]) -> Result<Self, CryptoError> {
        let opening = Opening::parse(public)?;
        Ok(Self {
            id: key_blob_id(&encode_key_blob(KeyType::WotsC, public)?),
            label: opening.label_word(),
            word: head_word(0, opening.spending),
        })
    }

    /// Project an authenticated payment prefix into a discarded admission overlay.
    /// Only a native opening can create an owner set. Existing permissions remain
    /// those of the selected parent.
    pub fn project(
        self,
        evm: &mut Evm<'_, CwEvmTypes>,
        owner: Address,
        opens_account: bool,
    ) -> DbResult<()> {
        if opens_account {
            super::tx::activate(evm, owner, 1, 1, &[(KeyType::WotsC, self.id, 1)])?;
            put(evm, slot_label(owner, self.id), self.label)?;
        }
        put(evm, slot_head(owner, self.id), self.word)
    }
}

/// All inputs to a single payment verification, captured from one execution.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Payment {
    key: Key,
    label: Head,
    counter: u64,
    message: [u8; 32 + PREFIX],
    signature: Sig,
}

impl Payment {
    /// Checks one signature immediately.
    pub fn verify(&self) -> Result<(), CryptoError> {
        self.key
            .verify(
                self.label,
                self.counter,
                PAYMENT_NS,
                &self.message,
                &self.signature,
            )
            .then_some(())
            .ok_or(CryptoError::VerificationFailed)
    }

    pub(super) const fn item(&self) -> BatchItem<'_, Profile> {
        BatchItem {
            public_key: &self.key,
            label: self.label,
            counter: self.counter,
            namespace: PAYMENT_NS,
            message: &self.message,
            signature: &self.signature,
        }
    }
}

/// Parsed payment witness. No key is accepted until the current head verifies it.
pub struct Witness<'a> {
    cursor: u64,
    raw: &'a [u8; WITNESS_LEN],
}

impl<'a> Witness<'a> {
    /// Decodes exactly one W512 witness and rejects terminal positions.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, CryptoError> {
        let raw: &[u8; WITNESS_LEN] = bytes
            .try_into()
            .map_err(|_| invalid("invalid WOTS+C witness length"))?;
        let cursor = u64::from_be_bytes(raw[..8].try_into().expect("cursor width"));
        next_position(cursor)?;
        Ok(Self { cursor, raw })
    }

    /// Position of the one-time key that signed this witness.
    pub const fn cursor(&self) -> u64 {
        self.cursor
    }

    /// The proposed next spending key word. It only becomes authoritative after
    /// this witness verifies against the preceding head.
    pub fn successor(&self) -> U256 {
        self.advance().word
    }

    /// Binds the signature to the exact key, position, successor and transaction.
    pub fn payment(
        &self,
        digest: B256,
        label: U256,
        current: U256,
    ) -> Result<Payment, CryptoError> {
        if cursor(current) != Some(self.cursor) {
            return Err(invalid("stale WOTS+C payment"));
        }
        Ok(Payment {
            key: Key::decode(Copying(&current.to_be_bytes::<32>()[16..]))
                .map_err(|_| CryptoError::InvalidPublicKey("invalid WOTS+C key"))?,
            label: label.to_be_bytes::<32>()[16..]
                .try_into()
                .expect("label width"),
            counter: self.cursor,
            message: payment_message(digest, &self.raw[..PREFIX]),
            signature: Sig::decode(Copying(&self.raw[PREFIX..]))
                .map_err(|_| invalid("invalid WOTS+C signature"))?,
        })
    }

    fn advance(&self) -> Advance {
        let next = self.raw[8..PREFIX].try_into().expect("successor width");
        Advance {
            word: head_word(self.cursor + 1, next),
        }
    }

    /// Checks the signed successor against the current signing state.
    pub fn verify(&self, digest: B256, label: U256, current: U256) -> Result<Advance, CryptoError> {
        self.payment(digest, label, current)?.verify()?;
        Ok(self.advance())
    }
}

pub(super) fn verify_live(
    evm: &mut Evm<'_, CwEvmTypes>,
    owner: Address,
    id: B256,
    digest: B256,
    witness: &AaSignerWitness,
    source: &mut WitnessSource,
) -> DbResult<Result<(U256, Advance), CryptoError>> {
    // The signing step and public key come from this execution's state.
    let proof = match Witness::parse(&witness.signature) {
        Ok(proof) => proof,
        Err(error) => return Ok(Err(error)),
    };
    let label = get(evm, slot_label(owner, id))?;
    let slot = slot_head(owner, id);
    let current = get(evm, slot)?;

    Ok(proof.payment(digest, label, current).and_then(|payment| {
        source.check(payment.into())?;
        Ok((slot, proof.advance()))
    }))
}

#[cfg(test)]
std::thread_local! {
    pub(super) static OPENING_CHECKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// A proof of possession consumes a real first payment key, just like a bootstrap witness.
pub(super) fn verify_initial(
    kt: KeyType,
    public: &Bytes,
    digest: B256,
    signature: &Bytes,
    source: &mut WitnessSource,
) -> Result<Option<Advance>, CryptoError> {
    if kt != KeyType::WotsC {
        source.stateless(kt, public.clone(), digest, signature)?;
        return Ok(None);
    }
    let keys = Opening::parse(public)?;
    let w = Witness::parse(signature)?;
    let payment = w.payment(digest, keys.label_word(), head_word(0, keys.spending))?;
    #[cfg(test)]
    if matches!(source, WitnessSource::Local) {
        OPENING_CHECKS.set(OPENING_CHECKS.get() + 1);
    }
    source.check(payment.into())?;
    Ok(Some(w.advance()))
}

/// Retain the retired state after revocation so an old proof cannot reopen the credential.
pub(super) fn enroll(
    evm: &mut Evm<'_, CwEvmTypes>,
    owner: Address,
    id: B256,
    keys: Opening,
    first: Option<Advance>,
) -> DbResult<bool> {
    if !get(evm, slot_head(owner, id))?.is_zero() {
        return Ok(false);
    }
    let word = first.map_or_else(|| head_word(0, keys.spending), |advance| advance.word);
    put(evm, slot_label(owner, id), keys.label_word())?;
    put(evm, slot_head(owner, id), word)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aa::verification::{Check, Verified};
    use commonware_cryptography_wots_c::PreparedKey;

    fn payment(seed: u8) -> Payment {
        let label = [seed; 16];
        let counter = 3;
        let message = [seed; 32 + PREFIX];
        let signer = PreparedKey::<Profile>::generate(&[seed; 32], label, counter);
        Payment {
            key: signer.public_key(),
            label,
            counter,
            message,
            signature: signer.sign(PAYMENT_NS, &message),
        }
    }

    #[test]
    fn reuse_requires_the_exact_live_payment() {
        let first = payment(1);
        let second = payment(2);
        let mut forged = first.clone();
        forged.signature = second.signature.clone();

        // Only the valid witnesses receive evidence, in their original order.
        let checks = Check::authenticate(vec![
            first.clone().into(),
            forged.clone().into(),
            second.clone().into(),
        ]);
        assert!(checks[1].is_none());
        let verified: Vec<_> = checks.into_iter().flatten().collect();
        assert!(Verified::covers(
            &verified,
            &[first.clone().into(), second.clone().into()]
        ));
        assert!(!Verified::covers(
            &verified,
            &[second.clone().into(), first.clone().into()]
        ));
        assert!(!Verified::covers(&verified, &[first.clone().into()]));

        // A different parent can change the live key without changing the envelope.
        let proof = &verified[..1];
        for other in [
            Payment {
                key: second.key,
                ..first.clone()
            },
            Payment {
                label: second.label,
                ..first.clone()
            },
            Payment {
                counter: 4,
                ..first.clone()
            },
            Payment {
                message: second.message,
                ..first.clone()
            },
            forged,
        ] {
            assert!(!Verified::covers(proof, &[other.into()]));
        }
    }
}
