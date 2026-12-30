//! One WOTS+C credential occupies one signer slot. Its original opening
//! determines a stable key ID. A reset changes the live keys under that ID.
//!
//! The account manager indexes nine 32-byte words by owner and key ID.
//! A lane's head is the public key that must verify its next payment.
//!
//! ```text
//!   (owner, key ID)
//!         |
//!         +-- header   [ label (16 B) | maintenance public key (16 B) ]
//!         |
//!         +-- lane 0   [ version | reserved | generation | step | head ]
//!         |               1 B        7 B         4 B        4 B   16 B
//!         ...
//!         +-- lane 7   [ version | reserved | generation | step | head ]
//! ```
//!
//! For an enrolled credential, a payment reads the header and one lane,
//! then replaces that lane's nonce and head. The step and lane select
//! the signing position within a generation.
//!
//! ```text
//!                  step 0     step 1     step 2
//!   lane 0            0 -------> 8 ------> 16
//!   lane 1            1 -------> 9 ------> 17
//!     ...
//!   lane 7            7 ------> 15 ------> 23
//!   maintenance    u64::MAX
//! ```
//!
//! The maintenance key signs a replacement opening. A reset installs
//! all nine fresh keys at once. It transfers no funds and the relayer
//! pays for the call.

mod batch;
pub mod wallet;

use super::{
    AaSignerWitness, BootstrapKey, BootstrapSpec, CryptoError, KeyType,
    crypto::{encode_key_blob, key_blob_id},
    probe,
    tx::WitnessSource,
};
use crate::{ACCOUNT_MANAGER_ADDRESS, CwEvmTypes};
use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
pub use batch::{Batch, Payment, verify_while};
use commonware_codec::{Copying, DecodeExt as _, FixedSize};
use commonware_cryptography_wots_c::{PublicKey, Signature, WotsCBlake3W512};
use evm2::{Evm, evm::DbResult};

/// Number of independently spendable chains in one credential.
pub const LANES: usize = 8;
const MAINTENANCE: u64 = u64::MAX;
const PAYMENT_NS: &[u8] = b"_COMMONWARE_EVM_WOTS_C_PAYMENT_V1";
const RESET_NS: &[u8] = b"_COMMONWARE_EVM_WOTS_C_RESET_V1";
type Profile = WotsCBlake3W512;
type Key = PublicKey<Profile>;
type Sig = Signature<Profile>;
type Head = [u8; Key::SIZE];
const OPENING_LEN: usize = (LANES + 2) * Key::SIZE;
const PREFIX: usize = 1 + 8 + Key::SIZE;
/// One lane, its generation and step, the successor and a salted W512 signature.
pub const WITNESS_LEN: usize = PREFIX + Sig::SIZE;
/// One account-manager word for the label and maintenance key, plus one per lane.
pub(crate) const INSTALL_GAS: u64 = (LANES as u64 + 1) * 20_000;
pub(crate) const ADVANCE_GAS: u64 = 2 * 2_100 + 5_000;

const fn invalid(reason: &'static str) -> CryptoError {
    CryptoError::InvalidSignature(reason)
}

/// Public material for one generation, in canonical payment-lane order.
#[derive(Clone, Copy)]
pub(crate) struct Opening {
    label: Head,
    maintenance: Head,
    heads: [Head; LANES],
}

impl Opening {
    pub(super) fn parse(raw: &[u8]) -> Result<Self, CryptoError> {
        let raw: &[u8; OPENING_LEN] = raw
            .try_into()
            .map_err(|_| CryptoError::InvalidPublicKey("invalid WOTS+C opening length"))?;
        let (words, _) = raw.as_chunks::<16>();
        Ok(Self {
            label: words[0],
            maintenance: words[1],
            heads: std::array::from_fn(|i| words[i + 2]),
        })
    }

    fn bytes(self) -> Bytes {
        let mut out = Vec::with_capacity(OPENING_LEN);
        out.extend_from_slice(&self.label);
        out.extend_from_slice(&self.maintenance);
        for head in self.heads {
            out.extend_from_slice(&head);
        }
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

    fn header(self) -> U256 {
        let mut bytes = [0; 32];
        bytes[..16].copy_from_slice(&self.label);
        bytes[16..].copy_from_slice(&self.maintenance);
        U256::from_be_bytes(bytes)
    }

    fn install(
        self,
        evm: &mut Evm<'_, CwEvmTypes>,
        owner: Address,
        id: B256,
        generation: u32,
        first: Option<Advance>,
    ) -> DbResult<()> {
        put(evm, slot_header(owner, id), self.header())?;
        for (i, head) in self.heads.into_iter().enumerate() {
            let lane = i as u8;
            let word = match first {
                Some(a) if a.lane == lane => a.word,
                _ => lane_word(u64::from(generation) << 32, head),
            };
            put(evm, slot_lane(owner, id, lane), word)?;
        }
        Ok(())
    }
}

/// Slot containing the current label and maintenance public key.
pub fn slot_header(owner: Address, id: B256) -> U256 {
    storage_key(owner, id, u8::MAX)
}

/// Slot containing one lane's current nonce and public key. Lanes start at zero.
pub fn slot_lane(owner: Address, id: B256, lane: u8) -> U256 {
    storage_key(owner, id, lane)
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

fn put(evm: &mut Evm<'_, CwEvmTypes>, slot: U256, word: U256) -> DbResult<()> {
    evm.state_mut()
        .storage_slot(&ACCOUNT_MANAGER_ADDRESS, slot)?
        .set(word);
    Ok(())
}

// The version byte distinguishes an installed lane from an absent slot.
fn lane_word(nonce: u64, key: Head) -> U256 {
    let mut out = [0; 32];
    out[0] = 1;
    out[8..16].copy_from_slice(&nonce.to_be_bytes());
    out[16..].copy_from_slice(&key);
    U256::from_be_bytes(out)
}

/// Reads the combined generation and step of a live payment lane.
pub fn lane_nonce(word: U256) -> Option<u64> {
    let data = word.to_be_bytes::<32>();
    (data[0] == 1).then(|| u64::from_be_bytes(data[8..16].try_into().expect("nonce width")))
}

fn position(nonce: u64, lane: u8) -> Result<u64, CryptoError> {
    let step = nonce as u32;
    if usize::from(lane) >= LANES || step == u32::MAX {
        return Err(invalid("invalid or exhausted WOTS+C lane"));
    }
    Ok(u64::from(step) * LANES as u64 + u64::from(lane))
}

fn payment_message(digest: B256, prefix: &[u8]) -> [u8; 32 + PREFIX] {
    let mut out = [0; 32 + PREFIX];
    out[..32].copy_from_slice(digest.as_slice());
    out[32..].copy_from_slice(prefix);
    out
}

/// A successor for one payment lane, subject to the block signature checks.
#[derive(Clone, Copy, Debug)]
pub struct Advance {
    lane: u8,
    word: U256,
}

impl Advance {
    pub(super) fn commit(
        self,
        evm: &mut Evm<'_, CwEvmTypes>,
        owner: Address,
        id: B256,
    ) -> DbResult<()> {
        put(evm, slot_lane(owner, id, self.lane), self.word)
    }
}

/// Parsed payment witness. No key is accepted until the current head verifies it.
pub struct Witness<'a> {
    lane: u8,
    nonce: u64,
    raw: &'a [u8; WITNESS_LEN],
}

impl<'a> Witness<'a> {
    /// Decodes exactly one W512 witness and rejects terminal positions.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, CryptoError> {
        let raw: &[u8; WITNESS_LEN] = bytes
            .try_into()
            .map_err(|_| invalid("invalid WOTS+C witness length"))?;
        let lane = raw[0];
        let nonce = u64::from_be_bytes(raw[1..9].try_into().expect("nonce width"));
        position(nonce, lane)?;
        Ok(Self { lane, nonce, raw })
    }

    /// Zero-based payment lane.
    pub const fn lane(&self) -> u8 {
        self.lane
    }

    /// Generation in the high 32 bits and step in the low 32 bits.
    pub const fn nonce(&self) -> u64 {
        self.nonce
    }

    /// Binds the signature to the exact key, position, successor and transaction.
    pub fn payment(
        &self,
        digest: B256,
        header: U256,
        current: U256,
    ) -> Result<Payment, CryptoError> {
        if lane_nonce(current) != Some(self.nonce) {
            return Err(invalid("stale WOTS+C payment"));
        }
        Ok(Payment {
            key: Key::decode(Copying(&current.to_be_bytes::<32>()[16..]))
                .map_err(|_| CryptoError::InvalidPublicKey("invalid WOTS+C key"))?,
            label: header.to_be_bytes::<32>()[..16]
                .try_into()
                .expect("label width"),
            counter: position(self.nonce, self.lane)?,
            message: payment_message(digest, &self.raw[..PREFIX]),
            signature: Sig::decode(Copying(&self.raw[PREFIX..]))
                .map_err(|_| invalid("invalid WOTS+C signature"))?,
        })
    }

    fn advance(&self) -> Advance {
        let next = self.raw[9..PREFIX].try_into().expect("successor width");
        Advance {
            lane: self.lane,
            word: lane_word(self.nonce + 1, next),
        }
    }

    /// Checks the signed successor against the live words for this key and lane.
    pub fn verify(
        &self,
        digest: B256,
        header: U256,
        current: U256,
    ) -> Result<Advance, CryptoError> {
        self.payment(digest, header, current)?.verify()?;
        Ok(self.advance())
    }
}

pub(super) fn verify_live(
    evm: &mut Evm<'_, CwEvmTypes>,
    owner: Address,
    id: B256,
    digest: B256,
    witness: &AaSignerWitness,
    source: WitnessSource,
) -> DbResult<Result<Advance, CryptoError>> {
    // The lane position and public key come from this execution's state.
    let proof = match Witness::parse(&witness.signature) {
        Ok(proof) => proof,
        Err(error) => return Ok(Err(error)),
    };
    let header = get(evm, slot_header(owner, id))?;
    let current = get(evm, slot_lane(owner, id, proof.lane))?;

    // The current generation, lane and next position still come from local state.
    if source == WitnessSource::Relayer {
        return Ok(proof
            .payment(digest, header, current)
            .map(|_| proof.advance()));
    }

    // The batch owns its verdicts until the complete group has been checked.
    if let Some(checks) = evm.ext_mut().payments.as_mut() {
        return Ok(proof.payment(digest, header, current).map(|check| {
            checks.push(check);
            proof.advance()
        }));
    }
    Ok(probe::verify(
        evm.ext_mut().probe.as_mut(),
        digest,
        witness,
        || probe::Key::Payment(id, header, current),
        || proof.verify(digest, header, current).map(Some),
    )
    .map(|advance| advance.expect("a verified payment advances its lane")))
}

fn verify(
    pk: &[u8],
    label: Head,
    pos: u64,
    ns: &[u8],
    msg: &[u8],
    raw: &[u8],
) -> Result<(), CryptoError> {
    let key = Key::decode(Copying(pk))
        .map_err(|_| CryptoError::InvalidPublicKey("invalid WOTS+C key"))?;
    let signature = Sig::decode(Copying(raw)).map_err(|_| invalid("invalid WOTS+C signature"))?;
    key.verify(label, pos, ns, msg, &signature)
        .then_some(())
        .ok_or(CryptoError::VerificationFailed)
}

#[cfg(test)]
std::thread_local! {
    pub(super) static OPENING_CHECKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// A proof of possession consumes a real first payment key, just like a bootstrap witness.
pub(super) fn verify_initial(
    kt: KeyType,
    public: &[u8],
    digest: B256,
    signature: &[u8],
    source: WitnessSource,
) -> Result<Option<Advance>, CryptoError> {
    if kt != KeyType::WotsC {
        source.check(kt, public, digest, signature)?;
        return Ok(None);
    }
    let keys = Opening::parse(public)?;
    let w = Witness::parse(signature)?;
    let payment = w.payment(
        digest,
        keys.header(),
        lane_word(0, keys.heads[usize::from(w.lane)]),
    )?;
    if source == WitnessSource::Local {
        #[cfg(test)]
        OPENING_CHECKS.set(OPENING_CHECKS.get() + 1);
        payment.verify()?;
    }
    Ok(Some(w.advance()))
}

/// Retain the retired state after revocation so an old registration proof cannot reopen a lane.
pub(super) fn enroll(
    evm: &mut Evm<'_, CwEvmTypes>,
    owner: Address,
    id: B256,
    keys: Opening,
    first: Option<Advance>,
) -> DbResult<bool> {
    if !get(evm, slot_lane(owner, id, 0))?.is_zero() {
        return Ok(false);
    }
    keys.install(evm, owner, id, 0, first)?;
    Ok(true)
}

fn reset_message(chain: u64, owner: Address, id: B256, generation: u32, next: Opening) -> Vec<u8> {
    let mut msg = Vec::with_capacity(64 + OPENING_LEN);
    msg.extend_from_slice(&chain.to_be_bytes());
    msg.extend_from_slice(owner.as_slice());
    msg.extend_from_slice(id.as_slice());
    msg.extend_from_slice(&generation.to_be_bytes());
    msg.extend_from_slice(&next.bytes());
    msg
}

pub(super) fn reset(
    evm: &mut Evm<'_, CwEvmTypes>,
    owner: Address,
    id: B256,
    initial: Option<Opening>,
    next: Opening,
    signature: &[u8],
) -> DbResult<bool> {
    let (generation, header) = if let Some(opening) = initial {
        (0, opening.header())
    } else {
        let Some(cursor) = lane_nonce(get(evm, slot_lane(owner, id, 0))?) else {
            return Ok(false);
        };
        ((cursor >> 32) as u32, get(evm, slot_header(owner, id))?)
    };
    let Some(successor) = generation.checked_add(1) else {
        return Ok(false);
    };
    let header = header.to_be_bytes::<32>();
    let label = header[..16].try_into().expect("label width");
    let msg = reset_message(evm.version().chain_id, owner, id, generation, next);
    if next.label == label
        || verify(&header[16..], label, MAINTENANCE, RESET_NS, &msg, signature).is_err()
    {
        return Ok(false);
    }
    next.install(evm, owner, id, successor, None)?;
    Ok(true)
}
