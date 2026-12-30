//! A WOTS+C credential has one spending key and one recovery key.
//! Each payment signs the next spending key. A reset replaces both
//! keys without depending on how many payments landed.
//!
//! ```text
//!   (owner, original key ID)
//!         |
//!         +-- header  [ label (16 B) | recovery public key (16 B) ]
//!         +-- head    [ version | reserved | generation | step | spending key ]
//!                         1 B       7 B         4 B        4 B      16 B
//!
//!   generation 0    K0 --> K1 --> K2 --> ...
//!                   M0 -----------------------+ reset
//!   generation 1                              K0' --> K1' --> ...
//!                                             M1
//! ```
//!
//! The account nonce orders transactions. The signing step counts uses
//! of this credential, including its proof of possession. A relayer pays
//! for recovery, which cannot move funds.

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

const MAINTENANCE: u64 = u64::MAX;
const PAYMENT_NS: &[u8] = b"_COMMONWARE_EVM_WOTS_C_PAYMENT_V2";
const RESET_NS: &[u8] = b"_COMMONWARE_EVM_WOTS_C_RESET_V2";
type Profile = WotsCBlake3W512;
type Key = PublicKey<Profile>;
type Sig = Signature<Profile>;
type Head = [u8; Key::SIZE];
const OPENING_LEN: usize = 3 * Key::SIZE;
const PREFIX: usize = 8 + Key::SIZE;
/// Generation, step, successor key and a salted W512 signature.
pub const WITNESS_LEN: usize = PREFIX + Sig::SIZE;
/// One word for the header and one for the spending key and cursor.
pub(crate) const INSTALL_GAS: u64 = 2 * 20_000;
pub(crate) const ADVANCE_GAS: u64 = 2 * 2_100 + 5_000;

const fn invalid(reason: &'static str) -> CryptoError {
    CryptoError::InvalidSignature(reason)
}

/// Public material for one generation.
#[derive(Clone, Copy)]
pub(crate) struct Opening {
    label: Head,
    maintenance: Head,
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
            maintenance: words[1],
            spending: words[2],
        })
    }

    fn bytes(self) -> Bytes {
        let mut out = Vec::with_capacity(OPENING_LEN);
        out.extend_from_slice(&self.label);
        out.extend_from_slice(&self.maintenance);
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
        let word = first.map_or_else(
            || head_word(u64::from(generation) << 32, self.spending),
            |advance| advance.word,
        );
        put(evm, slot_head(owner, id), word)
    }
}

/// Slot containing the current label and maintenance public key.
pub fn slot_header(owner: Address, id: B256) -> U256 {
    storage_key(owner, id, u8::MAX)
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

fn put(evm: &mut Evm<'_, CwEvmTypes>, slot: U256, word: U256) -> DbResult<()> {
    evm.state_mut()
        .storage_slot(&ACCOUNT_MANAGER_ADDRESS, slot)?
        .set(word);
    Ok(())
}

// The version byte distinguishes an installed key from an absent slot.
fn head_word(cursor: u64, key: Head) -> U256 {
    let mut out = [0; 32];
    out[0] = 1;
    out[8..16].copy_from_slice(&cursor.to_be_bytes());
    out[16..].copy_from_slice(&key);
    U256::from_be_bytes(out)
}

/// Reads the generation and signing step packed into a spending key word.
pub fn cursor(word: U256) -> Option<u64> {
    let data = word.to_be_bytes::<32>();
    (data[0] == 1).then(|| u64::from_be_bytes(data[8..16].try_into().expect("cursor width")))
}

fn position(cursor: u64) -> Result<u64, CryptoError> {
    let step = cursor as u32;
    if step == u32::MAX {
        return Err(invalid("exhausted WOTS+C spending key"));
    }
    Ok(u64::from(step))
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
    pub(super) fn commit(
        self,
        evm: &mut Evm<'_, CwEvmTypes>,
        owner: Address,
        id: B256,
    ) -> DbResult<()> {
        put(evm, slot_head(owner, id), self.word)
    }
}

/// Public signing state at one position in the spending chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SigningState {
    /// Stable ID of the original opening.
    pub id: B256,
    /// Label and maintenance key of the current generation.
    pub header: U256,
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
            header: opening.header(),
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
            put(evm, slot_header(owner, self.id), self.header)?;
        }
        put(evm, slot_head(owner, self.id), self.word)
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
        position(cursor)?;
        Ok(Self { cursor, raw })
    }

    /// Generation in the high 32 bits and step in the low 32 bits.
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
        header: U256,
        current: U256,
    ) -> Result<Payment, CryptoError> {
        if cursor(current) != Some(self.cursor) {
            return Err(invalid("stale WOTS+C payment"));
        }
        Ok(Payment {
            key: Key::decode(Copying(&current.to_be_bytes::<32>()[16..]))
                .map_err(|_| CryptoError::InvalidPublicKey("invalid WOTS+C key"))?,
            label: header.to_be_bytes::<32>()[..16]
                .try_into()
                .expect("label width"),
            counter: position(self.cursor)?,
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
    // The signing step and public key come from this execution's state.
    let proof = match Witness::parse(&witness.signature) {
        Ok(proof) => proof,
        Err(error) => return Ok(Err(error)),
    };
    let header = get(evm, slot_header(owner, id))?;
    let current = get(evm, slot_head(owner, id))?;

    // A relayer can attest to the signature. The validator still checks the cursor.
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
    .map(|advance| advance.expect("a verified payment advances the spending key")))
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
    let payment = w.payment(digest, keys.header(), head_word(0, keys.spending))?;
    if source == WitnessSource::Local {
        #[cfg(test)]
        OPENING_CHECKS.set(OPENING_CHECKS.get() + 1);
        payment.verify()?;
    }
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
        let Some(cursor) = cursor(get(evm, slot_head(owner, id))?) else {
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
